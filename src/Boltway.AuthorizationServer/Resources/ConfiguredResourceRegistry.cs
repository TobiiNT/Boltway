using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Resources;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Scopes;

namespace Boltway.AuthorizationServer.Resources;

/// <summary>
/// A resource registry built from a fixed list, declared at startup.
/// </summary>
/// <remarks>
/// <para>
/// The shipped answer to N-01 for the deployment shape this product is actually sold into: one
/// authorization server in front of a handful of MCP servers whose addresses are known when the
/// process starts. A customer in that shape writes configuration, not an interface implementation.
/// </para>
/// <para>
/// It exists because of what an operability review measured. <c>IResourceRegistry</c> was public and
/// required, had no shipped implementation, and - because the only way to mint a
/// <see cref="ResourceIdentifier"/> was <c>internal</c> to a grant list the server assembly was not
/// on - could not be implemented by anybody outside this repository. The reviewer had to rename
/// their host assembly to <c>Boltway.AuthorizationServer.Tests</c> to make it compile. Opening
/// the mint point was half the fix; this is the other half, because "you must implement this
/// interface before the server will answer a single request" is a bad first five minutes even when
/// it is possible.
/// </para>
/// <para>
/// <b>Deliberately immutable after construction.</b> Registration validates once, at startup, where
/// a bad resource identifier is a boot failure with a message. A registry that could be added to at
/// runtime would move that failure to the first request that happened to name the new resource.
/// </para>
/// </remarks>
public sealed class ConfiguredResourceRegistry : IResourceRegistry
{
    private readonly IReadOnlyList<ResourceRegistration> _registrations;
    private readonly Dictionary<string, ResourceRegistration> _byCanonical;
    private readonly Dictionary<string, ResourceRegistration> _byAlias;
    private readonly ResourceIdentifier? _oidcDefault;

    /// <summary>Build a registry from already-validated registrations.</summary>
    public ConfiguredResourceRegistry(IEnumerable<ResourceRegistration> registrations)
        : this(registrations, null)
    {
    }

    /// <summary>
    /// As above, naming the resource an OIDC-only request defaults into.
    /// </summary>
    /// <param name="registrations">The registrations.</param>
    /// <param name="oidcResource">
    /// The canonical identifier of one of <paramref name="registrations"/>, or <see langword="null"/>
    /// for a server that nominates none - which is the behaviour this type had before.
    /// </param>
    /// <exception cref="ArgumentException">
    /// <paramref name="oidcResource"/> names a resource that is not registered.
    /// </exception>
    public ConfiguredResourceRegistry(
        IEnumerable<ResourceRegistration> registrations, string? oidcResource)
    {
        ArgumentNullException.ThrowIfNull(registrations);

        _registrations = [.. registrations];

        // Ordinal, and on the full canonical string. A-22: a resource identifier carries a path, and
        // an origin-keyed lookup would make https://host/a and https://host/b the same resource -
        // which is the shipped bug that broke ChatGPT custom connectors, arriving through the back
        // door of a dictionary comparer.
        _byCanonical = new Dictionary<string, ResourceRegistration>(StringComparer.Ordinal);

        foreach (var registration in _registrations)
        {
            if (!_byCanonical.TryAdd(registration.Resource.Canonical, registration))
            {
                throw new ArgumentException(
                    $"'{registration.Resource.Canonical}' is registered twice. Two registrations for one "
                    + "identifier means the scopes that apply to it depend on list order.",
                    nameof(registrations));
            }
        }

        // Checked here as well as in Create, because this constructor is public and a registry
        // built from registrations a deployment wrote itself must not resolve an alias Create would
        // have refused. In Create's path this finds nothing: Create has already reported it.
        var aliasProblems = AliasProblems(_registrations, out _byAlias);

        if (aliasProblems.Count > 0)
        {
            throw new ArgumentException(
                "One or more resource aliases are misconfigured:"
                + Environment.NewLine
                + string.Join(Environment.NewLine, aliasProblems.Select(e => "  - " + e)),
                nameof(registrations));
        }

        if (oidcResource is { Length: > 0 })
        {
            // Named rather than inferred, and it has to be one of the registered ones. A value that is
            // not registered would be a default nothing can resolve: every OIDC sign-in would be
            // audienced at an identifier this registry does not know, producing a token no resource
            // server can verify. Thrown rather than dropped to null, because dropping it turns a typo
            // in one environment variable back into the `invalid_target` this parameter exists to
            // remove - the same symptom, now with a correct-looking configuration.
            if (!_byCanonical.TryGetValue(oidcResource, out var oidc))
            {
                throw new ArgumentException(
                    $"The OIDC default resource `{oidcResource}` is not one of the registered resources. "
                    + "It has to be registered like any other, because a token audienced at an "
                    + "identifier this registry does not know is one nothing can verify. Registered: "
                    + (_byCanonical.Count == 0 ? "(none)" : string.Join(", ", _byCanonical.Keys)),
                    nameof(oidcResource));
            }

            _oidcDefault = oidc.Resource;
        }
    }

    /// <summary>
    /// Build a registry from configuration, validating every identifier.
    /// </summary>
    /// <param name="resources">
    /// Canonical identifier to (display name, scopes). The identifier must be an absolute
    /// <c>https</c> URL with no fragment; a path is expected rather than merely tolerated.
    /// </param>
    /// <param name="requireResourceParameter">
    /// Whether a request must name a resource explicitly. See
    /// <see cref="IResourceRegistry.DefaultForAsync"/> for why the answer is usually yes.
    /// </param>
    /// <param name="oidcResource">
    /// The canonical identifier one of <paramref name="resources"/> is registered under, nominated as
    /// the audience for a request that asks only for OIDC's own scopes. Must be a key of
    /// <paramref name="resources"/>. Null - the default - leaves the server nominating none, which is
    /// what every deployment did before this parameter existed, so omitting it changes nothing.
    /// </param>
    /// <exception cref="ArgumentException">
    /// An identifier did not validate. The message names every failure rather than the first,
    /// because a customer fixing one typo per restart is the experience this project exists to
    /// avoid.
    /// </exception>
    public static ConfiguredResourceRegistry Create(
        IReadOnlyDictionary<string, (string Name, ScopeSet Scopes)> resources,
        bool requireResourceParameter = true,
        string? oidcResource = null) =>
        Create(resources, requireResourceParameter, oidcResource, allowedRoles: null);

    /// <summary>
    /// The same, with the roles that may obtain a token for some of the resources. X-43.
    /// </summary>
    /// <param name="resources">As on the overload above.</param>
    /// <param name="requireResourceParameter">As on the overload above.</param>
    /// <param name="oidcResource">As on the overload above.</param>
    /// <param name="allowedRoles">
    /// Keyed by the same canonical identifiers as <paramref name="resources"/>; a resource absent from
    /// it admits every account. See <see cref="ResourceRegistration.AllowedRoles"/>. A key that is not
    /// one of <paramref name="resources"/>, an empty list, and a blank role id are each refused,
    /// with every failure named at once.
    /// </param>
    /// <remarks>
    /// An overload rather than a fourth optional parameter on the method above, so the signature a
    /// compiled caller binds to does not change.
    /// </remarks>
    public static ConfiguredResourceRegistry Create(
        IReadOnlyDictionary<string, (string Name, ScopeSet Scopes)> resources,
        bool requireResourceParameter,
        string? oidcResource,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? allowedRoles) =>
        Create(resources, requireResourceParameter, oidcResource, allowedRoles, aliases: null);

    /// <summary>
    /// The same, with further identifiers a client may name for some of the resources.
    /// </summary>
    /// <param name="resources">As on the overloads above.</param>
    /// <param name="requireResourceParameter">As on the overloads above.</param>
    /// <param name="oidcResource">As on the overloads above.</param>
    /// <param name="allowedRoles">As on the overload above.</param>
    /// <param name="aliases">
    /// Keyed by the same canonical identifiers as <paramref name="resources"/>; a resource absent from
    /// it has none. See <see cref="ResourceRegistration.Aliases"/>. Each alias must be canonical, on
    /// its resource's origin, with a path and no query, and must not be a registered resource or
    /// another alias. A key that is not one of <paramref name="resources"/> is refused, and every
    /// failure is named at once.
    /// </param>
    /// <remarks>
    /// An overload rather than a fifth optional parameter, so the signature a compiled caller binds
    /// to does not change.
    /// </remarks>
    public static ConfiguredResourceRegistry Create(
        IReadOnlyDictionary<string, (string Name, ScopeSet Scopes)> resources,
        bool requireResourceParameter,
        string? oidcResource,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? allowedRoles,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? aliases)
    {
        ArgumentNullException.ThrowIfNull(resources);

        // `oidcResource` is checked by the constructor rather than here, deliberately: a bad
        // identifier in `resources` should be reported before a nomination that points at it, so an
        // operator fixes the resource list first and does not read two unrelated errors as one.
        List<ResourceRegistration> registrations = [];
        List<string> errors = [];

        foreach (var (canonical, (name, scopes)) in resources)
        {
            if (!ResourceIdentifier.TryRegister(canonical, out var resource, out var error))
            {
                errors.Add(error!);
                continue;
            }

            if (string.IsNullOrWhiteSpace(name))
            {
                errors.Add($"'{canonical}' has no display name. The consent page shows it to a user.");
                continue;
            }

            var registration = new ResourceRegistration(resource!, name, scopes, requireResourceParameter);

            if (allowedRoles is not null && allowedRoles.TryGetValue(canonical, out var roles))
            {
                if (roles.Count == 0)
                {
                    errors.Add($"'{canonical}' has an empty allowedRoles list, which admits no account. "
                        + "Name the roles that may use it, or remove the list to admit every account.");
                    continue;
                }

                if (roles.Any(string.IsNullOrWhiteSpace))
                {
                    errors.Add($"'{canonical}' has a blank entry in allowedRoles, a role no account can hold.");
                    continue;
                }

                registration = registration with { AllowedRoles = roles };
            }

            if (aliases is not null && aliases.TryGetValue(canonical, out var named) && named.Count > 0)
            {
                registration = registration with { Aliases = named };
            }

            registrations.Add(registration);
        }

        foreach (var key in aliases?.Keys ?? [])
        {
            if (!resources.ContainsKey(key))
            {
                errors.Add($"aliases names '{key}', which is not a registered resource.");
            }
        }

        // Over the registrations that validated, so an alias of a resource refused above is not
        // reported a second time as though it were a separate mistake.
        errors.AddRange(AliasProblems(registrations, out _));

        // A list keyed by a resource that is not registered would protect nothing, silently - most
        // likely a canonical identifier spelled differently in the two places.
        foreach (var key in allowedRoles?.Keys ?? [])
        {
            if (!resources.ContainsKey(key))
            {
                errors.Add($"allowedRoles names '{key}', which is not a registered resource.");
            }
        }

        if (errors.Count > 0)
        {
            throw new ArgumentException(
                "One or more protected resources are misconfigured:"
                + Environment.NewLine
                + string.Join(Environment.NewLine, errors.Select(e => "  - " + e)),
                nameof(resources));
        }

        return new ConfiguredResourceRegistry(registrations, oidcResource);
    }

    /// <inheritdoc />
    public ValueTask<ResourceIdentifier?> DefaultForOidcAsync(
        ClientRecord client, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);

        // No A-02 count check here, and its absence is the point of this method existing separately.
        // `DefaultForAsync` refuses to choose between two registrations because a request that named
        // no resource might have meant either. A request carrying only OIDC's own scopes cannot have
        // meant either - it is not reaching a protected resource at all - so the number of them is
        // not information about this decision.
        //
        // The caller is responsible for having established that. See the interface.
        return ValueTask.FromResult(_oidcDefault);
    }

    /// <inheritdoc />
    public ValueTask<ResourceIdentifier?> ResolveAsync(
        RequestedResource requested, ClientRecord client, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);

        // Unknown and not-permitted are the same answer, because distinguishing them enumerates the
        // customer's internal service topology for anyone who can reach /authorize. This registry
        // has no per-client permission model, so today only the first case can arise - the shape is
        // here so adding one later cannot introduce the oracle.
        //
        // An alias resolves to its registration's identifier, never to one of its own: the caller
        // records what this returns on the grant and puts it in `aud`, so a token for an alias is a
        // token for the registration, and a resource server validating the registration accepts it.
        return ValueTask.FromResult(
            _byCanonical.TryGetValue(requested.Value, out var registration)
            || _byAlias.TryGetValue(requested.Value, out registration)
                ? registration.Resource
                : null);
    }

    /// <inheritdoc />
    public ValueTask<ResourceIdentifier?> ResolveAliasAsync(
        RequestedResource requested, ClientRecord client, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);

        // Aliases only, not the registrations ResolveAsync answers. The token endpoint asks this
        // only for a value outside the grant and then puts what comes back through ResolveAsync, so
        // a registration's own identifier is already ResolveAsync's to answer; returning it here
        // too would make this a second ResolveAsync rather than the alias lookup it is.
        return ValueTask.FromResult(
            _byAlias.TryGetValue(requested.Value, out var registration) ? registration.Resource : null);
    }

    /// <inheritdoc />
    public ValueTask<ResourceIdentifier?> DefaultForAsync(ClientRecord client, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);

        // A-02: exactly one registration means there is no ambiguity to resolve, so a request that
        // names no resource gets it. Two or more and the answer is null - picking one would make the
        // audience of every token depend on the order a dictionary happened to enumerate, which is a
        // silent cross-resource token leak that no client can detect (RFC 8707 has no metadata field
        // that would let it ask). Null here becomes an `invalid_target` the operator can read.
        //
        // A registration that requires an explicit `resource` opts out of even the single-resource
        // case.
        if (_registrations.Count == 1 && !_registrations[0].RequireResourceParameter)
        {
            return ValueTask.FromResult<ResourceIdentifier?>(_registrations[0].Resource);
        }

        return ValueTask.FromResult<ResourceIdentifier?>(null);
    }

    /// <inheritdoc />
    /// <remarks>
    /// An alias appears under its registration (<see cref="ResourceRegistration.Aliases"/>) and
    /// never as an entry of its own, so the service-account audience, the role gate and A-02's
    /// count read exactly what they read without one.
    /// </remarks>
    public ValueTask<IReadOnlyList<ResourceRegistration>> AllAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult(_registrations);

    private const string HttpsPrefix = "https://";

    /// <summary>
    /// Every reason an alias in <paramref name="registrations"/> cannot be served, and the aliases
    /// that can.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Canonical, through the same check a registration passes.</b> An alias is compared
    /// ordinally with the <c>resource</c> a client sends, and a client sends RFC 8707 canonical
    /// form, so an alias that is not in that form could never match and would fail in silence.
    /// </para>
    /// <para>
    /// <b>Same origin, and a path below the registration's.</b> An alias exists for a resource
    /// server that serves one resource and is named by a path below it as well. An alias on another host
    /// would let a grant for one server be refreshed under a name that belongs to another, which is
    /// the cross-resource confusion RFC 8707 exists to stop; one with no path is the origin itself.
    /// "Below" is a byte prefix, so a <c>.</c> or <c>..</c> segment, which a resolver would read as
    /// another path, is refused too.
    /// </para>
    /// <para>
    /// <b>No query</b>, because RFC 9728 §1.2 says a resource identifier should not have one and
    /// the resource server that publishes this URL in its metadata routes the document by path. <b>Not a
    /// registration and not twice</b>, because one string naming two resources would make the
    /// audience depend on which lookup ran first.
    /// </para>
    /// </remarks>
    private static List<string> AliasProblems(
        IReadOnlyList<ResourceRegistration> registrations,
        out Dictionary<string, ResourceRegistration> byAlias)
    {
        List<string> problems = [];
        byAlias = new Dictionary<string, ResourceRegistration>(StringComparer.Ordinal);

        var registered = registrations
            .Select(r => r.Resource.Canonical)
            .ToHashSet(StringComparer.Ordinal);

        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var registration in registrations)
        {
            if (registration.Aliases is not { Count: > 0 } aliases)
            {
                continue;
            }

            var owner = registration.Resource.Canonical;

            foreach (var alias in aliases)
            {
                var problem = AliasProblem(owner, alias, registered);

                if (problem is null && !seen.Add(alias))
                {
                    problem = $"'{owner}' lists '{alias}' as an alias, and that alias is listed more than "
                        + "once. One string naming one resource is the whole point of an alias.";
                }

                if (problem is not null)
                {
                    problems.Add(problem);
                    continue;
                }

                byAlias[alias] = registration;
            }
        }

        return problems;
    }

    private static string? AliasProblem(string owner, string? alias, HashSet<string> registered)
    {
        var prefix = $"'{owner}' lists '{alias}' as an alias, ";

        // TryRegister is the registration check, used here for its verdict only: the identifier it
        // would mint is discarded, and an alias resolves to its owner's.
        if (!ResourceIdentifier.TryRegister(alias, out _, out var error))
        {
            return prefix + "which is refused: " + error;
        }

        if (alias!.Contains('?', StringComparison.Ordinal))
        {
            return prefix + "which has a query component. A resource identifier should not have one "
                + "(RFC 9728 §1.2), and the metadata naming it is routed by path.";
        }

        if (registered.Contains(alias))
        {
            return prefix + "which is itself a registered resource. One string would name two "
                + "registrations, and which one a request reached would depend on lookup order.";
        }

        var origin = OriginOf(owner);

        if (!string.Equals(OriginOf(alias), origin, StringComparison.Ordinal))
        {
            return prefix + $"which is not on its origin, '{origin}'. An alias names the same resource "
                + "server under a path; one on another origin would let a grant for one server be used "
                + "under a name that belongs to another.";
        }

        if (string.Equals(alias, origin, StringComparison.Ordinal))
        {
            return prefix + "which has no path. An alias is a path on the resource's origin; the origin "
                + "itself is a resource to register, not an alias.";
        }

        // No `.` or `..` segment, encoded or not (RFC 3986 section 2.3 makes %2E a dot). The path
        // check below compares bytes, and https://host/tenant-a/../tenant-b/mcp starts with
        // tenant-a's path; a proxy, a framework or a client that resolves dot segments (RFC 3986
        // section 5.2.4) reads it as tenant-b's. TryRegister leaves them alone, because a
        // registration names itself and has no prefix rule to escape.
        if (HasDotSegment(alias[origin.Length..]))
        {
            return prefix + "which has a dot segment ('.' or '..'). Resolved, it names a path other "
                + "than the one it is written under, so it is refused rather than compared as written.";
        }

        // Below the owner's own path when it has one. The origin alone would let a resource at
        // https://host/tenant-a take https://host/tenant-b/mcp, a URL that names somebody else's
        // part of the host; a token for tenant-a would then be what a client asking for tenant-b
        // received.
        if (!string.Equals(owner, origin, StringComparison.Ordinal)
            && !alias.StartsWith(owner + "/", StringComparison.Ordinal))
        {
            return prefix + $"which is not under its path. An alias of a resource with a path is a path "
                + $"below it, '{owner}/...', so it cannot name another part of the same host.";
        }

        return null;
    }

    /// <summary>Whether a path has a segment that is <c>.</c> or <c>..</c>, percent-encoded or not.</summary>
    private static bool HasDotSegment(string path)
    {
        foreach (var segment in path.Split('/'))
        {
            var decoded = segment.Replace("%2E", ".", StringComparison.OrdinalIgnoreCase);

            if (decoded is "." or "..")
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The scheme and authority of a canonical <c>https</c> identifier.</summary>
    /// <remarks>
    /// Cut from the string rather than read off a <see cref="Uri"/>, whose accessors lowercase,
    /// drop a default port and decode - the canonical string is already in the form a client sends,
    /// and two origins are the same here only when those bytes are.
    /// </remarks>
    private static string OriginOf(string canonical)
    {
        var pathStart = canonical.IndexOf('/', HttpsPrefix.Length);
        return pathStart < 0 ? canonical : canonical[..pathStart];
    }
}
