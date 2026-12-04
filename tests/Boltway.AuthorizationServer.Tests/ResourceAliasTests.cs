using System.Net;
using System.Text.Json;
using System.Web;
using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Resources;
using Boltway.AuthorizationServer.Authorize;
using Boltway.AuthorizationServer.Clients;
using Boltway.AuthorizationServer.Requests;
using Boltway.AuthorizationServer.Resources;
using Boltway.AuthorizationServer.Token;
using Boltway.OAuth.Primitives.Diagnostics;
using Boltway.OAuth.Primitives.Errors;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Pkce;
using Boltway.OAuth.Primitives.Scopes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// <see cref="ResourceRegistration.Aliases"/>: a second spelling of a registered resource, which
/// resolves to the registration and is never a resource of its own.
/// </summary>
/// <remarks>
/// <para>
/// The shape these come from: a resource server serving an API at its origin and an MCP endpoint at
/// <c>/mcp</c>, advertising the origin in its RFC 9728 metadata. An MCP client authorizes with the
/// origin and refreshes with the MCP endpoint's URL, and the refresh was refused with
/// <c>invalid_target</c> (X-23) because the grant covers the origin only.
/// </para>
/// <para>
/// Each acceptance has a control beside it: the same request against a registry with no alias, and
/// a resource that is neither a registration nor an alias, refused exactly as before.
/// </para>
/// </remarks>
public sealed class ResourceAliasTests
{
    private const string Origin = "https://mcp.example.com";

    private const string Alias = "https://mcp.example.com/mcp";

    private const string ClientId = "https://client.example/oauth/metadata.json";

    private const string RedirectUri = "https://client.example/callback";

    private static ClientRecord Client() => Build.Client(ClientId, ClientType.Public, RedirectUri);

    private static Dictionary<string, string[]> AuthorizeRequest(params string[] resources)
    {
        var request = Build.ValidRequest(ClientId);
        request["redirect_uri"] = [RedirectUri];
        // None at all is a request that names no resource, not one naming an empty list.
        if (resources.Length == 0)
        {
            request.Remove("resource");
        }
        else
        {
            request["resource"] = resources;
        }

        return request;
    }

    private static AuthorizePipeline Pipeline(IResourceRegistry registry) =>
        Build.Pipeline(resolver: new TestClientResolver(Client()), resources: registry);

    private static ScopeSet Scopes(string value)
    {
        _ = ScopeSet.TryParse(value, out var scopes, out _);
        return scopes;
    }

    private static Dictionary<string, (string Name, ScopeSet Scopes)> Resources(params string[] canonicals)
    {
        var resources = new Dictionary<string, (string Name, ScopeSet Scopes)>(StringComparer.Ordinal);

        foreach (var canonical in canonicals)
        {
            resources[canonical] = ("Resource " + canonical, Scopes("mcp:tools"));
        }

        return resources;
    }

    private static ConfiguredResourceRegistry WithAlias() =>
        ConfiguredResourceRegistry.Create(
            Resources(Origin),
            requireResourceParameter: true,
            oidcResource: null,
            allowedRoles: null,
            aliases: new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal) { [Origin] = [Alias] });

    private static ConfiguredResourceRegistry WithoutAlias() =>
        ConfiguredResourceRegistry.Create(Resources(Origin));

    private static ArgumentException Refused(
        IReadOnlyDictionary<string, IReadOnlyList<string>> aliases, params string[] canonicals) =>
        Assert.Throws<ArgumentException>(() => ConfiguredResourceRegistry.Create(
            Resources(canonicals), true, null, null, aliases));

    private static Dictionary<string, IReadOnlyList<string>> Aliases(string canonical, params string[] aliases) =>
        new(StringComparer.Ordinal) { [canonical] = aliases };

    private static ValueTask<NarrowedResource> NarrowAsync(
        IResourceRegistry registry, string? requested, params string[] permitted) =>
        ResourceNarrowing.ResolveAsync(
            new OAuthParameters(new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                ["resource"] = requested is null ? [] : [requested],
            }),
            permitted,
            Client(),
            registry,
            CancellationToken.None);

    // ------------------------------------------------------------------ resolution

    [Fact]
    public async Task The_registry_resolves_an_alias_to_its_registration()
    {
        Assert.True(RequestedResource.TryParse(Alias, out var requested));

        var resolved = await WithAlias().ResolveAsync(requested, Client(), CancellationToken.None);

        Assert.Equal(Origin, resolved?.Canonical);
    }

    [Fact]
    public async Task Without_the_alias_the_registry_resolves_nothing_for_the_path()
    {
        Assert.True(RequestedResource.TryParse(Alias, out var requested));

        Assert.Null(await WithoutAlias().ResolveAsync(requested, Client(), CancellationToken.None));
    }

    [Theory]
    // Ordinal and exact: a trailing slash, a deeper path and a different case are not the alias.
    [InlineData("https://mcp.example.com/mcp/")]
    [InlineData("https://mcp.example.com/mcp/x")]
    [InlineData("https://mcp.example.com/MCP")]
    [InlineData("https://mcp.example.com/mc")]
    public async Task Only_the_alias_exactly_as_written_resolves(string near)
    {
        Assert.True(RequestedResource.TryParse(near, out var requested));

        Assert.Null(await WithAlias().ResolveAsync(requested, Client(), CancellationToken.None));
    }

    [Fact]
    public async Task Authorize_with_the_alias_records_the_registration()
    {
        var request = AuthorizeRequest(Alias);

        var outcome = await Pipeline(WithAlias())
            .ValidateAsync(Build.Context(request), CancellationToken.None);

        var validated = Assert.IsType<AuthorizeOutcome.Validated>(outcome);
        Assert.Equal(Origin, Assert.Single(validated.Context.Resources).Canonical);
    }

    [Fact]
    public async Task Authorize_with_the_alias_and_the_registration_records_the_registration_once()
    {
        var request = AuthorizeRequest(Origin, Alias);

        var outcome = await Pipeline(WithAlias())
            .ValidateAsync(Build.Context(request), CancellationToken.None);

        var validated = Assert.IsType<AuthorizeOutcome.Validated>(outcome);
        Assert.Equal(Origin, Assert.Single(validated.Context.Resources).Canonical);
    }

    [Fact]
    public async Task Authorize_with_the_path_and_no_alias_is_refused()
    {
        var request = AuthorizeRequest(Alias);

        var outcome = await Pipeline(WithoutAlias())
            .ValidateAsync(Build.Context(request), CancellationToken.None);

        var redirect = Assert.IsType<AuthorizeOutcome.Redirect>(outcome);
        Assert.Equal(OAuthErrorCode.InvalidTarget, redirect.Error.Code);
    }

    // ------------------------------------------------------------------ narrowing at /token

    [Fact]
    public async Task A_refresh_naming_the_alias_on_a_grant_for_the_registration_is_served()
    {
        // The bug: this was ResourceUnavailable (X-23).
        var narrowed = await NarrowAsync(WithAlias(), Alias, Origin);

        Assert.Null(narrowed.Error);
        Assert.Equal(Origin, narrowed.Resource!.Canonical);
    }

    [Fact]
    public async Task Without_the_alias_the_same_refresh_is_refused_word_for_word_as_before()
    {
        // The default is off, and off is what every deployment had: the reason, the wire text and
        // the log detail are the ones this request produced before aliases existed.
        var narrowed = await NarrowAsync(WithoutAlias(), Alias, Origin);

        var rejection = Assert.IsType<GrantOutcome.Failed>(narrowed.Error).Rejection;
        Assert.Equal(ReasonCode.ResourceUnavailable, rejection.Reason);
        Assert.Equal(OAuthErrorCode.InvalidTarget, rejection.Error);
        Assert.Equal("The requested 'resource' is not available to this client.", rejection.Description);
        Assert.Equal(
            $"client_id={ClientId}; requested={Alias}; grant covers {Origin}",
            rejection.PrivateDetail);
    }

    [Fact]
    public async Task A_resource_that_is_neither_a_registration_nor_an_alias_is_refused_as_before()
    {
        var narrowed = await NarrowAsync(WithAlias(), "https://mcp.example.com/other", Origin);

        var rejection = Assert.IsType<GrantOutcome.Failed>(narrowed.Error).Rejection;
        Assert.Equal(ReasonCode.ResourceUnavailable, rejection.Reason);
        Assert.Equal("The requested 'resource' is not available to this client.", rejection.Description);
        Assert.Equal(
            $"client_id={ClientId}; requested=https://mcp.example.com/other; grant covers {Origin}",
            rejection.PrivateDetail);
    }

    [Fact]
    public async Task An_alias_does_not_widen_a_grant_for_another_registered_resource()
    {
        // Never widen: the alias names the origin, and this grant is for another resource.
        var registry = ConfiguredResourceRegistry.Create(
            Resources(Origin, Build.OtherResource), true, null, null, Aliases(Origin, Alias));

        var narrowed = await NarrowAsync(registry, Alias, Build.OtherResource);

        var rejection = Assert.IsType<GrantOutcome.Failed>(narrowed.Error).Rejection;
        Assert.Equal(ReasonCode.ResourceUnavailable, rejection.Reason);
    }

    [Fact]
    public async Task The_registration_itself_is_still_served()
    {
        var narrowed = await NarrowAsync(WithAlias(), Origin, Origin);

        Assert.Null(narrowed.Error);
        Assert.Equal(Origin, narrowed.Resource!.Canonical);
    }

    // ------------------------------------------------------------------ service accounts

    [Fact]
    public async Task An_alias_is_not_a_candidate_audience_for_a_service_account()
    {
        // A second registration with the same scopes would make two candidates and A-02 would refuse
        // a service account that names no resource. An alias adds none.
        var registry = WithAlias();

        var registered = await registry.AllAsync(CancellationToken.None);
        var permitted = ClientCredentialsGrant.Audience(registered, Scopes("mcp:tools"));

        Assert.Equal([Origin], permitted);
        Assert.Equal(Origin, Assert.Single(registered).Resource.Canonical);
        Assert.Equal([Alias], Assert.Single(registered).Aliases!);

        var unnamed = await NarrowAsync(registry, null, permitted);
        var named = await NarrowAsync(registry, Alias, permitted);

        Assert.Equal(Origin, unnamed.Resource!.Canonical);
        Assert.Equal(Origin, named.Resource!.Canonical);
    }

    [Fact]
    public async Task An_alias_is_never_a_default()
    {
        // One registration that does not require `resource` is the one case where A-02 picks a
        // default, and only because nothing else could have been meant. Counted as a second
        // candidate, the alias would turn that default into null and the request below into
        // `invalid_target`; served as a candidate of its own, it would be recorded beside the
        // registration. Either way the assertions below fail.
        var registry = ConfiguredResourceRegistry.Create(
            Resources(Origin), requireResourceParameter: false, null, null, Aliases(Origin, Alias));

        var fallback = await registry.DefaultForAsync(Client(), CancellationToken.None);

        Assert.Equal(Origin, fallback?.Canonical);

        var outcome = await Pipeline(registry)
            .ValidateAsync(Build.Context(AuthorizeRequest()), CancellationToken.None);

        var validated = Assert.IsType<AuthorizeOutcome.Validated>(outcome);
        Assert.Equal(Origin, Assert.Single(validated.Context.Resources).Canonical);
    }

    // ------------------------------------------------------------------ startup validation

    [Theory]
    [InlineData("https://other.example.com/mcp", "origin")]
    [InlineData("https://mcp.example.com:8443/mcp", "origin")]
    [InlineData("https://mcp.example.com/mcp?tenant=a", "query")]
    [InlineData("https://mcp.example.com/mcp#frag", "fragment")]
    [InlineData("https://mcp.example.com/mcp/", "canonical")]
    [InlineData("http://mcp.example.com/mcp", "https")]
    [InlineData("not a url", "absolute")]
    [InlineData("", "required")]
    public void An_alias_that_cannot_be_one_stops_the_server(string alias, string expected)
    {
        var thrown = Refused(Aliases(Origin, alias), Origin);

        Assert.Contains(expected, thrown.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains($"'{Origin}'", thrown.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_alias_with_no_path_is_refused()
    {
        // The origin of a registration that has a path: same origin, not registered, and still not
        // an alias, because it is a resource of its own to register.
        const string Api = "https://mcp.example.com/api";

        var thrown = Refused(Aliases(Api, Origin), Api);

        Assert.Contains("no path", thrown.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_alias_equal_to_another_registration_is_refused()
    {
        var thrown = Refused(Aliases(Origin, Alias), Origin, Alias);

        Assert.Contains("registered", thrown.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void An_alias_equal_to_its_own_registration_is_refused()
    {
        var thrown = Refused(Aliases(Alias, Alias), Alias);

        Assert.Contains("registered", thrown.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void An_alias_listed_twice_or_under_two_registrations_is_refused()
    {
        var twice = Refused(Aliases(Origin, Alias, Alias), Origin);

        // Under both registrations' paths, so only the repetition can refuse it.
        var two = Refused(
            new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                [Origin] = [Alias + "/x"],
                [Alias] = [Alias + "/x"],
            },
            Origin,
            Alias);

        Assert.Contains("more than once", twice.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("more than once", two.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Aliases_for_a_resource_that_is_not_registered_are_refused()
    {
        var thrown = Refused(Aliases("https://elsewhere.example.com", "https://elsewhere.example.com/mcp"), Origin);

        Assert.Contains("not a registered resource", thrown.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Every_problem_is_reported_in_one_failure()
    {
        var thrown = Refused(
            Aliases(Origin, "https://other.example.com/mcp", "https://mcp.example.com", "https://mcp.example.com/a?b=c"),
            Origin);

        Assert.Contains("https://other.example.com/mcp", thrown.Message, StringComparison.Ordinal);
        Assert.Contains("'https://mcp.example.com' as an alias", thrown.Message, StringComparison.Ordinal);
        Assert.Contains("https://mcp.example.com/a?b=c", thrown.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_registration_built_by_hand_is_validated_too()
    {
        // The constructor is public, and a registry built from registrations a deployment wrote
        // itself must not resolve an alias Create would have refused.
        Assert.True(ResourceIdentifier.TryRegister(Origin, out var origin, out _));

        var registration = new ResourceRegistration(origin!, "Origin", Scopes("mcp:tools"))
        {
            Aliases = ["https://other.example.com/mcp"],
        };

        var thrown = Assert.Throws<ArgumentException>(() => new ConfiguredResourceRegistry([registration]));
        Assert.Contains("origin", thrown.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Valid_aliases_are_the_control()
    {
        // Every refusal above would pass against a Create that refused any alias at all.
        var registry = ConfiguredResourceRegistry.Create(
            Resources(Origin, "https://api.example.com/v1"),
            true,
            null,
            null,
            new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                [Origin] = [Alias, "https://mcp.example.com/mcp/admin"],
                ["https://api.example.com/v1"] = ["https://api.example.com/v1/mcp"],
            });

        Assert.Equal(2, (await registry.AllAsync(CancellationToken.None)).Count);
    }

    [Fact]
    public void An_alias_outside_its_registrations_path_is_refused()
    {
        // Same origin is not enough when the registration has a path of its own.
        const string TenantA = "https://mcp.example.com/tenant-a";

        var thrown = Refused(Aliases(TenantA, "https://mcp.example.com/tenant-b/mcp"), TenantA);
        var prefixOnly = Refused(Aliases(TenantA, "https://mcp.example.com/tenant-ab/mcp"), TenantA);

        Assert.Contains("not under its path", thrown.Message, StringComparison.Ordinal);
        Assert.Contains("not under its path", prefixOnly.Message, StringComparison.Ordinal);
    }

    [Theory]
    // Starts with the owner's path and climbs out of it.
    [InlineData("https://mcp.example.com/tenant-a/../tenant-b/mcp")]
    [InlineData("https://mcp.example.com/tenant-a/mcp/..")]
    [InlineData("https://mcp.example.com/tenant-a/./mcp")]
    // The same segments percent-encoded, which RFC 3986 section 2.3 makes the same characters.
    [InlineData("https://mcp.example.com/tenant-a/%2E%2E/tenant-b/mcp")]
    [InlineData("https://mcp.example.com/tenant-a/%2e./tenant-b/mcp")]
    public void An_alias_with_a_dot_segment_is_refused(string alias)
    {
        // Ordinally under tenant-a, so the path check alone would take it. A component that resolves
        // dot segments (RFC 3986 section 5.2.4) reads it as tenant-b's.
        const string TenantA = "https://mcp.example.com/tenant-a";

        var thrown = Refused(Aliases(TenantA, alias), TenantA);

        Assert.Contains("dot segment", thrown.Message, StringComparison.Ordinal);
        Assert.Contains($"'{alias}'", thrown.Message, StringComparison.Ordinal);
    }

    [Theory]
    // Dots inside a segment are not dot segments: the control.
    [InlineData("https://mcp.example.com/tenant-a/mcp.v2")]
    [InlineData("https://mcp.example.com/tenant-a/...")]
    [InlineData("https://mcp.example.com/tenant-a/.well-known-ish")]
    public async Task An_alias_with_dots_inside_a_segment_is_the_control(string alias)
    {
        const string TenantA = "https://mcp.example.com/tenant-a";

        var registry = ConfiguredResourceRegistry.Create(
            Resources(TenantA), true, null, null, Aliases(TenantA, alias));

        Assert.True(RequestedResource.TryParse(alias, out var requested));
        Assert.Equal(TenantA, (await registry.ResolveAsync(requested, Client(), CancellationToken.None))?.Canonical);
    }

    [Fact]
    public async Task An_alias_under_its_registrations_path_is_the_control()
    {
        const string TenantA = "https://mcp.example.com/tenant-a";

        var registry = ConfiguredResourceRegistry.Create(
            Resources(TenantA), true, null, null, Aliases(TenantA, TenantA + "/mcp"));

        Assert.True(RequestedResource.TryParse(TenantA + "/mcp", out var requested));
        Assert.Equal(TenantA, (await registry.ResolveAsync(requested, Client(), CancellationToken.None))?.Canonical);
    }

    // ------------------------------------------------------------------ a grant that predates the alias

    [Fact]
    public async Task A_grant_for_a_resource_later_made_an_alias_does_not_refresh_into_its_new_registration()
    {
        // A person consented to Alias when it was a registration of its own; the grant records it.
        // The operator has since made it an alias of Origin. Refreshing must not turn that consent
        // into a token for Origin, which nobody consented to - whether the client names the old
        // resource or names none.
        var registry = WithAlias();

        var named = await NarrowAsync(registry, Alias, Alias);
        var unnamed = await NarrowAsync(registry, null, Alias);

        foreach (var narrowed in new[] { named, unnamed })
        {
            Assert.Null(narrowed.Resource);
            var rejection = Assert.IsType<GrantOutcome.Failed>(narrowed.Error).Rejection;
            Assert.Equal(ReasonCode.ResourceUnavailable, rejection.Reason);
            Assert.Equal(OAuthErrorCode.InvalidTarget, rejection.Error);
            Assert.Contains($"resolved it to {Origin}", rejection.PrivateDetail, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_grant_for_a_resource_that_is_still_registered_refreshes_as_before()
    {
        // The control: the same grant, a registry where Alias is a registration again.
        var registry = ConfiguredResourceRegistry.Create(Resources(Origin, Alias));

        var named = await NarrowAsync(registry, Alias, Alias);
        var unnamed = await NarrowAsync(registry, null, Alias);

        Assert.Equal(Alias, named.Resource!.Canonical);
        Assert.Equal(Alias, unnamed.Resource!.Canonical);
    }

    // ------------------------------------------------------------------ a registry of a deployment's own

    /// <summary>
    /// A registry a deployment wrote, whose aliases are a function of its own: every value resolves
    /// to itself through <see cref="IResourceRegistry.ResolveAsync"/>, and
    /// <see cref="IResourceRegistry.ResolveAliasAsync"/> answers what the test says.
    /// </summary>
    private sealed class CustomRegistry(Func<string, string?> alias, bool refusesClient = false) : IResourceRegistry
    {
        public int ResolveCalls { get; private set; }

        public int AliasCalls { get; private set; }

        /// <summary>
        /// A per-client permission withdrawn: <see cref="ResolveAsync"/> declines every value for
        /// this client, which is how a registry refuses one (null, the same as unknown).
        /// </summary>
        public ValueTask<ResourceIdentifier?> ResolveAsync(
            RequestedResource requested, ClientRecord client, CancellationToken cancellationToken)
        {
            ResolveCalls++;
            return ValueTask.FromResult(refusesClient ? null : Mint(requested.Value));
        }

        public ValueTask<ResourceIdentifier?> ResolveAliasAsync(
            RequestedResource requested, ClientRecord client, CancellationToken cancellationToken)
        {
            AliasCalls++;
            return ValueTask.FromResult(alias(requested.Value) is { } target ? Mint(target) : null);
        }

        public ValueTask<ResourceIdentifier?> DefaultForAsync(ClientRecord client, CancellationToken cancellationToken) =>
            ValueTask.FromResult<ResourceIdentifier?>(null);

        public ValueTask<IReadOnlyList<ResourceRegistration>> AllAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult<IReadOnlyList<ResourceRegistration>>([]);

        private static ResourceIdentifier? Mint(string canonical) =>
            ResourceIdentifier.TryRegister(canonical, out var identifier, out _) ? identifier : null;
    }

    /// <summary>
    /// A registry written before aliases existed: it maps one value to another in
    /// <see cref="IResourceRegistry.ResolveAsync"/> and does not override the alias member.
    /// </summary>
    private sealed class MappingRegistry(string from, string to) : IResourceRegistry
    {
        public int ResolveCalls { get; private set; }

        public ValueTask<ResourceIdentifier?> ResolveAsync(
            RequestedResource requested, ClientRecord client, CancellationToken cancellationToken)
        {
            ResolveCalls++;
            var target = string.Equals(requested.Value, from, StringComparison.Ordinal) ? to : requested.Value;
            return ValueTask.FromResult(
                ResourceIdentifier.TryRegister(target, out var identifier, out _) ? identifier : null);
        }

        public ValueTask<ResourceIdentifier?> DefaultForAsync(ClientRecord client, CancellationToken cancellationToken) =>
            ValueTask.FromResult<ResourceIdentifier?>(null);

        public ValueTask<IReadOnlyList<ResourceRegistration>> AllAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult<IReadOnlyList<ResourceRegistration>>([]);
    }

    private const string NotAvailable = "The requested 'resource' is not available to this client.";

    [Fact]
    public async Task A_custom_registry_mapping_an_alias_into_the_grant_is_served()
    {
        var registry = new CustomRegistry(value => value == Alias ? Origin : null);

        var narrowed = await NarrowAsync(registry, Alias, Origin);

        Assert.Null(narrowed.Error);
        Assert.Equal(Origin, narrowed.Resource!.Canonical);
        Assert.Equal(1, registry.AliasCalls);

        // The target was put to ResolveAsync, the client check a request naming it directly gets.
        Assert.Equal(1, registry.ResolveCalls);
    }

    [Fact]
    public async Task A_custom_registry_that_refuses_the_client_refuses_it_by_alias_too()
    {
        // The registry still knows the alias, and the grant still covers its target; what changed
        // is that ResolveAsync declines this client. Naming the resource's own URL is refused, and
        // naming its alias must be refused the same way, not served on the alias lookup's word.
        var registry = new CustomRegistry(value => value == Alias ? Origin : null, refusesClient: true);

        var byAlias = await NarrowAsync(registry, Alias, Origin);
        var byCanonical = await NarrowAsync(registry, Origin, Origin);

        foreach (var narrowed in new[] { byAlias, byCanonical })
        {
            Assert.Null(narrowed.Resource);
            var rejection = Assert.IsType<GrantOutcome.Failed>(narrowed.Error).Rejection;
            Assert.Equal(ReasonCode.ResourceUnavailable, rejection.Reason);
            Assert.Equal(NotAvailable, rejection.Description);
            Assert.Equal(
                $"client_id={ClientId}; resource={Origin}; the registry declined it",
                rejection.PrivateDetail);
        }
    }

    [Theory]
    // An alias of a resource outside the grant.
    [InlineData(Build.OtherResource)]
    // No alias at all.
    [InlineData(null)]
    public async Task A_custom_registry_mapping_outside_the_grant_or_nowhere_is_refused_as_before(string? target)
    {
        var registry = new CustomRegistry(value => value == Alias ? target : null);

        var narrowed = await NarrowAsync(registry, Alias, Origin);

        var rejection = Assert.IsType<GrantOutcome.Failed>(narrowed.Error).Rejection;
        Assert.Equal(ReasonCode.ResourceUnavailable, rejection.Reason);
        Assert.Equal(NotAvailable, rejection.Description);
        Assert.Equal($"client_id={ClientId}; requested={Alias}; grant covers {Origin}", rejection.PrivateDetail);
    }

    [Fact]
    public async Task A_registry_written_before_aliases_is_asked_nothing_new_on_a_refusal()
    {
        // It maps Alias to Origin in ResolveAsync, as it always could. The token endpoint refused
        // that outside the grant before aliases existed, and still does, without calling it: a
        // registry that throws or counts calls sees exactly what it saw.
        var registry = new MappingRegistry(Alias, Origin);

        var narrowed = await NarrowAsync(registry, Alias, Origin);

        var rejection = Assert.IsType<GrantOutcome.Failed>(narrowed.Error).Rejection;
        Assert.Equal($"client_id={ClientId}; requested={Alias}; grant covers {Origin}", rejection.PrivateDetail);
        Assert.Equal(0, registry.ResolveCalls);
    }

    // ------------------------------------------------------------------ CIMD section 10.1

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_alias_is_refused_as_a_cimd_client_id(bool aliased)
    {
        // CIMD-03 §10.1 reserves the identifier of a resource server this server issues for. An
        // alias is the URL of that server under a path, so a client naming itself after it is
        // refused before any fetch; without the alias the same URL is fetched as usual.
        var services = new ServiceCollection();
        services.AddSingleton(new Boltway.AuthorizationServer.Configuration.AuthorizationServerOptions());
        services.AddSingleton<IResourceRegistry>(aliased ? WithAlias() : WithoutAlias());
        services.AddCimdClientResolver();

        var wired = Assert.IsType<CimdClientResolver>(
            Assert.Single(services.BuildServiceProvider().GetServices<IClientResolver>()));

        var fetcher = new StubFetcher().Serve(
            Alias, $$"""{"client_id":"{{Alias}}","redirect_uris":["{{Alias}}/callback"]}""");

        var resolver = new CimdClientResolver(fetcher, TimeProvider.System)
        {
            ReservedIdentifiers = wired.ReservedIdentifiers,
        };

        Assert.True(ClientIdentifier.TryParseFromRequest(Alias, out var clientId));
        var resolution = await resolver.ResolveAsync(clientId, CancellationToken.None);

        if (aliased)
        {
            Assert.Null(resolution.Client);
            Assert.Contains("CIMD section 10.1", resolution.Detail, StringComparison.Ordinal);
            Assert.Equal(0, fetcher.Calls);
        }
        else
        {
            Assert.Equal(1, fetcher.Calls);
            Assert.DoesNotContain("CIMD section 10.1", resolution.Detail ?? string.Empty, StringComparison.Ordinal);
        }
    }

    // ------------------------------------------------------------------ end to end

    private static readonly CodeVerifier Verifier = CodeVerifier.Generate();

    private static async Task<FlowFixture> FixtureAsync(bool alias) =>
        await FlowFixture.StartAsync(seed =>
        {
            seed.Client = Build.Client(ClientId, ClientType.Confidential, RedirectUri);
            seed.ConfigureServices = services =>
                services.AddSingleton<IResourceRegistry>(alias ? WithAlias() : WithoutAlias());
        });

    private static async Task<JsonElement> AuthorizeAndExchangeAsync(FlowFixture fixture, string resource)
    {
        var query = string.Join('&',
            "response_type=code",
            "client_id=" + Uri.EscapeDataString(ClientId),
            "redirect_uri=" + Uri.EscapeDataString(RedirectUri),
            "code_challenge=" + Verifier.ComputeS256Challenge(),
            "code_challenge_method=S256",
            "scope=" + Uri.EscapeDataString("mcp:tools offline_access"),
            "resource=" + Uri.EscapeDataString(resource),
            "state=opaque-state");

        var authorized = await fixture.Client.GetAsync("/authorize?" + query);
        Assert.Equal(HttpStatusCode.SeeOther, authorized.StatusCode);

        var location = new Uri(authorized.Headers.Location!.ToString());
        var code = HttpUtility.ParseQueryString(location.Query)["code"];
        Assert.False(string.IsNullOrEmpty(code), $"No code in {location}");

        var exchanged = await fixture.Client.PostAsync("/token", new FormUrlEncodedContent(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code!,
                ["client_id"] = ClientId,
                ["redirect_uri"] = RedirectUri,
                ["code_verifier"] = Verifier.Value,
            }));

        Assert.Equal(HttpStatusCode.OK, exchanged.StatusCode);
        return JsonDocument.Parse(await exchanged.Content.ReadAsByteArrayAsync()).RootElement.Clone();
    }

    private static Task<HttpResponseMessage> RefreshAsync(FlowFixture fixture, string refreshToken, string resource) =>
        fixture.Client.PostAsync("/token", new FormUrlEncodedContent(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = refreshToken,
                ["client_id"] = ClientId,
                ["resource"] = resource,
            }));

    private static string AudienceOf(JsonElement body) =>
        Assert.Single(new JsonWebToken(body.GetProperty("access_token").GetString()!).Audiences);

    [Fact]
    public async Task An_mcp_client_authorizing_for_the_origin_refreshes_with_the_alias()
    {
        await using var fixture = await FixtureAsync(alias: true);

        var first = await AuthorizeAndExchangeAsync(fixture, Origin);
        var refreshed = await RefreshAsync(fixture, first.GetProperty("refresh_token").GetString()!, Alias);

        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);

        var body = JsonDocument.Parse(await refreshed.Content.ReadAsByteArrayAsync()).RootElement;

        // The audience is the registration, so the resource server accepts what it always did.
        Assert.Equal(Origin, AudienceOf(body));
    }

    [Fact]
    public async Task Without_the_alias_that_refresh_is_refused_with_invalid_target()
    {
        await using var fixture = await FixtureAsync(alias: false);

        var first = await AuthorizeAndExchangeAsync(fixture, Origin);
        var refreshed = await RefreshAsync(fixture, first.GetProperty("refresh_token").GetString()!, Alias);

        Assert.Equal(HttpStatusCode.BadRequest, refreshed.StatusCode);

        var body = JsonDocument.Parse(await refreshed.Content.ReadAsByteArrayAsync()).RootElement;
        Assert.Equal("invalid_target", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Authorizing_with_the_alias_issues_a_token_for_the_registration()
    {
        await using var fixture = await FixtureAsync(alias: true);

        var first = await AuthorizeAndExchangeAsync(fixture, Alias);

        Assert.Equal(Origin, AudienceOf(first));

        // And the grant recorded the registration, so a later refresh naming either is served.
        var byOrigin = await RefreshAsync(fixture, first.GetProperty("refresh_token").GetString()!, Origin);
        Assert.Equal(HttpStatusCode.OK, byOrigin.StatusCode);
    }
}
