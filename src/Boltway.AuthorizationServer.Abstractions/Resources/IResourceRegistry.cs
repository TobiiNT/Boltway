using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Scopes;

namespace Boltway.AuthorizationServer.Abstractions.Resources;

/// <summary>A protected resource this server issues tokens for.</summary>
/// <param name="Resource">
/// The canonical identifier, exactly as registered. Any HTTPS URL, path included - A-22, because an
/// MCP server lives at <c>https://mcp.example.com/mcp</c> and a scheme that demanded a proprietary
/// namespace would be one more ceremony between a customer and a working connector.
/// </param>
/// <param name="Name">A human name, for the consent page.</param>
/// <param name="Scopes">The scopes this resource defines.</param>
/// <param name="RequireResourceParameter">
/// Whether a request must name this resource explicitly rather than relying on a default.
/// </param>
public sealed record ResourceRegistration(
    ResourceIdentifier Resource,
    string Name,
    ScopeSet Scopes,
    bool RequireResourceParameter = true)
{
    /// <summary>
    /// The roles whose accounts may obtain a token for this resource at all; <see langword="null"/>
    /// for any account. X-43.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The resource's half of <see cref="ClientRecord.AllowedRoles"/>, and the half that reaches
    /// clients nobody registered: a client that describes itself by a metadata URL has no entry to
    /// carry a list, so a resource only some accounts may use has to say so itself. Every resource a
    /// request names is checked, and so is the one a bare sign-in is audienced at by default.
    /// </para>
    /// <para>
    /// <b>It binds service accounts too.</b> A <c>client_credentials</c> token is issued for the
    /// account the client names as its owner, and that account has to hold one of these roles like
    /// anybody else - otherwise a gated resource would be reachable by minting a service account
    /// for an account that may not use it.
    /// </para>
    /// <para>
    /// A property rather than a fifth positional parameter, so that the record's constructor - which
    /// every <see cref="IResourceRegistry"/> implementation calls - keeps its signature.
    /// </para>
    /// </remarks>
    public IReadOnlyList<string>? AllowedRoles { get; init; }

    /// <summary>
    /// Further identifiers a client may name for this resource; <see langword="null"/> or empty for
    /// none. Each is exact and canonical, on the same origin as <see cref="Resource"/>, with a path.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The case this is for.</b> One resource server serves an API at its origin and an MCP
    /// endpoint at a path under it, and advertises the origin in its RFC 9728 metadata. An MCP
    /// client authorizes with the resource it read from that metadata, then refreshes with the MCP
    /// server's URL, which the MCP authorization specification calls the canonical resource URI.
    /// The grant covers the origin only, so every refresh was refused with <c>invalid_target</c>
    /// (X-23) and the person had to sign in again. Listing the MCP endpoint's URL here makes that
    /// refresh, and an authorization naming it, resolve to <see cref="Resource"/>.
    /// </para>
    /// <para>
    /// <b>An alias is a second spelling of this resource, not a second resource.</b> It resolves to
    /// <see cref="Resource"/>: a grant records <see cref="Resource"/>, and a token's <c>aud</c> is
    /// <see cref="Resource"/>, so the resource server accepts exactly what it accepted before. It
    /// defines no scopes, takes no part in deriving a service account's audience, and is never a
    /// default. Registering the MCP endpoint as a resource of its own with the same scopes would
    /// instead give a service account that names no resource two resources defining every one of
    /// its scopes, and A-02 refuses that.
    /// </para>
    /// <para>
    /// What a deployment gives up by listing one: a token audienced at the origin is what the MCP
    /// client receives, so a resource server that accepts only the MCP endpoint's URL as its
    /// audience refuses it. Alias the URL that the resource server does not validate against.
    /// </para>
    /// <para>
    /// An <see cref="IResourceRegistry"/> other than <c>ConfiguredResourceRegistry</c> decides for
    /// itself whether to honour this list; that one validates it at startup and resolves it. A property rather than a positional parameter, for the reason
    /// <see cref="AllowedRoles"/> gives.
    /// </para>
    /// </remarks>
    public IReadOnlyList<string>? Aliases { get; init; }
}

/// <summary>
/// The only source of a <see cref="ResourceIdentifier"/>.
/// </summary>
/// <remarks>
/// <para>
/// N-01's chokepoint. Inside the authorization server the only way to obtain a
/// <see cref="ResourceIdentifier"/> is <see cref="ResolveAsync"/>, and an access token cannot be
/// minted without one - so "accept the <c>resource</c> parameter and ignore it" and "stamp a house
/// default" have no code path there.
/// </para>
/// <para>
/// <b>What enforces that is a build gate, not the type system, and the difference matters.</b>
/// <see cref="ResourceIdentifier.TryRegister"/> is <see langword="public"/>, because this interface
/// is public and required and an implementation has to be able to return one - it was
/// <see langword="internal"/> for a period, during which no assembly outside the Boltway
/// repository could implement <c>IResourceRegistry</c> at all. Who may call it is instead held by an
/// IL rule over call sites, <c>Only_a_resource_registry_mints_a_resource_identifier</c>, which scans
/// this solution only. That is the right scope: the failure N-01 exists to stop is <i>this library</i>
/// silently stamping a house audience on a customer's behalf, where no client could detect it. A
/// customer's own registry choosing which resources exist is the role, not a threat.
/// </para>
/// <para>
/// This paragraph has twice claimed a stronger guarantee than the code had. It is written plainly
/// now because the claim is the thing an integrator relies on.
/// </para>
/// <para>
/// That matters because RFC 8707 registers no discovery metadata field, so a client has <b>no way
/// to detect</b> a server that ignores <c>resource</c>. A server that does issues tokens valid
/// everywhere the user has access, and a user who connects one hostile MCP server hands its
/// operator a token that works at all the others - with the client having done everything right.
/// </para>
/// </remarks>
public interface IResourceRegistry
{
    /// <summary>
    /// Resolve a requested resource, or <see langword="null"/>.
    /// </summary>
    /// <remarks>
    /// <b>Unknown and not-permitted-for-this-client both return <see langword="null"/>, and the
    /// caller reports them identically.</b> Distinguishing them tells an attacker which resource
    /// identifiers exist, which is an enumeration oracle over the customer's internal service
    /// topology.
    /// <para>
    /// <b>The identifier returned need not be the one requested.</b> It is what the grant records
    /// and what <c>aud</c> carries, so a registry that knows a requested value as another spelling
    /// of a registered resource (<see cref="ResourceRegistration.Aliases"/>) returns the
    /// registration's identifier. The token endpoint relies on that: a <c>resource</c> outside a
    /// grant is served when this method resolves it to a resource inside the grant, and refused
    /// otherwise, exactly as before.
    /// </para>
    /// </remarks>
    ValueTask<ResourceIdentifier?> ResolveAsync(
        RequestedResource requested, ClientRecord client, CancellationToken cancellationToken);

    /// <summary>
    /// The resource to use when a request names none.
    /// </summary>
    /// <remarks>
    /// A-02: consulted <b>only</b> when <c>resource</c> is absent, never as a fallback when one was
    /// sent and did not resolve. Returning <see langword="null"/> when more than one resource is
    /// registered is correct - silently picking one would make the audience depend on registration
    /// order.
    /// </remarks>
    ValueTask<ResourceIdentifier?> DefaultForAsync(ClientRecord client, CancellationToken cancellationToken);

    /// <summary>Everything registered, for the metadata document and the doctor.</summary>
    ValueTask<IReadOnlyList<ResourceRegistration>> AllAsync(CancellationToken cancellationToken);

    /// <summary>
    /// The resource a request that is <b>only</b> signing somebody in should be audienced at,
    /// or <see langword="null"/> if this server nominates none.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Separate from <see cref="DefaultForAsync"/> because the question is different.</b> That
    /// one asks "is there one unambiguous resource here", and A-02 answers no as soon as there are
    /// two - picking one would make the audience of every token depend on dictionary order. This
    /// one asks something narrower: a request carrying nothing but OIDC's own scopes is not asking
    /// to reach a protected resource at all, it is asking who the user is, and the answer to *that*
    /// is not ambiguous however many resources are registered.
    /// </para>
    /// <para>
    /// <b>The caller must have established that the scope set is purely OIDC before calling this.</b>
    /// An implementation cannot check it - it is handed a client, not a scope set - so the guarantee
    /// lives at the call site. Calling it for a request that asks for anything else would hand that
    /// request an audience it did not name, which is the confused-deputy problem RFC 8707 exists to
    /// prevent.
    /// </para>
    /// <para>
    /// A default member returning <see langword="null"/>: a registry that has no opinion behaves
    /// exactly as it did before this existed, and no implementation outside this repository has to
    /// change to keep compiling.
    /// </para>
    /// </remarks>
    /// <param name="client">The client asking.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The resource, or <see langword="null"/>.</returns>
    ValueTask<ResourceIdentifier?> DefaultForOidcAsync(
        ClientRecord client, CancellationToken cancellationToken) =>
        ValueTask.FromResult<ResourceIdentifier?>(null);
}
