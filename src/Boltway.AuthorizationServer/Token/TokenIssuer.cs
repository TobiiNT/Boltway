using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Grants;
using Boltway.AuthorizationServer.Abstractions.Stores;
using Boltway.AuthorizationServer.Abstractions.Tokens;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Configuration;
using Boltway.OAuth.Primitives.Diagnostics;
using Boltway.OAuth.Primitives.Errors;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Scopes;
using Boltway.OAuth.Primitives.Secrets;
using Boltway.OAuth.Tokens;

namespace Boltway.AuthorizationServer.Token;

/// <summary>What a successful token request produced.</summary>
/// <param name="AccessToken">The <c>at+jwt</c>.</param>
/// <param name="ExpiresAt">When it expires, for <c>expires_in</c>.</param>
/// <param name="Scope">The scopes actually granted.</param>
/// <param name="RefreshToken">A refresh token, when <c>offline_access</c> was granted.</param>
/// <param name="IdToken">An ID token, when <c>openid</c> was granted.</param>
public sealed record IssuedTokens(
    MintedToken AccessToken,
    DateTimeOffset ExpiresAt,
    ScopeSet Scope,
    OpaqueSecret? RefreshToken,
    string? IdToken);

/// <summary>
/// Mints the tokens a grant produces. Shared by both grant handlers.
/// </summary>
/// <remarks>
/// <para>
/// One place, because the authorization-code path and the refresh path must produce
/// <i>indistinguishable</i> tokens. A client that gets a differently-shaped token after a refresh -
/// a missing claim, a different audience, an ID token that appears only on first issue - breaks
/// hours after connecting, and the report is "it stopped working overnight".
/// </para>
/// <para>
/// The audience is a single <see cref="ResourceIdentifier"/> because
/// <see cref="AccessTokenDescriptor"/> takes one. That is a deliberate reading of RFC 8707 §2.2,
/// which permits an authorization server to refuse a request naming several resources: a token
/// valid at two resources is one that either of them can replay at the other, and the whole point
/// of resource indicators is that a compromised MCP server does not hold a token that works
/// elsewhere. A request that names more than one is refused rather than served with a multi-valued
/// <c>aud</c>.
/// </para>
/// </remarks>
public sealed class TokenIssuer(
    JwtTokenMinter minter,
    SigningKeyRing keyRing,
    IRefreshTokenStore refreshTokens,
    AuthorizationServerOptions options,
    TimeProvider timeProvider,
    IAccessTokenClaims? subjectClaims,
    IUserStore? users,
    IGroupStore? groups)
{
    /// <summary>
    /// The constructor of 0.5.x, kept so that a consumer compiled against it still links: it reads
    /// no account, so a client marked <see cref="ClientRecord.IdTokenCarriesEmail"/> gets an ID token
    /// without the address. The registration in <c>AddBoltwayAuthorizationServer</c> uses the other one.
    /// </summary>
    public TokenIssuer(
        JwtTokenMinter minter,
        SigningKeyRing keyRing,
        IRefreshTokenStore refreshTokens,
        AuthorizationServerOptions options,
        TimeProvider timeProvider,
        IAccessTokenClaims? subjectClaims = null)
        : this(minter, keyRing, refreshTokens, options, timeProvider, subjectClaims, users: null, groups: null)
    {
    }

    /// <summary>
    /// The constructor of 0.6.x, kept so that a consumer compiled against it still links: it has no
    /// group store, so its tokens never carry the groups claim whatever
    /// <see cref="AuthorizationServerOptions.GroupsClaim"/> says. The registration in
    /// <c>AddBoltwayAuthorizationServer</c> uses the primary one.
    /// </summary>
    public TokenIssuer(
        JwtTokenMinter minter,
        SigningKeyRing keyRing,
        IRefreshTokenStore refreshTokens,
        AuthorizationServerOptions options,
        TimeProvider timeProvider,
        IAccessTokenClaims? subjectClaims,
        IUserStore? users)
        : this(minter, keyRing, refreshTokens, options, timeProvider, subjectClaims, users, groups: null)
    {
    }

    private readonly JwtTokenMinter _minter = minter ?? throw new ArgumentNullException(nameof(minter));
    private readonly SigningKeyRing _keyRing = keyRing ?? throw new ArgumentNullException(nameof(keyRing));
    private readonly IRefreshTokenStore _refreshTokens = refreshTokens ?? throw new ArgumentNullException(nameof(refreshTokens));
    private readonly AuthorizationServerOptions _options = options ?? throw new ArgumentNullException(nameof(options));
    private readonly TimeProvider _time = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));

    // Optional, and null is the shipped default: an access token that says nothing about the
    // subject beyond its identifier is the correct thing to hand a resource server that only needs
    // to know the request is authorised. A deployment whose resource servers record *who* did
    // something registers one - see UserAccountClaims.
    private readonly IAccessTokenClaims? _subjectClaims = subjectClaims;

    // Read for a client marked IdTokenCarriesEmail when the grant covers `email`, and for the realm
    // whose groups the groups claim reads. Every other token is built from the grant alone.
    private readonly IUserStore? _users = users;

    // Read only while GroupsClaim.Enabled; startup refuses that switch without one registered.
    private readonly IGroupStore? _groups = groups;

    /// <summary>The scope that releases the address, here as on <c>/userinfo</c>.</summary>
    private const string EmailScope = "email";

    /// <summary>
    /// The scope that makes a refresh token appear.
    /// </summary>
    /// <remarks>
    /// Claude appends this to its authorization request only when the metadata advertises it, and
    /// without a refresh token every connection ends when the first access token expires.
    /// </remarks>
    public const string OfflineAccessScope = "offline_access";

    /// <summary>Issue for a freshly redeemed authorization code: a new refresh family.</summary>
    /// <exception cref="InvalidOperationException">
    /// The subject belongs to more groups than <see cref="GroupsClaimOptions.MaxGroups"/> allows. The
    /// grant handlers check that before redeeming anything; a caller outside them meets it here.
    /// </exception>
    public async Task<IssuedTokens> IssueForCodeAsync(
        GrantRecord grant,
        ClientRecord client,
        ResourceIdentifier audience,
        ScopeSet scope,
        string? nonce,
        DateTimeOffset authTime,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(grant);

        return await IssueForCodeAsync(
            grant, client, audience, scope, nonce, authTime,
            Issuable(await GroupsAsync(grant.Subject, cancellationToken)), cancellationToken);
    }

    /// <summary>The same, with the groups already resolved by the caller.</summary>
    internal async Task<IssuedTokens> IssueForCodeAsync(
        GrantRecord grant,
        ClientRecord client,
        ResourceIdentifier audience,
        ScopeSet scope,
        string? nonce,
        DateTimeOffset authTime,
        GroupClaim groups,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(grant);

        var now = _time.GetUtcNow();
        OpaqueSecret? refresh = null;

        if (scope.Contains(OfflineAccessScope))
        {
            var secret = OpaqueSecret.Generate(TokenPurpose.RefreshToken);

            await _refreshTokens.StoreAsync(
                new RefreshTokenRecord(
                    TokenHash: Sha256Hash.Of(secret),
                    GrantId: grant.GrantId,

                    // A family per code redemption. Reuse detection revokes a family, so scoping it
                    // to the grant instead would make one leaked token kill every session the user
                    // has with that client - including the ones on other devices that did nothing
                    // wrong.
                    FamilyId: Guid.NewGuid().ToString("N"),
                    Generation: 0,
                    PredecessorHash: null,
                    SuccessorHash: null,
                    IssuedAt: now,
                    ExpiresAt: now + _options.RefreshTokenLifetime),
                cancellationToken);

            refresh = secret;
        }

        return await MintAsync(grant, client, audience, scope, nonce, authTime, refresh, now, groups, cancellationToken);
    }

    /// <summary>Issue for a rotated refresh token: the successor is already persisted by the store.</summary>
    /// <remarks>
    /// Asynchronous because the claims mapper is. It was synchronous when nothing on this path
    /// reached a store, and keeping it that way would have meant blocking on the mapper here and
    /// awaiting it on the code path - two ways of calling the same thing, which is how one of them
    /// ends up deadlocking on a synchronization context nobody remembered was there.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    /// The subject belongs to more groups than <see cref="GroupsClaimOptions.MaxGroups"/> allows.
    /// </exception>
    public async Task<IssuedTokens> IssueForRefreshAsync(
        GrantRecord grant,
        ClientRecord client,
        ResourceIdentifier audience,
        ScopeSet scope,
        DateTimeOffset authTime,
        OpaqueSecret successor,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(grant);

        return await IssueForRefreshAsync(
            grant, client, audience, scope, authTime, successor,
            Issuable(await GroupsAsync(grant.Subject, cancellationToken)), cancellationToken);
    }

    /// <summary>The same, with the groups already resolved by the caller.</summary>
    internal Task<IssuedTokens> IssueForRefreshAsync(
        GrantRecord grant,
        ClientRecord client,
        ResourceIdentifier audience,
        ScopeSet scope,
        DateTimeOffset authTime,
        OpaqueSecret successor,
        GroupClaim groups,
        CancellationToken cancellationToken) =>
        MintAsync(
            grant,
            client,
            audience,
            scope,

            // No nonce on a refresh. OIDC Core §12.2: the ID token from a refresh "MUST NOT have a
            // nonce Claim" unless the original request carried one - and echoing a stale nonce is
            // worse than omitting it, because the client's replay check compares against a value it
            // has long since discarded.
            nonce: null,
            authTime,
            successor,
            _time.GetUtcNow(),
            groups,
            cancellationToken);

    /// <summary>Issue for a service account: no refresh token, no nonce, no ID token.</summary>
    /// <remarks>
    /// <para>
    /// A third entry point rather than a flag on one of the others, because what it omits is the
    /// part that would be wrong to reach by accident. <c>refresh: null</c> is not an optimisation
    /// here - RFC 6749 §4.4.3 says a refresh token SHOULD NOT be issued for this grant, and the
    /// reason applies exactly: the client already holds a credential that mints access tokens
    /// whenever it likes, so a refresh token is a second long-lived secret protecting nothing.
    /// </para>
    /// <para>
    /// It still goes through <see cref="MintAsync"/>, which is the point of that method existing.
    /// The access token a service account gets must be shaped exactly like the one a person gets -
    /// same claims mapper, same audience handling, same lifetime - because a resource server that
    /// had to tell them apart would be a resource server with two authorization paths, and the
    /// second one is always the one nobody tests.
    /// </para>
    /// <para>
    /// <b><c>principal_kind</c> does not change that, and is not a way to tell the grants apart.</b>
    /// <c>UserAccountClaims</c> writes it for an account an administrator marked a service, from the
    /// account, on every grant - so a service account signing in through <c>/authorize</c> carries it
    /// too, and a person's client-credentials token, if an administrator gave a person one, does not.
    /// It tells a resource server what kind of principal to provision for a subject it has not seen,
    /// and it authorizes nothing: scope and the owner's entitlement decide what this token may do,
    /// exactly as they do for every other token. A resource server that branched an authorization
    /// decision on it would be building the second path this paragraph is about.
    /// </para>
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    /// The owner belongs to more groups than <see cref="GroupsClaimOptions.MaxGroups"/> allows.
    /// </exception>
    public async Task<IssuedTokens> IssueForClientCredentialsAsync(
        GrantRecord grant,
        ClientRecord client,
        ResourceIdentifier audience,
        ScopeSet scope,
        DateTimeOffset authTime,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(grant);

        return await IssueForClientCredentialsAsync(
            grant, client, audience, scope, authTime,
            Issuable(await GroupsAsync(grant.Subject, cancellationToken)), cancellationToken);
    }

    /// <summary>The same, with the groups already resolved by the caller.</summary>
    internal Task<IssuedTokens> IssueForClientCredentialsAsync(
        GrantRecord grant,
        ClientRecord client,
        ResourceIdentifier audience,
        ScopeSet scope,
        DateTimeOffset authTime,
        GroupClaim groups,
        CancellationToken cancellationToken) =>
        MintAsync(
            grant,
            client,
            audience,
            scope,

            // No nonce: a nonce binds an ID token to an authorization request that a browser made,
            // and there was no browser and no request to bind to.
            nonce: null,
            authTime,
            refresh: null,
            _time.GetUtcNow(),
            groups,
            cancellationToken);

    private async Task<IssuedTokens> MintAsync(
        GrantRecord grant,
        ClientRecord client,
        ResourceIdentifier audience,
        ScopeSet scope,
        string? nonce,
        DateTimeOffset authTime,
        OpaqueSecret? refresh,
        DateTimeOffset now,
        GroupClaim groups,
        CancellationToken cancellationToken)
    {
        if (groups.Refusal is { } refused)
        {
            // Unreachable through the grant handlers, which return the refusal before calling here;
            // a caller that resolved the groups itself and ignored the answer meets it as a throw
            // rather than as a token carrying a list somebody decided was too long.
            throw new InvalidOperationException(refused.Description + " " + refused.PrivateDetail);
        }

        var expiresAt = now + _options.AccessTokenLifetime;
        var key = _keyRing.ActiveKey(_options.TokenSigningAlgorithm);

        // Here rather than in either caller, because this method exists to make the two paths
        // produce indistinguishable tokens. A mapper called only on the authorization-code path
        // would give a client a token carrying a name for an hour and then, after the first
        // refresh, one without - the "it stopped working overnight" failure this class's remarks
        // are about, in the shape that is hardest to attribute.
        var extra = WithGroups(
            _subjectClaims is null ? null : await _subjectClaims.ForAsync(grant.Subject, scope, cancellationToken),
            groups);

        var access = _minter.MintAccessToken(
            new AccessTokenDescriptor(
                Issuer: _options.ValidatedIssuer,
                Audience: audience,
                Subject: grant.Subject,
                ClientId: client.ClientId,
                GrantId: grant.GrantId,
                Scope: scope,
                IssuedAt: now,
                ExpiresAt: expiresAt,
                JwtId: Guid.NewGuid().ToString("N"),
                AuthTime: authTime,

                // Not passed to the ID token below. The two go to different holders - an access
                // token to the resource server, an ID token to the client - and a mapper written
                // for one is not consent to release the same claims to the other. OIDC's own
                // channel for that is the `profile`/`email` claims in an ID token or /userinfo,
                // and neither is what this seam is.
                Extra: extra),
            key);

        string? idToken = null;

        // OIDC only when the user asked for it. Both vendors' MCP clients omit `openid` entirely,
        // and minting an ID token they did not request would hand them a second credential to
        // mishandle for no benefit.
        if (scope.Contains("openid"))
        {
            var idClaims = await IdTokenClaimsAsync(grant, client, scope, cancellationToken);

            // Only when the deployment asked: the ID token goes to the client, and GroupsClaimOptions
            // says why a client is not the default audience for somebody's organisation.
            if (_options.GroupsClaim.IncludeInIdToken)
            {
                idClaims = WithGroups(idClaims, groups);
            }

            idToken = _minter.MintIdToken(
                new IdTokenDescriptor(
                    Issuer: _options.ValidatedIssuer,
                    Audience: client.ClientId,
                    Subject: grant.Subject,
                    IssuedAt: now,
                    ExpiresAt: expiresAt,
                    AuthTime: authTime,
                    Nonce: nonce,

                    // OIDC Core §3.1.3.6: at_hash is REQUIRED when an ID token is issued alongside
                    // an access token in this flow. It is what lets the client detect an access
                    // token substituted for one issued to a different session.
                    AccessTokenHash: JwtTokenMinter.ComputeAccessTokenHash(access.Wire),
                    Extra: idClaims),
                key).Wire;
        }

        return new IssuedTokens(access, expiresAt, scope, refresh, idToken);
    }

    /// <summary>
    /// The groups a token for this subject would carry, or the refusal when there are more than the
    /// deployment allows.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Internal and separate from minting so a grant handler can ask <b>before</b> it spends
    /// anything: an authorization code redeemed, or a refresh token rotated, for a token that is then
    /// refused, leaves the client holding a credential that is already gone when the membership is
    /// fixed. Asked first, the refusal costs nothing and the same credential works afterwards.
    /// </para>
    /// <para>
    /// The realm is the account's own, as it is for roles in <c>UserAccountClaims</c>. An account
    /// gone since sign-in gives a token without the claim, for the reason that mapper gives: a
    /// tidy-up must not become an outage on a path that has nothing to do with it.
    /// </para>
    /// </remarks>
    internal async Task<GroupClaim> GroupsAsync(SubjectId subject, CancellationToken cancellationToken)
    {
        var settings = _options.GroupsClaim;

        if (!settings.Enabled || _groups is null || _users is null)
        {
            return GroupClaim.Off;
        }

        if (await _users.FindBySubjectAsync(subject, cancellationToken) is not { } account)
        {
            return GroupClaim.Off;
        }

        var names = await _groups
            .FindGroupsOfAsync(account.Realm, GroupMember.User(subject), cancellationToken)
            .ConfigureAwait(false);

        if (names.Count > settings.MaxGroups)
        {
            // invalid_grant, because the token endpoint has no closer code: the grant is sound and
            // the account is not something this server will describe in a token as it stands. The
            // count and the limit go to the log; the client is told only which rule refused, since
            // how many groups somebody is in is the deployment's to know.
            return new GroupClaim(
                null,
                Rejection.Of(
                    ReasonCode.GroupClaimLimitExceeded,
                    OAuthErrorCode.InvalidGrant,
                    "The account belongs to more groups than this server puts in a token.",
                    $"subject={subject.Value}; groups={names.Count}; limit={settings.MaxGroups}"));
        }

        return new GroupClaim(names, null);
    }

    /// <summary>The groups, or the exception a public entry point raises for a refusal.</summary>
    private static GroupClaim Issuable(GroupClaim groups) =>
        groups.Refusal is { } refused
            ? throw new InvalidOperationException(refused.Description + " " + refused.PrivateDetail)
            : groups;

    /// <summary>A token's extra claims with the groups claim added, when there is one to add.</summary>
    /// <remarks>
    /// Refused rather than overwritten when the claims mapper already wrote a claim of that name.
    /// Startup refuses the names this server's own mapper writes; a deployment's own mapper is the
    /// case left, and two writers of one claim means one of them silently loses.
    /// </remarks>
    private IReadOnlyDictionary<string, object?>? WithGroups(
        IReadOnlyDictionary<string, object?>? claims, GroupClaim groups)
    {
        if (groups.Names is not { } names)
        {
            return claims;
        }

        var name = _options.GroupsClaim.ClaimName;

        if (claims is not null && claims.ContainsKey(name))
        {
            throw new InvalidOperationException(
                $"The claims mapper wrote `{name}`, which GroupsClaim.ClaimName also names. Rename one of "
                + "them; a token cannot carry two answers to one claim.");
        }

        var merged = claims is null
            ? new Dictionary<string, object?>(StringComparer.Ordinal)
            : new Dictionary<string, object?>(claims, StringComparer.Ordinal);

        // An array always, empty included. Absent means this server did not say; empty means it
        // looked and found none - and a resource server must be able to tell those apart.
        merged[name] = names;

        return merged;
    }

    /// <summary>
    /// The address for a client marked <see cref="ClientRecord.IdTokenCarriesEmail"/> whose grant
    /// covers <c>email</c>; null for every other ID token.
    /// </summary>
    /// <remarks>
    /// Here, so the code exchange and the refresh build the same ID token. Read from the directory
    /// on each issue rather than stored on the grant, as <c>/userinfo</c> reads it: an address
    /// changed or removed reaches the client at its next token, not never. An account gone since
    /// sign-in gives an ID token without the address rather than a failed exchange, for the reason
    /// <see cref="UserAccountClaims"/> gives.
    /// </remarks>
    private async ValueTask<IReadOnlyDictionary<string, object?>?> IdTokenClaimsAsync(
        GrantRecord grant, ClientRecord client, ScopeSet scope, CancellationToken cancellationToken)
    {
        if (_users is null)
        {
            return null;
        }

        var account = await _users.FindBySubjectAsync(grant.Subject, cancellationToken);

        if (account is null)
        {
            return null;
        }

        var claims = new Dictionary<string, object?>(StringComparer.Ordinal);

        // The name an account is shown by, whatever the client asked for: it is what a relying party
        // puts at the top of its own page, and it is no more than the access token already says. Not
        // gated on a scope or on the email flag below, because it is not an address and a client has
        // to be able to greet the person it just signed in. Left out when there is none, never
        // replaced by the handle.
        if (account.DisplayName is { Length: > 0 } name)
        {
            claims[UserAccountClaims.NameClaim] = name;
        }

        if (client.IdTokenCarriesEmail && scope.Contains(EmailScope) && account.Email is { Length: > 0 } email)
        {
            claims["email"] = email;

            // Never alone, as in the access token: absent reads as false to some relying parties and
            // as unknown to others.
            claims["email_verified"] = account.EmailVerified;
        }

        return claims.Count == 0 ? null : claims;
    }
}

/// <summary>What the groups claim of one token will be.</summary>
/// <param name="Names">The groups, or <see langword="null"/> when the claim is not written.</param>
/// <param name="Refusal">Why no token may be issued, or <see langword="null"/>.</param>
internal sealed record GroupClaim(IReadOnlyList<string>? Names, Rejection? Refusal)
{
    /// <summary>No claim: the switch is off, or there is no account to describe.</summary>
    internal static GroupClaim Off { get; } = new(null, null);
}
