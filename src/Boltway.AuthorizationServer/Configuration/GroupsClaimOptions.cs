namespace Boltway.AuthorizationServer.Configuration;

/// <summary>
/// The groups claim: every group the subject belongs to, directly or through nesting, flattened into
/// one array in the access token and, when asked for, the ID token. Off by default.
/// </summary>
/// <remarks>
/// <para>
/// <b>Off by default, so turning this server's version up changes no token anybody already
/// issues.</b> A resource server written against today's tokens has never seen the claim, and one
/// that maps unknown claims onto its own model would start doing something with it on the day of an
/// upgrade nobody connected to it. Groups are also data a deployment has to populate before the
/// claim says anything true; switched on over an empty directory it would tell every resource server
/// that everybody belongs to nothing.
/// </para>
/// <para>
/// <b>The values are group names, never an internal id.</b> A name is the stable key an
/// administrator chose (<c>GroupDefinition.Name</c>), so a resource server matches it ordinally
/// against its own configuration with no lookup and no call back to this server. An id would need
/// a second request to mean anything, and a resource server that skipped it would be matching on
/// something no person ever wrote down.
/// </para>
/// <para>
/// <b>Over the limit refuses the token; it never truncates.</b> A truncated list is
/// indistinguishable from a complete one, and which groups fell off the end would decide what a
/// person may do somewhere else. The refusal is <c>invalid_grant</c> with the reason
/// <c>GroupClaimLimitExceeded</c> in the log, and it is raised before an authorization code is
/// redeemed or a refresh token rotated, so the credential the client holds is still good once an
/// administrator has fixed the membership.
/// </para>
/// <para>
/// <b>Removing somebody from a group takes effect at their next token, not before.</b> An access
/// token is signed rather than looked up, so one issued while they belonged says they belong until
/// it expires - up to <see cref="AuthorizationServerOptions.AccessTokenLifetime"/> late - unless the
/// resource server checks revocation or introspects. Revoking the person's sessions does not shorten
/// that window for an access token already issued; it stops the next refresh.
/// </para>
/// </remarks>
public sealed class GroupsClaimOptions
{
    /// <summary>The default claim name.</summary>
    /// <remarks>
    /// <c>groups</c>, because that is the name the widest set of resource servers already read it
    /// under; no registry this server could cite assigns one, so it is a convention, not a standard,
    /// and a deployment whose resource servers expect another name sets <see cref="ClaimName"/>.
    /// </remarks>
    public const string DefaultClaimName = "groups";

    /// <summary>The default limit on how many groups one token may carry.</summary>
    /// <remarks>
    /// One hundred: past any organisation a person can hold in their head, and small enough that a
    /// token stays well inside the header sizes common servers and proxies accept. Measured nowhere;
    /// it is a choice a deployment changes, not a number this server derived.
    /// </remarks>
    public const int DefaultMaxGroups = 100;

    /// <summary>The highest <see cref="MaxGroups"/> may be set to.</summary>
    /// <remarks>
    /// A token is sent on every request as a header. A thousand sixty-four-character names is about
    /// sixty-five kilobytes before encoding, already past what many servers and proxies accept, so a
    /// limit above it would only move the refusal from this server, which names it, to a proxy that
    /// answers a bare 431.
    /// </remarks>
    public const int MaxGroupsCeiling = 1000;

    /// <summary>Whether tokens carry the claim at all.</summary>
    public bool Enabled { get; set; }

    /// <summary>The claim's name. <see cref="DefaultClaimName"/> unless set.</summary>
    /// <remarks>
    /// Refused at startup when it names a protocol claim or one this server already writes, because
    /// two writers of one claim means one of them silently loses.
    /// </remarks>
    public string ClaimName { get; set; } = DefaultClaimName;

    /// <summary>
    /// The most groups one token may carry. <see cref="DefaultMaxGroups"/> unless set, between 1 and
    /// <see cref="MaxGroupsCeiling"/>.
    /// </summary>
    /// <remarks>
    /// Counts the flattened set: an account directly in one group that sits inside four others
    /// carries five.
    /// </remarks>
    public int MaxGroups { get; set; } = DefaultMaxGroups;

    /// <summary>Whether the ID token carries the claim as well as the access token. Off by default.</summary>
    /// <remarks>
    /// Off, because the ID token goes to the client, not to a resource server, and the reason
    /// <c>UserAccountClaims</c> keeps the role out of it applies: a client has no business routing on
    /// somebody's organisation. On, for a relying party that authorizes on the ID token alone - an
    /// identity-aware proxy is the usual case. On, the claim is also advertised in
    /// <c>claims_supported</c>, which describes what the ID token and <c>/userinfo</c> can carry.
    /// </remarks>
    public bool IncludeInIdToken { get; set; }

    /// <summary>
    /// Claims this one may not be named after: the protocol's own, and the ones this server already
    /// writes into a token.
    /// </summary>
    public static IReadOnlyList<string> ReservedClaimNames { get; } =
    [
        "iss", "aud", "sub", "exp", "iat", "nbf", "jti", "typ", "alg", "kid",
        "scope", "client_id", "gid", "cnf", "nonce", "at_hash", "auth_time",
        "preferred_username", "name", "email", "email_verified", "role", "permissions", "principal_kind",
    ];

    /// <summary>Check every setting, collecting all the problems.</summary>
    /// <param name="errors">Everything wrong.</param>
    /// <returns><see langword="true"/> when the settings are usable.</returns>
    /// <remarks>
    /// Checked whether or not <see cref="Enabled"/> is set, so switching the claim on cannot be what
    /// reveals a mistake made in the same configuration months earlier.
    /// </remarks>
    public bool TryValidate(out IReadOnlyList<string> errors)
    {
        var found = new List<string>();

        if (string.IsNullOrWhiteSpace(ClaimName))
        {
            found.Add("GroupsClaim.ClaimName is blank. Leave it unset for `groups`, or name the claim.");
        }
        else if (ClaimName.Any(char.IsWhiteSpace))
        {
            found.Add(
                $"GroupsClaim.ClaimName `{ClaimName}` carries whitespace. A resource server matches the "
                + "claim name exactly, so a space in it is a difference nobody can see.");
        }
        else if (ReservedClaimNames.Contains(ClaimName, StringComparer.Ordinal))
        {
            found.Add(
                $"GroupsClaim.ClaimName `{ClaimName}` is a claim this server already writes. Two writers "
                + "of one claim means one of them silently loses; name it something else.");
        }

        if (MaxGroups is < 1 or > MaxGroupsCeiling)
        {
            found.Add(
                $"GroupsClaim.MaxGroups is {MaxGroups}. It is between 1 and {MaxGroupsCeiling}: past that a "
                + "token is larger than many servers and proxies accept in a header, and the refusal "
                + "would come from them, unnamed, instead of from this server.");
        }

        errors = found;
        return found.Count == 0;
    }
}
