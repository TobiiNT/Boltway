using Boltway.OAuth.Net;

namespace Boltway.Broker.Approvals;

/// <summary>
/// Approvals (S-80): where the broker's approval page is, how an approver signs in, and how long a
/// request waits. Decision record section 4.5.
/// </summary>
/// <remarks>
/// <para>
/// <b>Off unless set.</b> Approvals are on when any member below is set, and then every required
/// one must be. A rule file with an <c>approve</c> rule and approvals off is a failed start
/// (S-83), because the broker would hold requests nobody can approve.
/// </para>
/// <para>
/// <b>How an approver is identified.</b> Twice, and both must agree (S-80). First a sign-in at the
/// authorization server the broker already trusts, as a public client with PKCE
/// (<see cref="SignInClientId"/>), which gives the person's <c>sub</c>; the rule must name that
/// subject. Then a WebAuthn assertion over the request, from a passkey enrolled to that same
/// subject. The sign-in alone is a session, which a process acting as the person can hold; the
/// passkey alone would make the broker a second place that decides who a person is.
/// </para>
/// </remarks>
public sealed class ApprovalOptions
{
    /// <summary>
    /// The path of the page that adds a passkey, after <see cref="PublicOrigin"/>. A host's enrolment
    /// command builds its link from it.
    /// </summary>
    public const string EnrolmentPath = "/passkeys/add";

    /// <summary>
    /// The broker's origin as a browser serializes it: <c>https://broker.example.com</c>, lower-case,
    /// no path and no default port. The approval page's address, and the origin a passkey assertion
    /// must carry.
    /// </summary>
    public string? PublicOrigin { get; set; }

    /// <summary>
    /// The WebAuthn RP ID. The origin's host unless set; when set, the host or a parent domain of it.
    /// A passkey is bound to it, so changing it later strands every enrolled passkey.
    /// </summary>
    public string? RelyingPartyId { get; set; }

    /// <summary>
    /// The client id an approver signs in through at the authorization server: a public client (PKCE,
    /// no secret) whose redirect URI is <see cref="PublicOrigin"/> followed by
    /// <c>/sign-in/callback</c>, and which may use the <c>openid</c> scope.
    /// </summary>
    public string? SignInClientId { get; set; }

    /// <summary>The authorization endpoint. The issuer followed by <c>/authorize</c> unless set.</summary>
    public string? AuthorizationEndpoint { get; set; }

    /// <summary>The token endpoint. The issuer followed by <c>/token</c> unless set.</summary>
    public string? TokenEndpoint { get; set; }

    /// <summary>How long a request waits for a signature, and for its client to collect. Ten minutes.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>How old a challenge may be when it is signed. Three minutes, which is also the most allowed.</summary>
    public TimeSpan ChallengeLifetime { get; set; } = TimeSpan.FromMinutes(3);

    /// <summary>How long an approver's sign-in at the broker lasts. Ten minutes.</summary>
    public TimeSpan SignInLifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// The most requests one client may have waiting at once. Ten. A client that asks for more is
    /// refused, so a client talked into asking repeatedly cannot bury its approver in requests.
    /// </summary>
    public int MaxPendingPerClient { get; set; } = 10;

    /// <summary>Whether any member was set, which turns approvals on.</summary>
    internal bool IsConfigured =>
        !string.IsNullOrEmpty(PublicOrigin) || !string.IsNullOrEmpty(RelyingPartyId) || !string.IsNullOrEmpty(SignInClientId)
        || !string.IsNullOrEmpty(AuthorizationEndpoint) || !string.IsNullOrEmpty(TokenEndpoint);

    /// <summary>Every problem, by member, with the checked settings when there is none.</summary>
    internal List<(string Member, string Problem)> Check(string? issuer, out ApprovalSettings? settings)
    {
        settings = null;
        var problems = new List<(string, string)>();

        string? origin = null;
        string? host = null;

        if (string.IsNullOrEmpty(PublicOrigin))
        {
            problems.Add((nameof(PublicOrigin), "missing. Approvals need the address of the page an approver signs on."));
        }
        else if (!Uri.TryCreate(PublicOrigin, UriKind.Absolute, out var uri)
            || uri.Scheme != Uri.UriSchemeHttps
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.Equals(Serialize(uri), PublicOrigin, StringComparison.Ordinal))
        {
            // Compared with the browser's own serialization because that is what a passkey assertion
            // carries, byte for byte: a configured trailing slash or upper-case host would refuse
            // every approval with origin_mismatch.
            problems.Add((nameof(PublicOrigin), "must be an https origin written as a browser writes it: https://host, or "
                + "https://host:port for a port other than 443, lower-case, with no path, query or trailing slash."));
        }
        else
        {
            origin = PublicOrigin;
            host = uri.Host;
        }

        var rpId = string.IsNullOrEmpty(RelyingPartyId) ? host : RelyingPartyId;

        if (host is not null && rpId is not null
            && !string.Equals(rpId, host, StringComparison.Ordinal)
            && !host.EndsWith("." + rpId, StringComparison.Ordinal))
        {
            problems.Add((nameof(RelyingPartyId), "must be the origin's host or a parent domain of it; a browser refuses any other."));
        }

        if (string.IsNullOrEmpty(SignInClientId))
        {
            problems.Add((nameof(SignInClientId), "missing. An approver signs in at the authorization server through this client."));
        }

        var trimmed = issuer?.TrimEnd('/');
        var authorize = Endpoint(nameof(AuthorizationEndpoint), AuthorizationEndpoint, trimmed + "/authorize", problems);
        var token = Endpoint(nameof(TokenEndpoint), TokenEndpoint, trimmed + "/token", problems);

        if (Lifetime < TimeSpan.FromMinutes(1) || Lifetime > TimeSpan.FromHours(1))
        {
            problems.Add((nameof(Lifetime), "must be between one minute and one hour."));
        }

        if (ChallengeLifetime <= TimeSpan.Zero || ChallengeLifetime > TimeSpan.FromMinutes(3))
        {
            problems.Add((nameof(ChallengeLifetime), "must be more than zero and at most three minutes (S-80)."));
        }

        if (SignInLifetime < TimeSpan.FromMinutes(1) || SignInLifetime > TimeSpan.FromHours(1))
        {
            problems.Add((nameof(SignInLifetime), "must be between one minute and one hour."));
        }

        if (MaxPendingPerClient is < 1 or > 1000)
        {
            problems.Add((nameof(MaxPendingPerClient), "must be between 1 and 1000."));
        }

        // A missing endpoint with no problem of its own is a fallback from an issuer that is not
        // usable, which the broker's own check reports.
        if (problems.Count == 0 && authorize is { } authorizeUrl && token is { } tokenUrl)
        {
            settings = new ApprovalSettings(
                origin!, rpId!, SignInClientId!, authorizeUrl, tokenUrl,
                Lifetime, ChallengeLifetime, SignInLifetime, MaxPendingPerClient);
        }

        return problems;
    }

    private static AbsoluteHttpsUrl? Endpoint(string member, string? value, string fallback, List<(string, string)> problems)
    {
        var chosen = string.IsNullOrEmpty(value) ? fallback : value;

        if (AbsoluteHttpsUrl.TryCreate(chosen, out var url))
        {
            return url;
        }

        // Only worth a line of its own when it was set; a fallback from a bad issuer is the issuer's
        // problem, which is already in the list.
        if (!string.IsNullOrEmpty(value))
        {
            problems.Add((member, "is not an absolute https URL."));
        }

        return null;
    }

    private static string Serialize(Uri uri) =>
        uri.IsDefaultPort ? $"https://{uri.IdnHost}" : $"https://{uri.IdnHost}:{uri.Port}";
}

/// <summary>Checked approval settings.</summary>
internal sealed record ApprovalSettings(
    string Origin,
    string RelyingPartyId,
    string SignInClientId,
    AbsoluteHttpsUrl AuthorizationEndpoint,
    AbsoluteHttpsUrl TokenEndpoint,
    TimeSpan Lifetime,
    TimeSpan ChallengeLifetime,
    TimeSpan SignInLifetime,
    int MaxPendingPerClient)
{
    /// <summary>Where the approver signs in and comes back to.</summary>
    internal string CallbackUrl => Origin + ApprovalEndpoints.CallbackPath;

    /// <summary>The page for one approval.</summary>
    internal string ApprovalUrl(string approvalId) => Origin + "/approve/" + approvalId;
}
