using System.Globalization;
using Boltway.OAuth.Net;

namespace Boltway.Broker.GitHub;

/// <summary>
/// The GitHub App the broker mints installation tokens as. Every member is checked at startup,
/// with every other setting (S-83).
/// </summary>
/// <remarks>
/// Statements about GitHub here are from its documentation as read on 2026-12-04, not measured
/// against GitHub: the decision record's rule for anything about a third party's API.
/// </remarks>
public sealed class GitHubAppOptions
{
    /// <summary>The API every github.com App talks to, and the default of <see cref="ApiBaseUrl"/>.</summary>
    public const string DefaultApiBaseUrl = "https://api.github.com";

    /// <summary>The default of <see cref="MaxResponseBytes"/>: 1 MiB.</summary>
    public const int DefaultMaxResponseBytes = 1024 * 1024;

    /// <summary>
    /// The longest <see cref="JwtLifetime"/> accepted: GitHub documents that an App's JWT may expire
    /// no more than ten minutes into the future (documentation, not measured).
    /// </summary>
    public static readonly TimeSpan MaxJwtLifetime = TimeSpan.FromMinutes(10);

    /// <summary>
    /// How far before now the JWT's <c>iat</c> is set. GitHub's documentation advises sixty seconds,
    /// to absorb a clock on this host that runs ahead of GitHub's (documentation, not measured).
    /// </summary>
    public static readonly TimeSpan IssuedAtBackdate = TimeSpan.FromSeconds(60);

    /// <summary>The App's numeric ID, the JWT's <c>iss</c>. Required; digits only.</summary>
    public string? AppId { get; set; }

    /// <summary>
    /// The numeric ID of the App's installation whose tokens are minted. Required; digits only,
    /// because it is a segment of the URL the broker posts to.
    /// </summary>
    public string? InstallationId { get; set; }

    /// <summary>
    /// The id the App's private key is read by, through the registered <c>ISecretSource</c>: a file
    /// name, with the host's file source. Required. Read on every mint, never at startup.
    /// </summary>
    public string? PrivateKeySecretId { get; set; }

    /// <summary>
    /// The REST API's base URL, <see cref="DefaultApiBaseUrl"/> unless set. A GitHub Enterprise
    /// Server deployment sets its own, which GitHub documents as <c>https://HOST/api/v3</c>
    /// (documentation, not measured). An <c>https</c> URL with no query; a trailing <c>/</c> is
    /// dropped. Configuration only: nothing in a request can change where the broker posts.
    /// </summary>
    public string ApiBaseUrl { get; set; } = DefaultApiBaseUrl;

    /// <summary>
    /// How long after now the App's JWT expires: five minutes unless set, and at most
    /// <see cref="MaxJwtLifetime"/>.
    /// </summary>
    /// <remarks>
    /// Five rather than the ten GitHub allows, because the JWT is spent on one request the moment it
    /// is signed, and anyone who saw it could mint installation tokens until it expires. Five still
    /// leaves room both ways: a host clock up to five minutes ahead of GitHub's keeps <c>exp</c>
    /// inside GitHub's ten, and one up to five minutes behind still has an unexpired token.
    /// </remarks>
    public TimeSpan JwtLifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Cap on the bytes read from GitHub's answer: <see cref="DefaultMaxResponseBytes"/> unless set.
    /// </summary>
    /// <remarks>
    /// Larger than the guarded transport's 16 KiB token-response default, because GitHub documents
    /// its answer as carrying a whole repository object for every repository the token covers
    /// (documentation, not measured). An answer over the cap is refused, never truncated, and the
    /// refusal says so.
    /// </remarks>
    public int MaxResponseBytes { get; set; } = DefaultMaxResponseBytes;

    /// <summary>Every problem, by member name, and the token URL when there is none.</summary>
    internal List<(string Member, string Problem)> Check(out GitHubAppSettings? settings)
    {
        settings = null;
        var problems = new List<(string, string)>();

        CheckNumericId(nameof(AppId), AppId, problems);
        CheckNumericId(nameof(InstallationId), InstallationId, problems);

        if (string.IsNullOrEmpty(PrivateKeySecretId))
        {
            problems.Add((nameof(PrivateKeySecretId), "missing. It names the secret holding the App's private key."));
        }

        var baseUrl = ApiBaseUrl?.TrimEnd('/');

        if (string.IsNullOrEmpty(baseUrl) || !AbsoluteHttpsUrl.TryCreate(baseUrl, out _))
        {
            problems.Add((nameof(ApiBaseUrl), "not an absolute https URL."));
        }
        else if (baseUrl.Contains('?', StringComparison.Ordinal) || baseUrl.Contains('#', StringComparison.Ordinal))
        {
            problems.Add((nameof(ApiBaseUrl), "has a query or a fragment, and the token path is appended to it."));
        }

        if (JwtLifetime <= TimeSpan.Zero || JwtLifetime > MaxJwtLifetime)
        {
            problems.Add((nameof(JwtLifetime), $"must be more than zero and at most {MaxJwtLifetime.TotalMinutes.ToString(CultureInfo.InvariantCulture)} minutes, the most GitHub documents accepting."));
        }

        if (MaxResponseBytes <= 0)
        {
            problems.Add((nameof(MaxResponseBytes), "must be more than zero."));
        }

        if (problems.Count > 0)
        {
            return problems;
        }

        if (!AbsoluteHttpsUrl.TryCreate($"{baseUrl}/app/installations/{InstallationId}/access_tokens", out var tokenUrl))
        {
            problems.Add((nameof(ApiBaseUrl), "with the token path appended is not a usable https URL."));
            return problems;
        }

        settings = new GitHubAppSettings(AppId!, PrivateKeySecretId!, tokenUrl, JwtLifetime, MaxResponseBytes);
        return problems;
    }

    private static void CheckNumericId(string member, string? value, List<(string, string)> problems)
    {
        if (string.IsNullOrEmpty(value))
        {
            problems.Add((member, "missing."));
        }
        else if (value.Length > 19 || !value.All(char.IsAsciiDigit))
        {
            // Digits only, compared on the raw string (S-75): no sign, no padding, no whitespace.
            problems.Add((member, "must be the numeric ID GitHub shows, digits only."));
        }
    }
}

/// <summary>The checked, immutable form of <see cref="GitHubAppOptions"/> the mint path reads.</summary>
internal sealed record GitHubAppSettings(
    string AppId,
    string PrivateKeySecretId,
    AbsoluteHttpsUrl TokenUrl,
    TimeSpan JwtLifetime,
    int MaxResponseBytes);
