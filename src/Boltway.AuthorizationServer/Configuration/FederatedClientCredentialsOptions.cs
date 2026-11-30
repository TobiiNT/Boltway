using System.Collections.ObjectModel;
using Boltway.OAuth.Net;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.AuthorizationServer.Configuration;

/// <summary>
/// Federated client credentials: a confidential client authenticates at <c>/token</c> with a
/// short-lived JWT minted by an external issuer the deployment trusts for that client, instead of
/// with a secret or a key of its own. Off by default.
/// </summary>
/// <remarks>
/// <para>
/// <b>The case it exists for.</b> A CI system that mints an identity token per run can obtain an
/// access token through <c>client_credentials</c> without any long-lived secret being stored in the
/// CI system at all. The token proves "this run, of this pipeline, on this platform"; the
/// constraints below are what turn that into "this service account".
/// </para>
/// <para>
/// <b>Trust lives here and nowhere else.</b> Which issuers a client may present, and what their
/// tokens must say, is the deployment's decision, made in configuration. Nothing a client sends or
/// publishes - a CIMD document included - can add an issuer, because a client that could name its
/// own trusted issuer could name one it controls.
/// </para>
/// <para>
/// <b>On the wire it is RFC 7521/7523 client authentication:</b>
/// <c>client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer</c> with the
/// external token as <c>client_assertion</c> and the client's own <c>client_id</c>. It is not RFC
/// 8693 token exchange; <c>docs/decisions/federated-client-credentials-2026-11.md</c> says why.
/// </para>
/// </remarks>
public sealed class FederatedClientCredentialsOptions
{
    /// <summary>The algorithms a trusted issuer may sign with, if configured. All asymmetric.</summary>
    /// <remarks>
    /// Closed, and <c>none</c> and every HMAC are absent from it on purpose: an issuer's keys are
    /// published, so a symmetric algorithm would let anyone holding the public key mint a token.
    /// </remarks>
    public static IReadOnlyList<string> PermittedAlgorithms => OAuth.Tokens.Rfc9068ValidationParameters.FederatedAlgorithms;

    /// <summary>The longest <see cref="MaxTokenLifetime"/> may be set to.</summary>
    /// <remarks>
    /// The capability's whole promise is that no long-lived credential exists, so the ceiling is
    /// not configurable: an hour-long external token is already more than one CI run needs.
    /// </remarks>
    public static TimeSpan LifetimeCeiling { get; } = TimeSpan.FromHours(1);

    /// <summary>Claims a constraint may not name, because they are verified by other means.</summary>
    /// <remarks>
    /// A constraint on <c>iss</c> or <c>aud</c> would either restate a check that already runs or,
    /// worse, contradict it and read as the one in force.
    /// </remarks>
    public static IReadOnlyList<string> ReservedClaims { get; } = ["iss", "aud", "exp", "nbf", "iat", "jti"];

    /// <summary>Whether the capability is on.</summary>
    /// <remarks>
    /// One switch, so turning it off in an incident is one value. Entries in <see cref="Clients"/>
    /// are still validated while it is off, so turning it back on cannot surprise anybody.
    /// </remarks>
    public bool Enabled { get; set; }

    /// <summary>
    /// The value a federated token's <c>aud</c> must equal, or <see langword="null"/> for this
    /// server's issuer.
    /// </summary>
    /// <remarks>
    /// Compared ordinally, and the token must carry exactly one audience. A token minted for this
    /// server and somebody else as well is a token somebody else can also accept.
    /// </remarks>
    public string? Audience { get; set; }

    /// <summary>The longest a federated token's own lifetime (<c>exp - iat</c>) may be.</summary>
    /// <remarks>
    /// <para>
    /// Ten minutes. Long enough for an issuer that mints a token at the start of a job and a job that
    /// asks for an access token a few minutes in; short enough that a token captured before its first
    /// use is worth little. A deployment whose issuer mints longer tokens raises it, up to
    /// <see cref="LifetimeCeiling"/>, and the refusal it gets until then names this setting.
    /// </para>
    /// <para>
    /// It also bounds the replay store: a row lives until its token expires.
    /// </para>
    /// </remarks>
    public TimeSpan MaxTokenLifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Clock tolerance on <c>exp</c>, <c>nbf</c> and the lifetime check.</summary>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Cap on a <c>jti</c> this server will record.</summary>
    /// <remarks>256, the width of the replay store's column. Refused rather than truncated.</remarks>
    public int MaxJwtIdLength { get; set; } = 256;

    /// <summary>The algorithms accepted, from <see cref="PermittedAlgorithms"/>.</summary>
    /// <remarks>
    /// RS256 and ES256 by default, the same pair this server verifies <c>private_key_jwt</c> with.
    /// </remarks>
    public IList<string> AllowedAlgorithms => _allowedAlgorithms;

    /// <summary>The clients that may authenticate this way, each with the issuers it trusts.</summary>
    public IList<FederatedClientTrust> Clients => _clients;

    private IList<string> _allowedAlgorithms = new List<string> { "RS256", "ES256" };
    private IList<FederatedClientTrust> _clients = new List<FederatedClientTrust>();

    /// <summary>The trust configured for this client, or <see langword="null"/>.</summary>
    internal FederatedClientTrust? Find(ClientIdentifier clientId) =>
        Clients.FirstOrDefault(c => string.Equals(c.ClientId, clientId.Value, StringComparison.Ordinal));

    /// <summary>The audience a token must name.</summary>
    internal string EffectiveAudience(IssuerString issuer) =>
        string.IsNullOrEmpty(Audience) ? issuer.Value : Audience;

    internal void Freeze()
    {
        _allowedAlgorithms = new ReadOnlyCollection<string>([.. _allowedAlgorithms]);

        foreach (var client in _clients)
        {
            client.Freeze();
        }

        _clients = new ReadOnlyCollection<FederatedClientTrust>([.. _clients]);
    }

    /// <summary>Validate. Collects every problem rather than the first.</summary>
    /// <param name="serverIssuer">This server's own issuer, which no trusted issuer may equal.</param>
    /// <param name="grantTypes">The grants this server offers.</param>
    /// <param name="errors">Every problem found.</param>
    internal bool TryValidate(string? serverIssuer, IList<string> grantTypes, out IReadOnlyList<string> errors)
    {
        List<string> problems = [];
        const string Name = "FederatedClientCredentials";

        if (Enabled && Clients.Count == 0)
        {
            problems.Add(
                $"{Name}.Enabled is true and no client is configured. Nothing could authenticate this "
                + "way, so the switch is either a mistake or half of a configuration.");
        }

        if (Enabled && !grantTypes.Contains("client_credentials", StringComparer.Ordinal))
        {
            problems.Add(
                $"{Name}.Enabled is true and 'client_credentials' is not in GrantTypesSupported. A "
                + "federated credential is accepted for that grant only, so without it every attempt "
                + "is refused as an unsupported grant.");
        }

        if (Audience is { } audience && (audience.Length == 0 || audience.Any(char.IsWhiteSpace)))
        {
            problems.Add(
                $"{Name}.Audience is '{audience}'. Leave it unset to use this server's issuer, or set a "
                + "non-empty value with no whitespace: it is compared byte for byte with the token's 'aud'.");
        }

        if (MaxTokenLifetime <= TimeSpan.Zero || MaxTokenLifetime > LifetimeCeiling)
        {
            problems.Add(
                $"{Name}.MaxTokenLifetime is {MaxTokenLifetime}. It must be positive and no more than "
                + $"{LifetimeCeiling}: the point of the capability is that no long-lived credential exists.");
        }

        if (ClockSkew < TimeSpan.Zero || ClockSkew > TimeSpan.FromMinutes(5))
        {
            problems.Add($"{Name}.ClockSkew is {ClockSkew}. It must be between zero and five minutes.");
        }

        if (MaxJwtIdLength is < 1 or > 256)
        {
            problems.Add(
                $"{Name}.MaxJwtIdLength is {MaxJwtIdLength}. It must be between 1 and 256, the width "
                + "of the replay store's column.");
        }

        if (AllowedAlgorithms.Count == 0)
        {
            problems.Add($"{Name}.AllowedAlgorithms is empty, so no token could ever verify.");
        }

        foreach (var algorithm in AllowedAlgorithms)
        {
            if (!PermittedAlgorithms.Contains(algorithm, StringComparer.Ordinal))
            {
                problems.Add(
                    $"{Name}.AllowedAlgorithms contains '{algorithm}'. Only asymmetric algorithms are "
                    + $"accepted ({string.Join(", ", PermittedAlgorithms)}): 'none' proves nothing, and "
                    + "an HMAC verified with a published key is a token anybody can mint.");
            }
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var client in Clients)
        {
            var label = $"{Name} client '{client.ClientId}'";

            if (!ClientIdentifier.TryParseFromRequest(client.ClientId, out _))
            {
                problems.Add($"{label} has a missing or malformed client id.");
            }
            else if (!seen.Add(client.ClientId))
            {
                problems.Add($"{label} is configured more than once; merge its issuers into one entry.");
            }

            if (client.Issuers.Count == 0)
            {
                problems.Add($"{label} trusts no issuer, so it could never authenticate this way.");
            }

            var issuers = new HashSet<string>(StringComparer.Ordinal);

            foreach (var issuer in client.Issuers)
            {
                ValidateIssuer(problems, label, issuer, serverIssuer, client.ClientId);

                if (!string.IsNullOrEmpty(issuer.Issuer) && !issuers.Add(issuer.Issuer))
                {
                    problems.Add(
                        $"{label} lists issuer '{issuer.Issuer}' twice. Two constraint sets for one "
                        + "issuer would be read as either-or, which is wider than either alone.");
                }
            }
        }

        errors = problems;
        return problems.Count == 0;
    }

    private static void ValidateIssuer(
        List<string> problems, string label, TrustedIssuer issuer, string? serverIssuer, string clientId)
    {
        var at = $"{label}, issuer '{issuer.Issuer}'";

        // https only, and the same parser the guarded fetcher uses. An `iss` is compared byte for
        // byte, so this is not normalization; it is refusing a value no issuer this server can fetch
        // keys for would carry.
        if (!AbsoluteHttpsUrl.TryCreate(issuer.Issuer, out _))
        {
            problems.Add($"{at}: the issuer must be an absolute https URL, exactly as the token's 'iss' spells it.");
        }

        if (serverIssuer is not null && string.Equals(issuer.Issuer, serverIssuer, StringComparison.Ordinal))
        {
            problems.Add(
                $"{at}: this server's own issuer cannot be trusted as an external one. Every token it "
                + "mints would become a client credential for this client.");
        }

        if (string.Equals(issuer.Issuer, clientId, StringComparison.Ordinal))
        {
            problems.Add(
                $"{at}: the issuer is the client id itself. An assertion the client signs as itself is "
                + "private_key_jwt, which is configured on the client, not here.");
        }

        if (!AbsoluteHttpsUrl.TryCreate(issuer.JwksUri, out _))
        {
            problems.Add(
                $"{at}: JwksUri must be an absolute https URL. Keys are fetched from it through the "
                + "guarded fetcher; discovery is not performed, so it has to be given.");
        }

        // **An issuer with no constraint is refused**, and this is the decision the capability turns
        // on. An issuer shared by many tenants - a hosted CI platform is the usual case - signs every
        // tenant's tokens with the same keys, and where a tenant chooses the audience, any tenant can
        // ask for this server's. Trusting the issuer alone would then let any of them authenticate as
        // this client. The constraint is what names *which* of the issuer's subjects is this service
        // account.
        if (issuer.RequiredClaims.Count == 0 && string.IsNullOrEmpty(issuer.AllowedValuesClaim))
        {
            problems.Add(
                $"{at} has no claim constraint. An issuer shared by many tenants signs every one of "
                + "their tokens with the same keys, so trusting it with no constraint would let any of "
                + "them authenticate as this client. Name at least one RequiredClaims entry (usually "
                + "'sub') or an AllowedValuesClaim.");
        }

        foreach (var (claim, value) in issuer.RequiredClaims)
        {
            ValidateClaimName(problems, at, claim);

            if (string.IsNullOrEmpty(value))
            {
                problems.Add($"{at}: RequiredClaims['{claim}'] is empty. Matching is exact, so it would match nothing useful.");
            }
            else if (value.Contains('*', StringComparison.Ordinal))
            {
                problems.Add(
                    $"{at}: RequiredClaims['{claim}'] is '{value}'. Matching is exact string equality; "
                    + "'*' is not a wildcard here and would only ever match a token carrying it literally.");
            }
        }

        if (!string.IsNullOrEmpty(issuer.AllowedValuesClaim))
        {
            ValidateClaimName(problems, at, issuer.AllowedValuesClaim);

            if (issuer.RequiredClaims.ContainsKey(issuer.AllowedValuesClaim))
            {
                problems.Add(
                    $"{at}: '{issuer.AllowedValuesClaim}' is both a required claim and the allowlisted "
                    + "one. Choose one; together the required value is the only one that could pass.");
            }

            if (issuer.AllowedValues.Count == 0)
            {
                problems.Add($"{at}: AllowedValuesClaim is set and AllowedValues is empty, so nothing could pass.");
            }

            foreach (var allowed in issuer.AllowedValues)
            {
                if (string.IsNullOrEmpty(allowed) || allowed.Contains('*', StringComparison.Ordinal))
                {
                    problems.Add(
                        $"{at}: AllowedValues contains '{allowed}'. Values are compared exactly; an "
                        + "empty value or a '*' is a configuration mistake rather than a pattern.");
                }
            }
        }
        else if (issuer.AllowedValues.Count > 0)
        {
            problems.Add($"{at}: AllowedValues is set with no AllowedValuesClaim to apply it to.");
        }
    }

    private static void ValidateClaimName(List<string> problems, string at, string claim)
    {
        if (string.IsNullOrWhiteSpace(claim))
        {
            problems.Add($"{at}: a claim constraint has an empty name.");
        }
        else if (ReservedClaims.Contains(claim, StringComparer.Ordinal))
        {
            problems.Add(
                $"{at}: '{claim}' cannot be constrained here; it is verified by the issuer, audience, "
                + "lifetime or replay check.");
        }
    }
}

/// <summary>One client that may authenticate with a federated credential.</summary>
public sealed class FederatedClientTrust
{
    /// <summary>The client's id, exactly as it is presented at <c>/token</c>.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>The issuers whose tokens this client may present. Any one of them suffices.</summary>
    public IList<TrustedIssuer> Issuers => _issuers;

    private IList<TrustedIssuer> _issuers = new List<TrustedIssuer>();

    internal TrustedIssuer? Find(string issuer) =>
        Issuers.FirstOrDefault(i => string.Equals(i.Issuer, issuer, StringComparison.Ordinal));

    internal void Freeze()
    {
        foreach (var issuer in _issuers)
        {
            issuer.Freeze();
        }

        _issuers = new ReadOnlyCollection<TrustedIssuer>([.. _issuers]);
    }
}

/// <summary>
/// An external issuer trusted for one client, and what its tokens must say to count as that client.
/// </summary>
/// <remarks>
/// <b>Every constraint must match.</b> Values are compared as raw strings, ordinally, with no
/// trimming, case folding, prefix or pattern matching. A deployment that needs "any branch" lists
/// the branches; one that needs a pattern does not get one in this version, because a pattern over
/// somebody else's claim vocabulary is exactly where an unintended subject slips through.
/// </remarks>
public sealed class TrustedIssuer
{
    /// <summary>The issuer, exactly as its tokens' <c>iss</c> spells it.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Where the issuer publishes its signing keys. Fetched through the guarded fetcher.</summary>
    public string JwksUri { get; set; } = string.Empty;

    /// <summary>Claims the token must carry, each with exactly this string value.</summary>
    public IDictionary<string, string> RequiredClaims => _requiredClaims;

    /// <summary>Optionally, one claim whose value must be one of <see cref="AllowedValues"/>.</summary>
    public string? AllowedValuesClaim { get; set; }

    /// <summary>The values <see cref="AllowedValuesClaim"/> may take.</summary>
    public IList<string> AllowedValues => _allowedValues;

    private IDictionary<string, string> _requiredClaims = new Dictionary<string, string>(StringComparer.Ordinal);
    private IList<string> _allowedValues = new List<string>();

    internal void Freeze()
    {
        _requiredClaims = new ReadOnlyDictionary<string, string>(
            new Dictionary<string, string>(_requiredClaims, StringComparer.Ordinal));
        _allowedValues = new ReadOnlyCollection<string>([.. _allowedValues]);
    }
}
