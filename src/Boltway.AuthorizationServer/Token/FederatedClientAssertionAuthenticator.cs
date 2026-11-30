using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Stores;
using Boltway.AuthorizationServer.Clients;
using Boltway.AuthorizationServer.Configuration;
using Boltway.OAuth.Primitives.Diagnostics;
using Boltway.OAuth.Primitives.Errors;
using Boltway.OAuth.Primitives.Ids;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Boltway.AuthorizationServer.Token;

/// <summary>
/// Who a federated credential said the caller was, once it verified.
/// </summary>
/// <param name="Issuer">The external issuer, exactly as the token's <c>iss</c> spelled it.</param>
/// <param name="Subject">The token's <c>sub</c>, or <see langword="null"/> when it carried none.</param>
public sealed record FederatedIdentity(string Issuer, string? Subject);

/// <summary>
/// Authenticates a client by a short-lived token from an external issuer the deployment trusts for
/// it. Federated client credentials; see <see cref="FederatedClientCredentialsOptions"/>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Not a mode of <see cref="ClientAssertionAuthenticator"/>, though the wire is the same.</b>
/// That type verifies a token the client signed as itself - <c>iss</c> and <c>sub</c> are the client
/// id, the keys come from the client's own <c>jwks_uri</c>, and accepting two audience spellings is
/// harmless because the client minted it for nobody else. Every one of those is wrong here: the
/// issuer is a third party, the keys are the deployment's choice, and the token was minted by a
/// platform that mints the same shape for thousands of other subjects. Sharing a code path would
/// mean each check had two meanings selected by a branch, and the branch is where a confusion
/// between the two would live.
/// </para>
/// <para>
/// <b>The order of checks is chosen, not incidental.</b> The cheap refusals that need no network -
/// grant, configuration, shape, issuer, algorithm, type - run before the key fetch, so a request
/// that could never succeed costs nobody else's origin a request. The claim constraints run after
/// the signature, so nothing unverified is ever compared. The replay claim runs last, so a token
/// refused for any other reason does not burn its <c>jti</c>.
/// </para>
/// </remarks>
public sealed partial class FederatedClientAssertionAuthenticator(
    ClientKeySource keys,
    IClientAssertionReplayStore replays,
    AuthorizationServerOptions options,
    TimeProvider time,
    ILogger<FederatedClientAssertionAuthenticator>? logger = null)
{
    private static readonly JsonWebTokenHandler Handler = new();

    private readonly ClientKeySource _keys = keys ?? throw new ArgumentNullException(nameof(keys));
    private readonly IClientAssertionReplayStore _replays = replays ?? throw new ArgumentNullException(nameof(replays));
    private readonly AuthorizationServerOptions _options = options ?? throw new ArgumentNullException(nameof(options));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ILogger _logger = logger ?? (ILogger)NullLogger.Instance;

    private FederatedClientCredentialsOptions Federation => _options.FederatedClientCredentials;

    /// <summary>Whether any issuer is trusted for this client.</summary>
    public bool Trusts(ClientIdentifier clientId) => Federation.Enabled && Federation.Find(clientId) is not null;

    /// <summary>
    /// Whether this request's assertion names an issuer other than the client, read without verifying.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Routing, never trust.</b> It decides which verifier sees the assertion and nothing else; the
    /// verifier then checks the issuer again against keys. The one property that matters is the one
    /// point 2 of the design asks for: an assertion whose <c>iss</c> is the client id is
    /// <c>private_key_jwt</c>'s business and never reaches this type.
    /// </para>
    /// <para>
    /// An assertion that does not parse answers <see langword="true"/>, so a client with a trusted
    /// issuer is told its token is malformed - which is what it is - rather than being sent down the
    /// <c>private_key_jwt</c> path to fail there under a reason that names the wrong method.
    /// </para>
    /// </remarks>
    public static bool NamesAnotherIssuer(Requests.OAuthParameters parameters, ClientIdentifier clientId)
    {
        ArgumentNullException.ThrowIfNull(parameters);

        if (!parameters.TrySingle("client_assertion", out var assertion) || string.IsNullOrEmpty(assertion))
        {
            return false;
        }

        return !TryRead(assertion, out var token)
            || !string.Equals(token.Issuer, clientId.Value, StringComparison.Ordinal);
    }

    /// <summary>Verify the federated credential in this request, or say exactly why not.</summary>
    /// <param name="client">The client the <c>client_id</c> resolved to.</param>
    /// <param name="context">The request, including whether this grant permits federation at all.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public async ValueTask<ClientAuthentication> AuthenticateAsync(
        ClientRecord client, ClientAuthenticationContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(context);

        var id = client.ClientId.Value;

        // A Basic header reaches here only without an assertion beside it - two mechanisms are
        // refused before any client is resolved - so this is a federated-only client that sent a
        // secret, and §5.2 wants the 401 and the challenge for that like any other.
        var header = context.AuthorizationHeader is not null;
        ClientAuthentication.Failed No(ReasonCode code, string detail) => Refuse(code, detail, header);

        if (!Federation.Enabled)
        {
            return No(ReasonCode.FederatedCredentialsDisabled, $"client_id={id}; FederatedClientCredentials.Enabled is false");
        }

        // Before the token is read. Federation changes how a service account proves itself and
        // nothing else, so a federated credential at /authorize's code exchange, at refresh, at
        // /revoke or at /introspect is refused without spending a key fetch on it.
        if (!context.AllowsFederatedCredentials)
        {
            return No(
                ReasonCode.FederatedCredentialsGrantNotPermitted,
                $"client_id={id}; federated credentials are accepted for grant_type=client_credentials only");
        }

        if (Federation.Find(client.ClientId) is not { } trust)
        {
            return No(ReasonCode.FederatedCredentialsNotConfigured, $"client_id={id}; no trusted issuer is configured for this client");
        }

        if (client.ClientType is not ClientType.Confidential)
        {
            return No(
                ReasonCode.FederatedClientNotConfidential,
                $"client_id={id}; client_type={client.ClientType}; a federated credential authenticates a confidential client only");
        }

        var parameters = context.Parameters;

        if (!parameters.Contains("client_assertion"))
        {
            // A client registered for federation only, presenting a secret, a Basic header or
            // nothing. The registered-method rule is what refuses it: the method a client may use is
            // the one it registered, and this one registered no secret to present.
            return No(
                ReasonCode.FederatedCredentialsRequired,
                $"client_id={id}; this client authenticates only with a federated credential");
        }

        if (!parameters.TrySingle("client_assertion_type", out var assertionType)
            || !string.Equals(assertionType, ClientAssertionAuthenticator.JwtBearerAssertionType, StringComparison.Ordinal))
        {
            return No(
                ReasonCode.ClientAssertionTypeUnsupported,
                $"client_id={id}; federated; client_assertion_type={assertionType ?? "absent"}");
        }

        if (!parameters.TrySingle("client_assertion", out var assertion)
            || string.IsNullOrEmpty(assertion)
            || !TryRead(assertion, out var unverified))
        {
            return No(ReasonCode.FederatedAssertionMalformed, $"client_id={id}; client_assertion is not a JWT");
        }

        var claimedIssuer = unverified.Issuer;

        if (string.Equals(claimedIssuer, id, StringComparison.Ordinal) || trust.Find(claimedIssuer) is not { } issuer)
        {
            // The issuer is configuration, so naming it in the log discloses nothing the operator
            // does not have; the presented value is capped because it is the caller's.
            return No(
                ReasonCode.FederatedIssuerNotTrusted,
                $"client_id={id}; iss={Cap(claimedIssuer)}; trusted={string.Join(' ', trust.Issuers.Select(i => i.Issuer))}");
        }

        if (!Federation.AllowedAlgorithms.Contains(unverified.Alg, StringComparer.Ordinal))
        {
            return No(
                ReasonCode.FederatedAlgorithmRefused,
                $"client_id={id}; iss={issuer.Issuer}; alg={Cap(unverified.Alg)}; allowed={string.Join(' ', Federation.AllowedAlgorithms)}");
        }

        // RFC 9068 §4: an access token is typed so that it cannot be taken for something else. One
        // minted by the external issuer for this server's audience is still an access token, and
        // accepting it as a client credential is the cross-JWT confusion N-09 names.
        if (unverified.Typ is { Length: > 0 } typ
            && (string.Equals(typ, "at+jwt", StringComparison.OrdinalIgnoreCase)
                || string.Equals(typ, "application/at+jwt", StringComparison.OrdinalIgnoreCase)))
        {
            return No(ReasonCode.FederatedTokenTypeRefused, $"client_id={id}; iss={issuer.Issuer}; typ={typ}");
        }

        var fetched = await _keys.GetAsync(issuer.JwksUri, refreshBecauseKeyUnknown: false, cancellationToken);
        var usable = Asymmetric(fetched.Keys);

        if (usable.Count == 0)
        {
            return No(
                ReasonCode.FederatedIssuerKeysUnavailable,
                $"client_id={id}; iss={issuer.Issuer}; {fetched.Detail ?? "the key set holds no asymmetric signing key"}");
        }

        var audience = Federation.EffectiveAudience(_options.ValidatedIssuer);
        var result = await Handler.ValidateTokenAsync(assertion, Parameters(issuer.Issuer, audience, usable));

        if (result.Exception is SecurityTokenSignatureKeyNotFoundException)
        {
            // The one failure worth a second fetch, for the reason ClientAssertionAuthenticator gives:
            // the issuer rotated and this cache predates it. ClientKeySource's refresh floor is what
            // stops a token naming a random kid from becoming an outbound request per inbound one.
            var refreshed = Asymmetric(
                (await _keys.GetAsync(issuer.JwksUri, refreshBecauseKeyUnknown: true, cancellationToken)).Keys);

            if (refreshed.Count > 0)
            {
                result = await Handler.ValidateTokenAsync(assertion, Parameters(issuer.Issuer, audience, refreshed));
            }
        }

        if (!result.IsValid)
        {
            var (reason, what) = Classify(result.Exception);

            return No(reason, $"client_id={id}; iss={issuer.Issuer}; {what}");
        }

        // The validated token's own payload, parsed once, for the checks TokenValidationParameters
        // cannot express. Read as JSON rather than through the claims identity, because a claims
        // identity has already turned every value into a string - and "this claim is a string with
        // exactly these bytes" is the constraint being checked.
        using var payload = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(((JsonWebToken)result.SecurityToken).EncodedPayload));
        var claims = payload.RootElement;

        if (!ExactlyOneAudience(claims, audience))
        {
            return No(
                ReasonCode.FederatedAudienceMismatch,
                $"client_id={id}; iss={issuer.Issuer}; aud must be exactly '{audience}' and nothing beside it");
        }

        var now = _time.GetUtcNow();
        var skew = Federation.ClockSkew;

        if (!TryReadSeconds(claims, "exp", out var expiresAt))
        {
            return No(ReasonCode.FederatedExpiryMissing, $"client_id={id}; iss={issuer.Issuer}; exp absent or not a NumericDate");
        }

        if (now > expiresAt + skew)
        {
            return No(ReasonCode.FederatedAssertionExpired, $"client_id={id}; iss={issuer.Issuer}; expired {(now - expiresAt).TotalSeconds:0}s ago");
        }

        if (claims.TryGetProperty("nbf", out _)
            && (!TryReadSeconds(claims, "nbf", out var notBefore) || now + skew < notBefore))
        {
            return No(ReasonCode.FederatedAssertionNotYetValid, $"client_id={id}; iss={issuer.Issuer}; nbf in the future or unreadable");
        }

        if (!TryReadSeconds(claims, "iat", out var issuedAt))
        {
            // Without iat the lifetime has no lower end, and a token whose issuer does not say when
            // it was minted is one whose age this server would be guessing.
            return No(ReasonCode.FederatedIssuedAtMissing, $"client_id={id}; iss={issuer.Issuer}; iat absent");
        }

        var ceiling = Federation.MaxTokenLifetime;

        // Both ends, because either alone can be gamed by an issuer clock or a forged-looking iat:
        // `exp - iat` is the lifetime the issuer granted, and `exp - now` is how long it remains
        // usable here whatever iat claims.
        if (expiresAt - issuedAt > ceiling || expiresAt - now > ceiling + skew)
        {
            return No(
                ReasonCode.FederatedLifetimeTooLong,
                $"client_id={id}; iss={issuer.Issuer}; lifetime={(expiresAt - issuedAt).TotalSeconds:0}s; "
                + $"ceiling={ceiling.TotalSeconds:0}s (FederatedClientCredentials.MaxTokenLifetime)");
        }

        if (CheckConstraints(claims, issuer) is { } refused)
        {
            return No(refused.Reason, $"client_id={id}; iss={issuer.Issuer}; {refused.Detail}");
        }

        var jwtId = claims.TryGetProperty("jti", out var jti) && jti.ValueKind is JsonValueKind.String ? jti.GetString() : null;

        if (string.IsNullOrEmpty(jwtId) || jwtId.Length > Federation.MaxJwtIdLength)
        {
            return No(
                ReasonCode.FederatedJwtIdUnusable,
                $"client_id={id}; iss={issuer.Issuer}; jti={(jwtId is null ? "absent" : $"{jwtId.Length} chars")}");
        }

        if (!await _replays.TryClaimAsync(ReplayNamespace(issuer.Issuer), jwtId, expiresAt, cancellationToken))
        {
            return No(ReasonCode.FederatedAssertionReplayed, $"client_id={id}; iss={issuer.Issuer}; jti already used");
        }

        var subject = claims.TryGetProperty("sub", out var sub) && sub.ValueKind is JsonValueKind.String ? sub.GetString() : null;

        LogAccepted(_logger, id, issuer.Issuer, subject ?? "absent");

        return new ClientAuthentication.Authenticated(client, ClientAuthMethod.FederatedClientAssertion)
        {
            Federation = new FederatedIdentity(issuer.Issuer, subject),
        };
    }

    /// <summary>
    /// The key a federated <c>jti</c> is recorded under in the replay store.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Keyed on the external issuer, not on the client.</b> A <c>jti</c> is unique per issuer, so
    /// the issuer is its namespace - which is the same reasoning the store's own (client, jti) key
    /// rests on for <c>private_key_jwt</c>, where the issuer happens to be the client. Keyed on the
    /// client instead, one token whose claims satisfied two clients' constraints could be spent once
    /// at each. This way a token is single-use on this server, whichever client presents it.
    /// </para>
    /// <para>
    /// <b>Disjoint from every client id by construction.</b> The value carries a tab, and a
    /// <c>client_id</c> parsed from a request is RFC 6749 VSCHAR (<c>%x20-7E</c>), so no client's
    /// own assertions can ever share a namespace with an issuer's. The issuer is hashed so the value
    /// has a fixed length well inside the store's 512-character column, whatever the issuer's URL.
    /// </para>
    /// </remarks>
    internal static ClientIdentifier ReplayNamespace(string issuer) =>
        ClientIdentifier.ForPreRegistered(
            "federated\t" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(issuer))));

    private static bool TryRead(string assertion, out JsonWebToken token)
    {
        token = null!;

        try
        {
            token = Handler.ReadJsonWebToken(assertion);
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or SecurityTokenMalformedException)
        {
            return false;
        }
    }

    /// <summary>Only RSA and EC keys. A symmetric key from a published set is never a verifier.</summary>
    private static List<SecurityKey> Asymmetric(IReadOnlyList<SecurityKey> keys) =>
        [.. keys.Where(k => k is RsaSecurityKey or ECDsaSecurityKey or X509SecurityKey
            || (k is JsonWebKey jwk && (jwk.Kty is JsonWebAlgorithmsKeyTypes.RSA or JsonWebAlgorithmsKeyTypes.EllipticCurve)))];

    /// <remarks>
    /// <c>Rfc9068ValidationParameters</c> builds it, because that is the one construction site the
    /// architecture tests allow, and it is where the reasons for each setting live.
    /// </remarks>
    private TokenValidationParameters Parameters(string issuer, string audience, IEnumerable<SecurityKey> signingKeys) =>
        OAuth.Tokens.Rfc9068ValidationParameters.ForFederatedCredential(
            issuer, audience, signingKeys, [.. Federation.AllowedAlgorithms]);

    /// <summary>Which reason a validator exception is.</summary>
    /// <remarks>
    /// Most specific first: <see cref="SecurityTokenSignatureKeyNotFoundException"/> derives from
    /// <see cref="SecurityTokenInvalidSignatureException"/>. Lifetime is not here because the
    /// validator does not check it; see <c>Rfc9068ValidationParameters.ForFederatedCredential</c>.
    /// </remarks>
    private static (ReasonCode Reason, string Detail) Classify(Exception? exception) => exception switch
    {
        SecurityTokenSignatureKeyNotFoundException => (ReasonCode.FederatedSigningKeyUnknown, "kid not in the issuer's key set, after a refresh"),
        SecurityTokenInvalidSignatureException => (ReasonCode.FederatedSignatureInvalid, "signature does not verify"),
        SecurityTokenInvalidAlgorithmException => (ReasonCode.FederatedAlgorithmRefused, "algorithm refused by the validator"),
        SecurityTokenInvalidAudienceException => (ReasonCode.FederatedAudienceMismatch, "aud does not name this server"),
        SecurityTokenInvalidTypeException => (ReasonCode.FederatedTokenTypeRefused, "typ refused by the validator"),
        _ => (ReasonCode.FederatedAssertionInvalid, exception?.GetType().Name ?? "invalid"),
    };

    private static bool ExactlyOneAudience(JsonElement claims, string audience)
    {
        if (!claims.TryGetProperty("aud", out var aud))
        {
            return false;
        }

        if (aud.ValueKind is JsonValueKind.String)
        {
            return string.Equals(aud.GetString(), audience, StringComparison.Ordinal);
        }

        return aud.ValueKind is JsonValueKind.Array
            && aud.GetArrayLength() == 1
            && aud[0].ValueKind is JsonValueKind.String
            && string.Equals(aud[0].GetString(), audience, StringComparison.Ordinal);
    }

    private static bool TryReadSeconds(JsonElement claims, string name, out DateTimeOffset value)
    {
        value = default;

        if (!claims.TryGetProperty(name, out var raw) || raw.ValueKind is not JsonValueKind.Number)
        {
            return false;
        }

        // RFC 7519 §2 NumericDate may carry a fraction; the whole seconds are what is compared.
        if (!raw.TryGetDouble(out var seconds) || double.IsNaN(seconds) || seconds < 0 || seconds > 253_402_300_799)
        {
            return false;
        }

        value = DateTimeOffset.FromUnixTimeSeconds((long)seconds);
        return true;
    }

    /// <summary>Every configured constraint, or the first that fails and why.</summary>
    private static (ReasonCode Reason, string Detail)? CheckConstraints(JsonElement claims, TrustedIssuer issuer)
    {
        // Sorted so the refusal a given token gets does not depend on dictionary order.
        foreach (var (name, expected) in issuer.RequiredClaims.OrderBy(c => c.Key, StringComparer.Ordinal))
        {
            if (!claims.TryGetProperty(name, out var actual))
            {
                return (ReasonCode.FederatedClaimMissing, $"claim '{name}' absent");
            }

            // Raw string equality. A number, a boolean or an array is not the string the operator
            // wrote even when its text would print the same, and reading one as the other is the
            // kind of normalisation this check exists to refuse.
            if (actual.ValueKind is not JsonValueKind.String
                || !string.Equals(actual.GetString(), expected, StringComparison.Ordinal))
            {
                return (ReasonCode.FederatedClaimMismatch, actual.ValueKind is JsonValueKind.String
                    ? $"claim '{name}' is '{Cap(actual.GetString())}', expected '{expected}'"
                    : $"claim '{name}' is a JSON {actual.ValueKind}, not a string");
            }
        }

        if (!string.IsNullOrEmpty(issuer.AllowedValuesClaim))
        {
            var name = issuer.AllowedValuesClaim;

            if (!claims.TryGetProperty(name, out var actual))
            {
                return (ReasonCode.FederatedClaimMissing, $"claim '{name}' absent");
            }

            if (actual.ValueKind is not JsonValueKind.String
                || !issuer.AllowedValues.Contains(actual.GetString()!, StringComparer.Ordinal))
            {
                return (ReasonCode.FederatedClaimValueNotAllowed, actual.ValueKind is JsonValueKind.String
                    ? $"claim '{name}' is '{Cap(actual.GetString())}', allowed: {string.Join(' ', issuer.AllowedValues)}"
                    : $"claim '{name}' is a JSON {actual.ValueKind}, not a string");
            }
        }

        return null;
    }

    /// <summary>A caller-supplied value, shortened for a log line.</summary>
    /// <remarks>
    /// Claim values in these tokens identify a repository, a branch, a pipeline: names, not secrets,
    /// and the whole diagnosis when a constraint does not match. Capped so a hostile token cannot
    /// write an unbounded value into this server's logs.
    /// </remarks>
    private static string Cap(string? value)
    {
        const int Max = 200;

        return value is null ? "absent" : value.Length <= Max ? value : value[..Max] + "~";
    }

    /// <summary>
    /// A refusal, always <c>invalid_client</c> with the generic description.
    /// </summary>
    /// <remarks>
    /// The wire follows the rule every client-authentication failure here follows: which check failed
    /// goes to the log, and the caller is told only that authentication failed. A federated token is
    /// a body parameter, so it answers 400; the 401 is for a Basic header, see the caller.
    /// </remarks>
    private static ClientAuthentication.Failed Refuse(ReasonCode code, string detail, bool usedHeader) =>
        new(Rejection.Of(code, OAuthErrorCode.InvalidClient, "Client authentication failed.", detail),
            usedHeader);

    // Information, not Debug: a federated authentication is the event an operator will be asked
    // about ("which pipeline obtained this token?"), and the issuer and subject are the answer. The
    // token itself, its signature and its other claims are never written.
    [LoggerMessage(
        EventId = 300,
        EventName = "FederatedClientAuthenticated",
        Level = LogLevel.Information,
        Message = "Client {ClientId} authenticated with a federated credential from {FederatedIssuer} for subject {FederatedSubject}")]
    private static partial void LogAccepted(ILogger logger, string clientId, string federatedIssuer, string federatedSubject);
}
