using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Boltway.Broker.GitHub;
using Boltway.Broker.WebAuthn;
using Boltway.OAuth.Net;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Tokens;
using Boltway.ResourceServer.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Boltway.Broker.Approvals;

/// <summary>What a passkey ceremony in a session is for.</summary>
internal enum CeremonyPurpose
{
    /// <summary>An assertion from a passkey the person already has, before adding another (S-81).</summary>
    StepUp,

    /// <summary>Registering a new passkey.</summary>
    Create,
}

/// <summary>The one passkey ceremony outstanding in a session.</summary>
internal sealed record Ceremony(CeremonyPurpose Purpose, byte[] Challenge, DateTimeOffset IssuedAt, string? InvitationHash);

/// <summary>An approver signed in at the broker: who, until when, and the ceremony they are in.</summary>
internal sealed class ApproverSession(string id, string subject, DateTimeOffset expiresAt)
{
    private readonly Lock _lock = new();
    private Ceremony? _ceremony;

    internal string Id { get; } = id;

    internal string Subject { get; } = subject;

    internal DateTimeOffset ExpiresAt { get; } = expiresAt;

    internal void Begin(Ceremony ceremony)
    {
        lock (_lock)
        {
            _ceremony = ceremony;
        }
    }

    /// <summary>Take the outstanding ceremony, so it answers once whatever the outcome.</summary>
    internal Ceremony? Take()
    {
        lock (_lock)
        {
            var taken = _ceremony;
            _ceremony = null;
            return taken;
        }
    }
}

/// <summary>
/// An approver's sign-in at the broker, through the authorization server the broker already trusts
/// (S-80, decision record section 4.5): an authorization code flow as a public client with PKCE, a
/// <c>state</c> bound to the browser that started it, and an ID token whose <c>nonce</c> is checked.
/// </summary>
/// <remarks>
/// <para>
/// <b>What it establishes is a subject, nothing more.</b> The ID token's <c>sub</c>, validated with
/// the issuer's keys the broker already fetched for access tokens, is who the person is. It is a
/// session, and a session is exactly what S-80 says is not an approval: a process holding it still
/// needs a passkey enrolled to that subject to approve anything, and cannot enrol one without
/// another passkey or an invitation from the host (S-81).
/// </para>
/// <para>
/// <b>The broker issues nothing here.</b> It is a client of the authorization server, the way any
/// application is; the access token the exchange also returns is discarded unread (S-71).
/// </para>
/// <para>
/// <b>State lives in this process</b> (sign-ins under way and signed-in sessions), so a restart signs
/// every approver out and two replicas do not share it. A row of <i>Before the second replica</i>.
/// Cookies carry only random handles: <c>__Host-</c> prefixed, <c>Secure</c>, <c>HttpOnly</c>,
/// <c>SameSite=Lax</c> because the return from the authorization server is a cross-site navigation.
/// </para>
/// </remarks>
internal sealed partial class ApproverSignIn
{
    internal const string SessionCookie = "__Host-broker-approver";
    internal const string BindingCookie = "__Host-broker-sign-in";

    /// <summary>The most sign-ins under way at once. See <see cref="Begin"/>.</summary>
    internal const int MaxSignInsInProgress = 10_000;

    private readonly ApprovalSettings _settings;
    private readonly IssuerString _issuer;
    private readonly string _resource;
    private readonly IUpstreamEndpointClient _upstream;
    private readonly ProtectedResourceOptions _resourceOptions;
    private readonly TimeProvider _time;
    private readonly ILogger<ApproverSignIn> _logger;
    private readonly JsonWebTokenHandler _handler = new();
    private readonly ConcurrentDictionary<string, PendingSignIn> _pending = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ApproverSession> _sessions = new(StringComparer.Ordinal);

    public ApproverSignIn(
        ApprovalSettings settings,
        BrokerIdentity identity,
        IUpstreamEndpointClient upstream,
        IOptions<ProtectedResourceOptions> resourceOptions,
        TimeProvider time,
        ILogger<ApproverSignIn> logger)
    {
        _settings = settings;
        _issuer = identity.Issuer;
        _resource = identity.Resource;
        _upstream = upstream;
        _resourceOptions = resourceOptions.Value;
        _time = time;
        _logger = logger;
    }

    /// <summary>The signed-in approver, or <see langword="null"/>.</summary>
    internal ApproverSession? Session(HttpContext context)
    {
        if (context.Request.Cookies[SessionCookie] is not { Length: > 0 } id || !_sessions.TryGetValue(id, out var session))
        {
            return null;
        }

        if (_time.GetUtcNow() >= session.ExpiresAt)
        {
            _sessions.TryRemove(id, out _);
            return null;
        }

        return session;
    }

    /// <summary>Send the browser to the authorization server, to come back to <paramref name="returnPath"/>.</summary>
    /// <param name="context">The request.</param>
    /// <param name="returnPath">A path this broker built: <c>/approve/&lt;id&gt;</c> or the passkey page.</param>
    internal IResult Begin(HttpContext context, string returnPath)
    {
        var now = _time.GetUtcNow();
        Sweep(now);

        // The page is reached without a token, so anybody can start a sign-in; a cap keeps that from
        // growing this process's memory without bound. Sign-ins expire in ten minutes, so the cap is
        // a rate, and a real approver meeting it is a broker under attack, told so.
        if (_pending.Count >= MaxSignInsInProgress)
        {
            Log.SignIn(_logger, "sign_in_busy", "-", "-");
            return Results.Json(
                new { error = "sign_in_busy", error_description = "Too many sign-ins are in progress on this broker. Try again in a few minutes." },
                statusCode: StatusCodes.Status503ServiceUnavailable);
        }

        var state = Random();
        var binding = Random();
        var verifier = Random();
        var nonce = Random();

        _pending[state] = new PendingSignIn(Hash(binding), verifier, nonce, returnPath, now + TimeSpan.FromMinutes(10));

        context.Response.Cookies.Append(BindingCookie, binding, Cookie(TimeSpan.FromMinutes(10)));
        context.Response.Headers.CacheControl = "no-store";

        var challenge = WebAuthnEncoding.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

        var query = QueryString.Create(
        (KeyValuePair<string, string?>[])
        [
            new("response_type", "code"),
            new("client_id", _settings.SignInClientId),
            new("redirect_uri", _settings.CallbackUrl),
            new("scope", "openid"),
            new("state", state),
            new("nonce", nonce),
            new("code_challenge", challenge),
            new("code_challenge_method", "S256"),
            new("resource", _resource),
        ]);

        return Results.Redirect(_settings.AuthorizationEndpoint.Value + query.ToUriComponent());
    }

    /// <summary>Finish a sign-in: the path to return to, or the refusal.</summary>
    internal async Task<(string? ReturnPath, BrokerRefusal? Refusal)> CompleteAsync(HttpContext context)
    {
        var query = context.Request.Query;

        // Taken whatever happens next, so a state answers once.
        if (query["state"].ToString() is not { Length: > 0 } state || !_pending.TryRemove(state, out var pending)
            || _time.GetUtcNow() >= pending.ExpiresAt)
        {
            return Refuse("sign_in_state_unknown", "This sign-in was not started here, was already finished, or took longer than ten minutes. Open the approval page again.");
        }

        // The state is bound to the browser that started the sign-in, so a link that finishes
        // somebody else's sign-in in this browser signs nobody in.
        if (context.Request.Cookies[BindingCookie] is not { Length: > 0 } binding
            || !CryptographicOperations.FixedTimeEquals(Hash(binding), pending.BindingHash))
        {
            return Refuse("sign_in_binding_mismatch", "This sign-in was started in another browser. Open the approval page again here.");
        }

        context.Response.Cookies.Delete(BindingCookie, Cookie(TimeSpan.Zero));

        if (query["error"].ToString() is { Length: > 0 })
        {
            return Refuse("sign_in_refused", "The authorization server did not sign you in.");
        }

        if (query["code"].ToString() is not { Length: > 0 } code)
        {
            return Refuse("sign_in_refused", "The authorization server answered without a code.");
        }

        var outcome = await _upstream.PostFormAsync(
            new UpstreamFormRequest(
                _settings.TokenEndpoint,
                FetchPurpose.UpstreamTokenExchange,
                [
                    new("grant_type", "authorization_code"),
                    new("code", code),
                    new("redirect_uri", _settings.CallbackUrl),
                    new("code_verifier", pending.Verifier),
                    new("resource", _resource),
                ])
            {
                ClientId = _settings.SignInClientId,
            },
            context.RequestAborted).ConfigureAwait(false);

        if (outcome is not FetchOutcome.Ok ok)
        {
            // The outcome's kind and status only. The body is not read, and the code is never logged.
            Log.SignIn(_logger, "exchange_failed", "-", outcome.GetType().Name);
            return Refuse("sign_in_exchange_failed", "The authorization server did not complete the sign-in. The broker's log names the cause.");
        }

        var (subject, tokenRefusal) = await SubjectAsync(ok.Body, pending.Nonce).ConfigureAwait(false);

        if (subject is null)
        {
            return Refuse(tokenRefusal!.Value.Code, tokenRefusal.Value.Description);
        }

        var now = _time.GetUtcNow();
        var session = new ApproverSession(Random(), subject, now + _settings.SignInLifetime);
        _sessions[session.Id] = session;

        context.Response.Cookies.Append(SessionCookie, session.Id, Cookie(_settings.SignInLifetime));
        Log.SignIn(_logger, "signed_in", subject, "-");

        return (pending.ReturnPath, null);

        (string?, BrokerRefusal?) Refuse(string code, string description)
        {
            Log.SignIn(_logger, code, "-", "-");
            return (null, new BrokerRefusal(StatusCodes.Status400BadRequest, code, description));
        }
    }

    /// <summary>
    /// The ID token's <c>sub</c>, when it is genuine, for this client, and carries this sign-in's nonce;
    /// otherwise the check it failed, as a code of its own (S-83).
    /// </summary>
    /// <remarks>
    /// One code per check, rather than one for "the token is bad", because each names a different
    /// thing for an operator to look at: a nonce that differs is a replayed or crossed sign-in, an
    /// audience or issuer that differs is a misconfigured client or server, a signature that fails is
    /// a key the broker does not hold, an expired token is a clock, and a wrong <c>typ</c> is a token
    /// of another kind offered as an ID token. <c>ApprovalTests</c> scripts an ID token wrong in each
    /// of those ways and checks each is refused under its own code.
    /// </remarks>
    private async Task<(string? Subject, (string Code, string Description)? Refusal)> SubjectAsync(byte[] body, string nonce)
    {
        string? idToken;

        try
        {
            using var document = JsonDocument.Parse(body);
            idToken = document.RootElement.ValueKind is JsonValueKind.Object
                && document.RootElement.TryGetProperty("id_token", out var value) && value.ValueKind is JsonValueKind.String
                ? value.GetString()
                : null;
        }
        catch (JsonException)
        {
            idToken = null;
        }

        if (idToken is null)
        {
            Log.SignIn(_logger, "token_invalid", "-", "no id_token in the token response");
            return (null, Invalid);
        }

        var keys = _resourceOptions.SigningKeySource is { } source ? source() : (IReadOnlyList<SecurityKey>)[.. _resourceOptions.SigningKeys];

        var result = await _handler.ValidateTokenAsync(
            idToken,
            Rfc9068ValidationParameters.ForIdToken(_issuer, ClientIdentifier.ForPreRegistered(_settings.SignInClientId), keys)).ConfigureAwait(false);

        if (!result.IsValid)
        {
            // The exception's type: its message can name claims, and the token is never logged.
            var cause = result.Exception?.GetType().Name ?? "invalid";
            Log.SignIn(_logger, "token_invalid", "-", cause);
            return (null, Refusal(result.Exception));
        }

        var claims = result.ClaimsIdentity;

        if (!string.Equals(claims.FindFirst("nonce")?.Value, nonce, StringComparison.Ordinal))
        {
            Log.SignIn(_logger, "token_invalid", "-", "nonce mismatch");
            return (null, ("sign_in_nonce_mismatch", "The ID token was not issued for this sign-in: its nonce is another one's."));
        }

        return claims.FindFirst("sub")?.Value is { Length: > 0 } subject ? (subject, null) : (null, Invalid);
    }

    private static readonly (string Code, string Description) Invalid =
        ("sign_in_token_invalid", "The authorization server's answer did not prove who signed in.");

    /// <summary>The check an ID token failed, from the validator's exception type. Most specific first.</summary>
    private static (string Code, string Description) Refusal(Exception? failure) => failure switch
    {
        SecurityTokenInvalidTypeException =>
            ("sign_in_token_type_invalid", "The authorization server answered a token of another kind where an ID token belongs."),
        SecurityTokenInvalidAudienceException =>
            ("sign_in_audience_mismatch", "The ID token was issued for another client than this broker's sign-in."),
        SecurityTokenInvalidIssuerException =>
            ("sign_in_issuer_mismatch", "The ID token was issued by another authorization server than the one this broker trusts."),
        SecurityTokenInvalidSignatureException =>
            ("sign_in_signature_invalid", "The ID token's signature does not verify with the authorization server's keys."),
        SecurityTokenExpiredException =>
            ("sign_in_token_expired", "The ID token had expired when it reached the broker. Open the approval page again."),
        _ => Invalid,
    };

    private void Sweep(DateTimeOffset now)
    {
        foreach (var (key, value) in _pending)
        {
            if (now >= value.ExpiresAt)
            {
                _pending.TryRemove(key, out _);
            }
        }

        foreach (var (key, value) in _sessions)
        {
            if (now >= value.ExpiresAt)
            {
                _sessions.TryRemove(key, out _);
            }
        }
    }

    private static CookieOptions Cookie(TimeSpan lifetime) => new()
    {
        Path = "/",
        Secure = true,
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
        MaxAge = lifetime,
    };

    private static string Random() => WebAuthnEncoding.Encode(RandomNumberGenerator.GetBytes(32));

    private static byte[] Hash(string value) => SHA256.HashData(Encoding.ASCII.GetBytes(value));

    private sealed record PendingSignIn(byte[] BindingHash, string Verifier, string Nonce, string ReturnPath, DateTimeOffset ExpiresAt);

    private static partial class Log
    {
        [LoggerMessage(
            EventId = 306,
            EventName = "BrokerApproverSignIn",
            Level = LogLevel.Information,
            Message = "Approver sign-in {SignInOutcome} for subject {Subject}; {Detail}.")]
        internal static partial void SignIn(ILogger logger, string signInOutcome, string subject, string detail);
    }
}

/// <summary>The broker's own issuer and resource, checked at startup, for the parts that need them as values.</summary>
internal sealed record BrokerIdentity(IssuerString Issuer, string Resource);
