using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.DependencyInjection;
using Boltway.AuthorizationServer.Token;
using Boltway.OAuth.Net;
using Boltway.OAuth.Primitives.Diagnostics;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Secrets;
using Boltway.Storage.InMemory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// Federated client credentials at <c>/token</c>: a service account authenticating with a
/// short-lived token from an external issuer the deployment trusts for it.
/// </summary>
/// <remarks>
/// <para>
/// <b>Every issuer here is a fake this file runs.</b> It is an RSA key pair, a JWKS served by the
/// stub fetcher, and a handful of claims of the kind a per-run identity token might carry - a
/// <c>sub</c> naming a repository and a ref, a second claim naming an environment. No
/// real issuer's token was captured or reproduced, and nothing here asserts how any real issuer
/// behaves.
/// </para>
/// <para>
/// <b>Driven over HTTP, and every refusal sits one field away from <see cref="A_token_satisfying_every_constraint_authenticates"/>.</b>
/// Each refusal asserts the reason in the log as well as <c>invalid_client</c> on the wire, because
/// the wire is deliberately identical for all of them: a test that checked only the response would
/// pass for a verifier that refused everything for one wrong reason.
/// </para>
/// </remarks>
public sealed class FederatedClientCredentialsTests
{
    private const string ClientId = "ci-deployer";
    private const string Issuer = "https://issuer.example.com";
    private const string JwksUri = "https://issuer.example.com/jwks";
    private const string OtherIssuer = "https://other-issuer.example.com";
    private const string OtherJwksUri = "https://other-issuer.example.com/jwks";
    private const string Kid = "issuer-1";

    private const string Subject = "repo:example/app:ref:refs/heads/main";

    private static readonly SubjectId Owner = SubjectId.FromStorage("svc-ci-owner");

    private static readonly string[] DeployAsArray = ["deploy"];
    private static readonly string[] ProductionAsArray = ["production"];

    private static readonly RSA IssuerKey = RSA.Create(2048);
    private static readonly RSA RotatedKey = RSA.Create(2048);
    private static readonly RSA StrangerKey = RSA.Create(2048);
    private static readonly RSA OtherIssuerKey = RSA.Create(2048);

    // ─────────────────────────────────────────────────────────────────────────
    // Fixture
    // ─────────────────────────────────────────────────────────────────────────

    private static string JwksFor(params (RSA Key, string Kid)[] keys) =>
        "{\"keys\":[" + string.Join(',', keys.Select(k =>
        {
            var p = k.Key.ExportParameters(includePrivateParameters: false);

            return $$"""{"kty":"RSA","use":"sig","alg":"RS256","kid":"{{k.Kid}}","n":"{{Base64UrlEncoder.Encode(p.Modulus!)}}","e":"{{Base64UrlEncoder.Encode(p.Exponent!)}}"}""";
        })) + "]}";

    /// <summary>A service account that authenticates only with a federated credential.</summary>
    private static ClientRecord FederatedOnly(string clientId = ClientId) => new()
    {
        ClientId = ClientIdentifier.ForPreRegistered(clientId),
        ClientType = ClientType.Confidential,
        TokenEndpointAuthMethod = ClientAuthMethod.FederatedClientAssertion,
        RedirectUris = [],
        GrantTypes = ["client_credentials"],
        ResponseTypes = [],
        AllowedScopes = Build.Scopes("mcp:tools"),
        Owner = Owner,
    };

    /// <summary>The trust the default fixture configures: one issuer, a required <c>sub</c>, an allowlisted environment.</summary>
    private static FederatedClientTrust Trust(string clientId = ClientId)
    {
        var trust = new FederatedClientTrust { ClientId = clientId };
        var issuer = new TrustedIssuer { Issuer = Issuer, JwksUri = JwksUri, AllowedValuesClaim = "environment" };

        issuer.RequiredClaims["sub"] = Subject;
        issuer.AllowedValues.Add("production");
        issuer.AllowedValues.Add("staging");
        trust.Issuers.Add(issuer);

        return trust;
    }

    private sealed record Setup(FlowFixture Fixture, StubFetcher Fetcher) : IAsyncDisposable
    {
        public ValueTask DisposeAsync() => Fixture.DisposeAsync();
    }

    private static async Task<Setup> StartAsync(
        Action<AuthorizationServerOptionsSeed>? seedMore = null,
        Action<AuthorizationServerOptions>? options = null,
        bool enabled = true,
        params ClientRecord[] clients)
    {
        var fetcher = new StubFetcher()
            .Serve(JwksUri, JwksFor((IssuerKey, Kid)))
            .Serve(OtherJwksUri, JwksFor((OtherIssuerKey, Kid)));

        var users = new InMemoryUserStore();
        await users.StoreAsync(new UserAccount(Owner, "svc-ci", null, false, null), CancellationToken.None);

        var fixture = await FlowFixture.StartAsync(seed =>
        {
            // Wall-clock time, because the private_key_jwt verifier one test drives beside this one
            // judges expiry by the system clock. The federated verifier reads the fixture's clock, so
            // Advance still moves it.
            seed.Now = DateTimeOffset.UtcNow;
            seed.Clients.Clear();

            foreach (var client in clients.Length > 0 ? clients : [FederatedOnly()])
            {
                seed.Clients.Add(client);
            }

            seed.Fetcher = fetcher;
            seed.ConfigureServices = services => services.AddSingleton<IUserStore>(users);

            seed.ConfigureOptions = o =>
            {
                o.GrantTypesSupported.Add("client_credentials");
                o.FederatedClientCredentials.Enabled = enabled;
                o.FederatedClientCredentials.Clients.Add(Trust());
                options?.Invoke(o);
            };

            seedMore?.Invoke(seed);
        });

        return new Setup(fixture, fetcher);
    }

    /// <summary>A token from the fake issuer, with one field varied at a time.</summary>
    private static string Token(
        FlowFixture fixture,
        RSA? key = null,
        string kid = Kid,
        string issuer = Issuer,
        object? audience = null,
        string? subject = Subject,
        string? environment = "production",
        string? jwtId = "use-default",
        TimeSpan? lifetime = null,
        TimeSpan? issuedAgo = null,
        TimeSpan? notBefore = null,
        bool includeIssuedAt = true,
        bool includeExpiry = true,
        string? type = null,
        Action<Dictionary<string, object>>? claims = null)
    {
        var now = fixture.Clock.GetUtcNow();
        var issuedAt = now - (issuedAgo ?? TimeSpan.Zero);

        var payload = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["iss"] = issuer,
            ["aud"] = audience ?? Build.Issuer,
        };

        if (subject is not null) { payload["sub"] = subject; }
        if (environment is not null) { payload["environment"] = environment; }
        if (jwtId is not null) { payload["jti"] = jwtId == "use-default" ? Guid.NewGuid().ToString("N") : jwtId; }
        if (includeIssuedAt) { payload["iat"] = issuedAt.ToUnixTimeSeconds(); }
        if (includeExpiry) { payload["exp"] = (issuedAt + (lifetime ?? TimeSpan.FromMinutes(5))).ToUnixTimeSeconds(); }
        if (notBefore is { } nbf) { payload["nbf"] = (now + nbf).ToUnixTimeSeconds(); }

        claims?.Invoke(payload);

        var handler = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false };
        var signing = new SigningCredentials(new RsaSecurityKey(key ?? IssuerKey) { KeyId = kid }, SecurityAlgorithms.RsaSha256);
        var header = type is null ? null : new Dictionary<string, object>(StringComparer.Ordinal) { ["typ"] = type };

        return header is null
            ? handler.CreateToken(JsonSerializer.Serialize(payload), signing)
            : handler.CreateToken(JsonSerializer.Serialize(payload), signing, header);
    }

    private static Dictionary<string, string> Fields(string assertion, string clientId = ClientId) =>
        new(StringComparer.Ordinal)
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_assertion_type"] = ClientAssertionAuthenticator.JwtBearerAssertionType,
            ["client_assertion"] = assertion,
            ["resource"] = Build.Resource,
        };

    private static async Task<(HttpStatusCode Status, JsonElement Body, HttpResponseMessage Raw)> PostAsync(
        FlowFixture fixture, Dictionary<string, string> fields, string path = "/token", AuthenticationHeaderValue? authorization = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(fields) };
        request.Headers.Authorization = authorization;

        var response = await fixture.Client.SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();

        return (response.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone(), response);
    }

    /// <summary>
    /// <c>invalid_client</c>, the generic description, and exactly this reason in the log.
    /// </summary>
    private static void AssertRefused(
        FlowFixture fixture,
        (HttpStatusCode Status, JsonElement Body, HttpResponseMessage Raw) response,
        ReasonCode reason,
        HttpStatusCode status = HttpStatusCode.BadRequest,
        int acceptedBefore = 0,
        string description = "Client authentication failed.")
    {
        Assert.Equal(status, response.Status);
        Assert.Equal("invalid_client", response.Body.GetProperty("error").GetString());
        Assert.Equal(description, response.Body.GetProperty("error_description").GetString());

        var line = Assert.Single(fixture.Logs.Rejections);
        Assert.Equal(reason.ToString(), line.Property("Reason"));

        // No success line for the refused request: as many as the test's own earlier successes.
        Assert.Equal(acceptedBefore, fixture.Logs.Events.Count(e => e.EventId.Name == "FederatedClientAuthenticated"));
    }

    private static async Task AssertAcceptedAsync(FlowFixture fixture, Dictionary<string, string> fields)
    {
        var response = await PostAsync(fixture, fields);

        Assert.True(response.Status == HttpStatusCode.OK, response.Body.ToString());
        Assert.False(string.IsNullOrEmpty(response.Body.GetProperty("access_token").GetString()));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // The point, and what it issues
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The fake issuer's token, satisfying every constraint, gets the service account a token.</summary>
    /// <remarks>
    /// Also the audit half of the design: the success is one line naming the client, the issuer and
    /// the token's subject - and neither the token nor anything of its signature reaches any line.
    /// </remarks>
    [Fact]
    public async Task A_token_satisfying_every_constraint_authenticates()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;
        var token = Token(fixture);

        var response = await PostAsync(fixture, Fields(token));

        Assert.Equal(HttpStatusCode.OK, response.Status);
        Assert.Empty(fixture.Logs.Rejections);

        var line = Assert.Single(fixture.Logs.Events, e => e.EventId.Name == "FederatedClientAuthenticated");
        Assert.Equal(ClientId, line.Property("ClientId"));
        Assert.Equal(Issuer, line.Property("FederatedIssuer"));
        Assert.Equal(Subject, line.Property("FederatedSubject"));

        var signature = token[(token.LastIndexOf('.') + 1)..];

        Assert.DoesNotContain(fixture.Logs.Events, e =>
            e.Message.Contains(signature, StringComparison.Ordinal)
            || e.Properties.Values.Any(v => v?.Contains(signature, StringComparison.Ordinal) is true));
    }

    /// <summary>Every allowlisted value passes, not only the first.</summary>
    [Fact]
    public async Task The_second_allowlisted_value_is_accepted_too()
    {
        await using var setup = await StartAsync();

        await AssertAcceptedAsync(setup.Fixture, Fields(Token(setup.Fixture, environment: "staging")));
    }

    /// <summary>
    /// Point 8: federation changes how the client proves itself, never what it gets.
    /// </summary>
    /// <remarks>
    /// One client holding a secret and a trusted issuer, authenticated both ways in one fixture.
    /// The two access tokens agree on everything a resource server reads - subject, audience, scope,
    /// issuer and lifetime - and differ only in their identifiers and timestamps.
    /// </remarks>
    [Fact]
    public async Task The_token_issued_is_exactly_what_the_secret_would_have_obtained()
    {
        var secret = OpaqueSecret.Generate(TokenPurpose.ClientSecret).Wire;
        var client = FederatedOnly() with { TokenEndpointAuthMethod = ClientAuthMethod.ClientSecretBasic };

        await using var setup = await StartAsync(seed => seed.ClientSecrets[ClientId] = secret, clients: client);
        var fixture = setup.Fixture;

        var federated = await PostAsync(fixture, Fields(Token(fixture)));

        var bySecret = await PostAsync(
            fixture,
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "client_credentials",
                ["resource"] = Build.Resource,
            },
            authorization: new AuthenticationHeaderValue(
                "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{ClientId}:{secret}"))));

        Assert.Equal(HttpStatusCode.OK, federated.Status);
        Assert.Equal(HttpStatusCode.OK, bySecret.Status);

        Assert.Equal(bySecret.Body.GetProperty("scope").GetString(), federated.Body.GetProperty("scope").GetString());
        Assert.Equal(bySecret.Body.GetProperty("expires_in").GetInt32(), federated.Body.GetProperty("expires_in").GetInt32());
        Assert.False(federated.Body.TryGetProperty("refresh_token", out _));

        var a = new JsonWebToken(federated.Body.GetProperty("access_token").GetString());
        var b = new JsonWebToken(bySecret.Body.GetProperty("access_token").GetString());

        foreach (var claim in new[] { "sub", "iss", "scope", "client_id" })
        {
            Assert.Equal(b.GetClaim(claim).Value, a.GetClaim(claim).Value);
        }

        Assert.Equal(b.Audiences, a.Audiences);
        Assert.Equal(b.ValidTo - b.IssuedAt, a.ValidTo - a.IssuedAt);
        Assert.Equal(Owner.Value, a.Subject);
    }

    /// <summary>A configured audience replaces the issuer default, and then the default is refused.</summary>
    [Fact]
    public async Task A_configured_audience_is_the_only_one_accepted()
    {
        const string Audience = "https://auth.example.com/federation";

        await using var setup = await StartAsync(options: o => o.FederatedClientCredentials.Audience = Audience);
        var fixture = setup.Fixture;

        await AssertAcceptedAsync(fixture, Fields(Token(fixture, audience: Audience)));

        var refused = await PostAsync(fixture, Fields(Token(fixture)));
        AssertRefused(fixture, refused, ReasonCode.FederatedAudienceMismatch, acceptedBefore: 1);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Issuer, signature, keys
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>A real token from an issuer nobody trusts for this client is refused before its keys are fetched.</summary>
    [Fact]
    public async Task A_token_from_another_issuer_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, key: OtherIssuerKey, issuer: OtherIssuer)));

        AssertRefused(fixture, response, ReasonCode.FederatedIssuerNotTrusted);
        Assert.Equal(0, setup.Fetcher.Calls);
    }

    /// <summary>The trusted issuer's name on a token somebody else signed is refused.</summary>
    [Fact]
    public async Task A_token_signed_by_a_stranger_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, key: StrangerKey)));

        AssertRefused(fixture, response, ReasonCode.FederatedSignatureInvalid);
    }

    /// <summary>
    /// An unknown <c>kid</c> inside the refresh floor is refused without a second fetch.
    /// </summary>
    /// <remarks>
    /// The bound that matters: a token naming a random <c>kid</c> costs nothing to make, so without
    /// the floor every such request would be an outbound fetch at the issuer's origin.
    /// </remarks>
    [Fact]
    public async Task An_unknown_key_id_is_refused_and_the_refresh_is_bounded()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        await AssertAcceptedAsync(fixture, Fields(Token(fixture)));
        Assert.Equal(1, setup.Fetcher.Calls);

        var response = await PostAsync(fixture, Fields(Token(fixture, key: RotatedKey, kid: "issuer-2")));

        AssertRefused(fixture, response, ReasonCode.FederatedSigningKeyUnknown, acceptedBefore: 1);
        Assert.Equal(1, setup.Fetcher.Calls);
    }

    /// <summary>An issuer that rotated is followed: the unknown <c>kid</c> triggers one refresh, and it verifies.</summary>
    [Fact]
    public async Task An_unknown_key_id_after_a_rotation_is_found_by_the_refresh()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        await AssertAcceptedAsync(fixture, Fields(Token(fixture)));

        setup.Fetcher.Serve(JwksUri, JwksFor((IssuerKey, Kid), (RotatedKey, "issuer-2")));
        fixture.Clock.Advance(TimeSpan.FromSeconds(31));

        await AssertAcceptedAsync(fixture, Fields(Token(fixture, key: RotatedKey, kid: "issuer-2")));
        Assert.Equal(2, setup.Fetcher.Calls);
    }

    /// <summary>The issuer's key set unreachable is refused with its own reason, not as a bad token.</summary>
    [Fact]
    public async Task An_issuer_whose_keys_cannot_be_fetched_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;
        setup.Fetcher.Respond(JwksUri, new FetchOutcome.NotOk(503));

        var response = await PostAsync(fixture, Fields(Token(fixture)));

        AssertRefused(fixture, response, ReasonCode.FederatedIssuerKeysUnavailable);
    }

    /// <summary><c>alg: none</c> is refused before anything is fetched.</summary>
    [Fact]
    public async Task An_unsigned_token_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var signed = Token(fixture);
        var payload = signed.Split('.')[1];
        var unsigned = Base64UrlEncoder.Encode("""{"alg":"none","typ":"JWT"}""") + "." + payload + ".";

        var response = await PostAsync(fixture, Fields(unsigned));

        AssertRefused(fixture, response, ReasonCode.FederatedAlgorithmRefused);
        Assert.Equal(0, setup.Fetcher.Calls);
    }

    /// <summary>
    /// An HMAC is refused even when its key is the issuer's own published modulus.
    /// </summary>
    /// <remarks>
    /// The classic confusion: a verifier that let the token choose the algorithm would check an
    /// HS256 signature using the public key bytes as the secret, and anybody can read those.
    /// </remarks>
    [Fact]
    public async Task A_symmetric_token_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var now = fixture.Clock.GetUtcNow();
        var secret = IssuerKey.ExportParameters(includePrivateParameters: false).Modulus!;

        var hmac = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(
            JsonSerializer.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iss"] = Issuer,
                ["aud"] = Build.Issuer,
                ["sub"] = Subject,
                ["environment"] = "production",
                ["jti"] = "hmac-1",
                ["iat"] = now.ToUnixTimeSeconds(),
                ["exp"] = (now + TimeSpan.FromMinutes(5)).ToUnixTimeSeconds(),
            }),
            new SigningCredentials(new SymmetricSecurityKey(secret) { KeyId = Kid }, SecurityAlgorithms.HmacSha256));

        var response = await PostAsync(fixture, Fields(hmac));

        AssertRefused(fixture, response, ReasonCode.FederatedAlgorithmRefused);
        Assert.Equal(0, setup.Fetcher.Calls);
    }

    /// <summary>The external issuer's own access token is not a client credential. RFC 9068 §4.</summary>
    [Fact]
    public async Task An_access_token_from_the_issuer_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, type: "at+jwt")));

        AssertRefused(fixture, response, ReasonCode.FederatedTokenTypeRefused);
    }

    /// <summary>Something that is not a JWT is refused as malformed, not as a key or signature failure.</summary>
    [Fact]
    public async Task A_malformed_assertion_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields("not-a-jwt"));

        AssertRefused(fixture, response, ReasonCode.FederatedAssertionMalformed);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Audience and time
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>A token minted for another audience is refused.</summary>
    [Fact]
    public async Task A_token_for_another_audience_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, audience: "https://someone-else.example.com")));

        AssertRefused(fixture, response, ReasonCode.FederatedAudienceMismatch);
    }

    /// <summary>
    /// A token naming this server <i>and</i> another is refused: it was minted for both, and the
    /// other can accept it too.
    /// </summary>
    [Fact]
    public async Task A_token_for_this_server_and_another_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(
            fixture, Fields(Token(fixture, audience: new[] { Build.Issuer, "https://someone-else.example.com" })));

        AssertRefused(fixture, response, ReasonCode.FederatedAudienceMismatch);
    }

    /// <summary>An expired token is refused, outside the clock skew.</summary>
    [Fact]
    public async Task An_expired_token_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(
            fixture, Fields(Token(fixture, issuedAgo: TimeSpan.FromMinutes(6), lifetime: TimeSpan.FromMinutes(5))));

        AssertRefused(fixture, response, ReasonCode.FederatedAssertionExpired);
    }

    /// <summary>A token whose <c>nbf</c> is in the future is refused.</summary>
    [Fact]
    public async Task A_token_not_yet_valid_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, notBefore: TimeSpan.FromMinutes(2))));

        AssertRefused(fixture, response, ReasonCode.FederatedAssertionNotYetValid);
    }

    /// <summary>A token living longer than the ceiling is refused, though it is current and signed.</summary>
    [Fact]
    public async Task A_token_with_too_long_a_lifetime_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, lifetime: TimeSpan.FromMinutes(20))));

        AssertRefused(fixture, response, ReasonCode.FederatedLifetimeTooLong);
    }

    /// <summary>
    /// A long-lived token cannot pass by claiming a recent <c>iat</c> it was not minted at: the
    /// remaining time is bounded as well.
    /// </summary>
    [Fact]
    public async Task A_token_backdated_into_the_lifetime_is_still_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        // iat in the future, exp further still: exp - iat is five minutes, exp - now is twenty.
        var response = await PostAsync(
            fixture,
            Fields(Token(fixture, issuedAgo: TimeSpan.FromMinutes(-15), lifetime: TimeSpan.FromMinutes(5))));

        AssertRefused(fixture, response, ReasonCode.FederatedLifetimeTooLong);
    }

    /// <summary>A raised ceiling admits what the default refused, and that is the only difference.</summary>
    [Fact]
    public async Task A_raised_ceiling_admits_a_longer_token()
    {
        await using var setup = await StartAsync(options: o => o.FederatedClientCredentials.MaxTokenLifetime = TimeSpan.FromMinutes(30));

        await AssertAcceptedAsync(setup.Fixture, Fields(Token(setup.Fixture, lifetime: TimeSpan.FromMinutes(20))));
    }

    /// <summary>No <c>exp</c>, refused.</summary>
    [Fact]
    public async Task A_token_with_no_expiry_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, includeExpiry: false)));

        AssertRefused(fixture, response, ReasonCode.FederatedExpiryMissing);
    }

    /// <summary>No <c>iat</c>, refused: its age would be a guess.</summary>
    [Fact]
    public async Task A_token_with_no_issued_at_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, includeIssuedAt: false)));

        AssertRefused(fixture, response, ReasonCode.FederatedIssuedAtMissing);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Replay
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>No <c>jti</c>, refused: a token whose reuse cannot be detected is not single-use.</summary>
    [Fact]
    public async Task A_token_with_no_jti_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, jwtId: null)));

        AssertRefused(fixture, response, ReasonCode.FederatedJwtIdUnusable);
    }

    /// <summary>The same token twice: the first succeeds, the second is a replay.</summary>
    [Fact]
    public async Task The_same_token_twice_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;
        var token = Token(fixture);

        await AssertAcceptedAsync(fixture, Fields(token));

        var response = await PostAsync(fixture, Fields(token));

        AssertRefused(fixture, response, ReasonCode.FederatedAssertionReplayed, acceptedBefore: 1);
    }

    /// <summary>
    /// A token that satisfies two clients is still single-use: spent at one, refused at the other.
    /// </summary>
    /// <remarks>
    /// Red with the replay key on the client rather than on the issuer, which is the shape the
    /// <c>private_key_jwt</c> store keys on and the reason federation does not reuse it unchanged.
    /// </remarks>
    [Fact]
    public async Task A_token_spent_by_one_client_is_refused_for_another()
    {
        await using var setup = await StartAsync(
            options: o => o.FederatedClientCredentials.Clients.Add(Trust("ci-deployer-2")),
            clients: [FederatedOnly(), FederatedOnly("ci-deployer-2")]);
        var fixture = setup.Fixture;
        var token = Token(fixture);

        await AssertAcceptedAsync(fixture, Fields(token));

        var response = await PostAsync(fixture, Fields(token, "ci-deployer-2"));

        AssertRefused(fixture, response, ReasonCode.FederatedAssertionReplayed, acceptedBefore: 1);
    }

    /// <summary>A refused token does not burn its <c>jti</c>: corrected, the same id is accepted.</summary>
    [Fact]
    public async Task A_refused_token_does_not_spend_its_jti()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var refused = await PostAsync(fixture, Fields(Token(fixture, jwtId: "run-42", environment: "development")));
        Assert.Equal(HttpStatusCode.BadRequest, refused.Status);

        await AssertAcceptedAsync(fixture, Fields(Token(fixture, jwtId: "run-42")));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Claim constraints
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>A required claim that is absent is refused.</summary>
    [Fact]
    public async Task A_token_missing_a_required_claim_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, subject: null)));

        AssertRefused(fixture, response, ReasonCode.FederatedClaimMissing);
    }

    /// <summary>
    /// Another subject of the same issuer - another repository on the same platform - is refused.
    /// This is the constraint the whole design rests on.
    /// </summary>
    [Fact]
    public async Task A_token_for_another_subject_of_the_same_issuer_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, subject: "repo:someone-else/app:ref:refs/heads/main")));

        AssertRefused(fixture, response, ReasonCode.FederatedClaimMismatch);
    }

    /// <summary>Raw equality: a value differing only in case, or with a trailing slash, does not match.</summary>
    [Theory]
    [InlineData("REPO:example/app:ref:refs/heads/main")]
    [InlineData("repo:example/app:ref:refs/heads/main/")]
    [InlineData(" repo:example/app:ref:refs/heads/main")]
    [InlineData("repo:example/app:ref:refs/heads/main-old")]
    public async Task Claim_matching_is_exact(string subject)
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, subject: subject)));

        AssertRefused(fixture, response, ReasonCode.FederatedClaimMismatch);
    }

    /// <summary>
    /// A required claim whose JSON is an array holding the right string is still not that string.
    /// </summary>
    /// <remarks>
    /// Not on <c>sub</c>: the JWT reader refuses a non-string <c>sub</c> before any constraint is
    /// read, which is <c>A_malformed_assertion_is_refused</c>'s reason rather than this one.
    /// </remarks>
    [Fact]
    public async Task A_required_claim_that_is_not_a_string_does_not_match()
    {
        await using var setup = await StartAsync(options: o =>
            o.FederatedClientCredentials.Clients[0].Issuers[0].RequiredClaims["workflow"] = "deploy");
        var fixture = setup.Fixture;

        await AssertAcceptedAsync(fixture, Fields(Token(fixture, claims: c => c["workflow"] = "deploy")));

        var response = await PostAsync(fixture, Fields(Token(fixture, claims: c => c["workflow"] = DeployAsArray)));

        AssertRefused(fixture, response, ReasonCode.FederatedClaimMismatch, acceptedBefore: 1);
    }

    /// <summary>The allowlisted claim as a number or an array is outside the allowlist of strings.</summary>
    [Theory]
    [InlineData("array")]
    [InlineData("number")]
    public async Task An_allowlisted_claim_that_is_not_a_string_is_not_allowed(string shape)
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        object value = shape == "array" ? ProductionAsArray : 1;
        var response = await PostAsync(fixture, Fields(Token(fixture, claims: c => c["environment"] = value)));

        AssertRefused(fixture, response, ReasonCode.FederatedClaimValueNotAllowed);
    }

    /// <summary>A value outside the allowlist is refused.</summary>
    [Fact]
    public async Task A_value_outside_the_allowlist_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, environment: "development")));

        AssertRefused(fixture, response, ReasonCode.FederatedClaimValueNotAllowed);
    }

    /// <summary>The allowlisted claim absent is refused as missing.</summary>
    [Fact]
    public async Task A_token_missing_the_allowlisted_claim_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, environment: null)));

        AssertRefused(fixture, response, ReasonCode.FederatedClaimMissing);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Which clients, which grants, which switch
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A client with no trusted issuer cannot authenticate this way, however good the token.
    /// </summary>
    /// <remarks>
    /// It is not routed to federation at all, so it meets its own registered method, and nothing is
    /// fetched from the issuer on its behalf.
    /// </remarks>
    [Fact]
    public async Task A_client_not_configured_for_federation_is_refused()
    {
        var secretClient = FederatedOnly("other-service") with { TokenEndpointAuthMethod = ClientAuthMethod.ClientSecretBasic };

        await using var setup = await StartAsync(clients: secretClient);
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture), "other-service"));

        // 401 rather than 400: a client_secret_basic client presenting no secret is answered as
        // though it used the header, which is that path's existing behaviour and not this change's.
        AssertRefused(
            fixture, response, ReasonCode.ClientCredentialsMissing, HttpStatusCode.Unauthorized,
            description: "This client must authenticate with a client secret.");
        Assert.Equal(0, setup.Fetcher.Calls);
    }

    /// <summary>A federation-only client with no trust entry is refused, naming that.</summary>
    [Fact]
    public async Task A_federation_only_client_with_no_trusted_issuer_is_refused()
    {
        await using var setup = await StartAsync(clients: FederatedOnly("unconfigured"));
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture), "unconfigured"));

        AssertRefused(fixture, response, ReasonCode.FederatedCredentialsNotConfigured);
    }

    /// <summary>Off means off: the same client and the same token, with the switch down.</summary>
    [Fact]
    public async Task With_the_capability_off_a_federated_client_is_refused()
    {
        await using var setup = await StartAsync(enabled: false);
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture)));

        AssertRefused(fixture, response, ReasonCode.FederatedCredentialsDisabled);
        Assert.Equal(0, setup.Fetcher.Calls);
    }

    /// <summary>
    /// Off, a client with a secret and a trusted issuer is back to its secret: the external token is
    /// not even looked at.
    /// </summary>
    [Fact]
    public async Task With_the_capability_off_a_client_with_a_secret_is_not_routed_to_federation()
    {
        var client = FederatedOnly() with { TokenEndpointAuthMethod = ClientAuthMethod.ClientSecretBasic };

        await using var setup = await StartAsync(enabled: false, clients: client);
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture)));

        // 401 rather than 400: a client_secret_basic client presenting no secret is answered as
        // though it used the header, which is that path's existing behaviour and not this change's.
        AssertRefused(
            fixture, response, ReasonCode.ClientCredentialsMissing, HttpStatusCode.Unauthorized,
            description: "This client must authenticate with a client secret.");
        Assert.Equal(0, setup.Fetcher.Calls);
    }

    /// <summary>A trusted issuer on a public client is refused: federation authenticates confidential clients.</summary>
    [Fact]
    public async Task A_public_client_with_a_trusted_issuer_is_refused()
    {
        var client = FederatedOnly() with { ClientType = ClientType.Public };

        await using var setup = await StartAsync(clients: client);
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture)));

        AssertRefused(fixture, response, ReasonCode.FederatedClientNotConfidential);
    }

    /// <summary>
    /// A federated credential at any grant but <c>client_credentials</c> is refused before its
    /// token is read - nothing is fetched.
    /// </summary>
    [Fact]
    public async Task A_federated_credential_for_another_grant_is_refused()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var fields = Fields(Token(fixture));
        fields["grant_type"] = "refresh_token";
        fields["refresh_token"] = "bw_rt_not-a-real-one";

        var response = await PostAsync(fixture, fields);

        AssertRefused(fixture, response, ReasonCode.FederatedCredentialsGrantNotPermitted);
        Assert.Equal(0, setup.Fetcher.Calls);
    }

    /// <summary>
    /// <c>/revoke</c> authenticates clients too, and was never taught about federation: refused.
    /// </summary>
    [Fact]
    public async Task A_federated_credential_at_revocation_is_refused()
    {
        await using var setup = await StartAsync(options: o => o.RevocationEnabled = true);
        var fixture = setup.Fixture;

        var fields = Fields(Token(fixture));
        fields.Remove("grant_type");
        fields.Remove("resource");
        fields["token"] = "bw_rt_not-a-real-one";

        var response = await PostAsync(fixture, fields, "/revoke");

        AssertRefused(fixture, response, ReasonCode.FederatedCredentialsGrantNotPermitted);
        Assert.Equal(0, setup.Fetcher.Calls);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Cross-method confusion
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A federation-only client presenting a secret is refused: it registered none, so a secret is
    /// not a method it has - and the Basic header still gets its 401.
    /// </summary>
    [Fact]
    public async Task A_federation_only_client_cannot_use_a_secret()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(
            fixture,
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "client_credentials",
                ["resource"] = Build.Resource,
            },
            authorization: new AuthenticationHeaderValue(
                "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{ClientId}:anything"))));

        AssertRefused(fixture, response, ReasonCode.FederatedCredentialsRequired, HttpStatusCode.Unauthorized);
        Assert.NotEmpty(response.Raw.Headers.WwwAuthenticate);
    }

    /// <summary>A federation-only client presenting nothing at all is refused - no downgrade to <c>none</c>.</summary>
    [Fact]
    public async Task A_federation_only_client_cannot_present_nothing()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(
            fixture,
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = ClientId,
                ["resource"] = Build.Resource,
            });

        AssertRefused(fixture, response, ReasonCode.FederatedCredentialsRequired);
    }

    /// <summary>
    /// A federation-only client cannot sign an assertion as itself: <c>iss</c> = the client id is
    /// <c>private_key_jwt</c>, which this client is not registered for.
    /// </summary>
    [Fact]
    public async Task A_federation_only_client_cannot_use_a_self_signed_assertion()
    {
        await using var setup = await StartAsync();
        var fixture = setup.Fixture;

        var response = await PostAsync(fixture, Fields(Token(fixture, issuer: ClientId)));

        AssertRefused(fixture, response, ReasonCode.FederatedIssuerNotTrusted);
        Assert.Equal(0, setup.Fetcher.Calls);
    }

    /// <summary>
    /// A client registered for <c>private_key_jwt</c> with a trusted issuer as well: its own
    /// assertion goes to <c>private_key_jwt</c>, the issuer's token to federation, and each verifies
    /// against its own keys.
    /// </summary>
    [Fact]
    public async Task A_private_key_jwt_client_with_a_trusted_issuer_keeps_both_paths_apart()
    {
        const string KeyClient = "https://service.example.com/client";
        const string KeyClientJwks = "https://service.example.com/jwks";

        var client = FederatedOnly(KeyClient) with
        {
            TokenEndpointAuthMethod = ClientAuthMethod.PrivateKeyJwt,
            JwksUri = KeyClientJwks,
        };

        await using var setup = await StartAsync(
            options: o =>
            {
                o.TokenEndpointAuthMethods.Add(ClientAuthMethod.PrivateKeyJwt);
                o.FederatedClientCredentials.Clients.Add(Trust(KeyClient));
            },
            clients: client);
        var fixture = setup.Fixture;

        // The client's own key is StrangerKey here, published at its own jwks_uri.
        setup.Fetcher.Serve(KeyClientJwks, JwksFor((StrangerKey, "client-1")));

        var selfSigned = Token(fixture, key: StrangerKey, kid: "client-1", issuer: KeyClient, subject: KeyClient,
            audience: Build.Issuer + "/token");

        await AssertAcceptedAsync(fixture, Fields(selfSigned, KeyClient));
        Assert.DoesNotContain(fixture.Logs.Events, e => e.EventId.Name == "FederatedClientAuthenticated");

        await AssertAcceptedAsync(fixture, Fields(Token(fixture), KeyClient));
        Assert.Single(fixture.Logs.Events, e => e.EventId.Name == "FederatedClientAuthenticated");

        // And the confusion each way: the issuer's token signed with the client's key, and the
        // client's assertion signed with the issuer's - both refused.
        var crossed = await PostAsync(fixture, Fields(Token(fixture, key: StrangerKey, kid: "client-1"), KeyClient));
        Assert.Equal(HttpStatusCode.BadRequest, crossed.Status);

        var crossedBack = await PostAsync(
            fixture,
            Fields(Token(fixture, kid: "client-1", issuer: KeyClient, subject: KeyClient, audience: Build.Issuer + "/token"), KeyClient));
        Assert.Equal(HttpStatusCode.BadRequest, crossedBack.Status);
    }

    /// <summary>A client with a secret and a trusted issuer may use either, each configured separately.</summary>
    [Fact]
    public async Task A_client_with_a_secret_and_a_trusted_issuer_may_use_either()
    {
        var secret = OpaqueSecret.Generate(TokenPurpose.ClientSecret).Wire;
        var client = FederatedOnly() with { TokenEndpointAuthMethod = ClientAuthMethod.ClientSecretBasic };

        await using var setup = await StartAsync(seed => seed.ClientSecrets[ClientId] = secret, clients: client);
        var fixture = setup.Fixture;

        await AssertAcceptedAsync(fixture, Fields(Token(fixture)));

        var wrongSecret = await PostAsync(
            fixture,
            new Dictionary<string, string>(StringComparer.Ordinal) { ["grant_type"] = "client_credentials", ["resource"] = Build.Resource },
            authorization: new AuthenticationHeaderValue(
                "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{ClientId}:{OpaqueSecret.Generate(TokenPurpose.ClientSecret).Wire}"))));

        Assert.Equal(HttpStatusCode.Unauthorized, wrongSecret.Status);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Startup
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>Turned on with nowhere to remember a token, the server refuses to start.</summary>
    [Fact]
    public async Task Startup_refuses_federation_without_a_replay_store()
    {
        var error = await Assert.ThrowsAsync<AuthorizationServerConfigurationException>(() => StartAsync(seed =>
        {
            var users = seed.ConfigureServices;
            seed.ConfigureServices = services =>
            {
                users?.Invoke(services);
                services.RemoveAll<Abstractions.Stores.IClientAssertionReplayStore>();
            };
        }));

        Assert.Contains("FederatedClientCredentials.Enabled", error.Message, StringComparison.Ordinal);
        Assert.Contains("IClientAssertionReplayStore", error.Message, StringComparison.Ordinal);
    }

    /// <summary>The replay key cannot collide with any client id a request can carry.</summary>
    [Fact]
    public void The_replay_namespace_is_disjoint_from_every_request_client_id()
    {
        var key = FederatedClientAssertionAuthenticator.ReplayNamespace(Issuer);

        Assert.False(ClientIdentifier.TryParseFromRequest(key.Value, out _));
        Assert.NotEqual(key, FederatedClientAssertionAuthenticator.ReplayNamespace(OtherIssuer));
        Assert.True(key.Value.Length <= ClientIdentifier.MaxLength);
    }
}
