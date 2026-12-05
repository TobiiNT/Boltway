using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Boltway.Broker.Configuration;
using Boltway.Broker.Host;
using Boltway.Broker.Secrets;
using Boltway.OAuth.Net;
using Boltway.OAuth.Primitives.Http;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Scopes;
using Boltway.OAuth.Tokens;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Boltway.Broker.Tests;

/// <summary>
/// The broker host, started with the wiring <c>Program.cs</c> starts, on a test server.
/// </summary>
/// <remarks>
/// <para>
/// <b>Two things are supplied from outside, and both are what a deployment supplies.</b> The network:
/// <c>BrokerHost.AddServices</c> wires the JWKS fetch through <c>IUpstreamEndpointClient</c> with
/// <c>TryAdd</c>, so a scripted client registered first answers the discovery and key-set requests
/// the host really makes at startup. And the secret source, which the broker has no default for and
/// refuses to start without (S-83): a <see cref="FixedSecretSource"/> unless the test registers its
/// own first. Everything after that - the key primer, the bearer gate, the routes - is the host's
/// own code.
/// </para>
/// <para>
/// Tokens are minted with the real <see cref="JwtTokenMinter"/> and a key whose public half the
/// scripted JWKS publishes, so what is tested is the two halves of the product agreeing, not this
/// fixture agreeing with itself.
/// </para>
/// </remarks>
internal sealed class BrokerHostFixture : IAsyncDisposable
{
    internal const string Issuer = "https://auth.example.com";
    internal const string Resource = "https://broker.example.com";
    internal const string OtherResource = "https://service.example.com";

    private static readonly SigningKeyHandle Key = new("broker-test-key", SigningAlgorithm.RS256, new RsaSecurityKey(RSA.Create(2048)));

    /// <summary>A key the authorization server's key set does not publish.</summary>
    private static readonly RSA OtherKey = RSA.Create(2048);

    /// <summary>The public client an approver signs in through, when approvals are on.</summary>
    internal const string SignInClient = "broker-approvals";

    private readonly IHost _host;
    private readonly TempRuleFile _rules;
    private readonly string? _passkeyDirectory;
    private readonly ScriptedUpstream _upstream;

    private BrokerHostFixture(IHost host, TempRuleFile rules, LogSink logs, ScriptedUpstream upstream, string? passkeyDirectory)
    {
        _host = host;
        _rules = rules;
        _upstream = upstream;
        _passkeyDirectory = passkeyDirectory;
        Logs = logs;
        Client = host.GetTestClient();
    }

    /// <summary>The passkey file the host reads and its passkey commands write, when approvals are on.</summary>
    internal string? PasskeyFile => _passkeyDirectory is null ? null : System.IO.Path.Combine(_passkeyDirectory, "passkeys.json");

    /// <summary>The token requests the broker posted to the authorization server: the approver sign-ins.</summary>
    internal IReadOnlyList<UpstreamFormRequest> TokenRequests => [.. _upstream.Posts];

    internal HttpClient Client { get; }

    internal LogSink Logs { get; }

    internal IServiceProvider Services => _host.Services;

    internal const string DefaultRules = """
        { "rules": [ { "id": "client-a-reads", "client_id": "client-a", "effect": "allow",
          "repositories": ["service-a"], "permissions": { "contents": "read" } } ] }
        """;

    /// <summary>The GitHub App the fixture's broker mints as. Invented numbers.</summary>
    internal const string AppId = "12345";

    internal const string InstallationId = "67890";

    internal const string KeySecretId = "github-app-key";

    /// <summary>
    /// The App's key, generated for this test run and never written anywhere but a temporary file or
    /// memory. A fake GitHub verifies the JWT with its public half.
    /// </summary>
    internal static RSA AppKey { get; } = RSA.Create(2048);

    /// <summary>PKCS#1, the format GitHub's documentation says it hands an App's key out in.</summary>
    internal static string AppKeyPem { get; } = AppKey.ExportRSAPrivateKeyPem();

    internal static Dictionary<string, string?> Settings(string ruleFile, string? gitHubApi = null)
    {
        var settings = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["AUTHORIZATION_SERVER"] = Issuer,
            ["RESOURCE"] = Resource,
            ["RULE_FILE"] = ruleFile,
            ["GITHUB_APP_ID"] = AppId,
            ["GITHUB_APP_INSTALLATION_ID"] = InstallationId,
            ["GITHUB_APP_PRIVATE_KEY_SECRET"] = KeySecretId,
        };

        if (gitHubApi is not null)
        {
            settings["GITHUB_API_URL"] = gitHubApi;
        }

        return settings;
    }

    /// <summary>The same configuration for a test that calls <c>AddBoltwayBroker</c> directly.</summary>
    internal static void Configure(BrokerOptions options, string ruleFile)
    {
        options.AuthorizationServer = Issuer;
        options.Resource = Resource;
        options.RuleFile = ruleFile;
        options.GitHub.AppId = AppId;
        options.GitHub.InstallationId = InstallationId;
        options.GitHub.PrivateKeySecretId = KeySecretId;
    }

    internal static async Task<BrokerHostFixture> StartAsync(
        string rules = DefaultRules,
        Action<IServiceCollection>? before = null,
        FakeGitHub? gitHub = null,
        string apiPath = "",
        IReadOnlyDictionary<string, string?>? settings = null,
        bool approvals = false)
    {
        var file = new TempRuleFile(rules);
        var sink = new LogSink();
        var upstream = new ScriptedUpstream();
        var values = Settings(file.Path, gitHub?.BaseUrl + apiPath);
        string? passkeyDirectory = null;

        if (approvals)
        {
            passkeyDirectory = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "broker-passkeys-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(passkeyDirectory);
            values["APPROVAL_ORIGIN"] = Resource;
            values["APPROVAL_SIGN_IN_CLIENT_ID"] = SignInClient;
            values["PASSKEY_FILE"] = System.IO.Path.Combine(passkeyDirectory, "passkeys.json");
        }

        foreach (var (name, value) in settings ?? new Dictionary<string, string?>())
        {
            values[name] = value;
        }

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();

        try
        {
            return await StartHostAsync(configuration, file, sink, upstream, passkeyDirectory, gitHub, before);
        }
        catch
        {
            // A test that expects the start to be refused leaves nothing behind either.
            file.Dispose();

            if (passkeyDirectory is not null)
            {
                Directory.Delete(passkeyDirectory, recursive: true);
            }

            throw;
        }
    }

    private static async Task<BrokerHostFixture> StartHostAsync(
        IConfiguration configuration,
        TempRuleFile file,
        LogSink sink,
        ScriptedUpstream upstream,
        string? passkeyDirectory,
        FakeGitHub? gitHub,
        Action<IServiceCollection>? before)
    {
        var host = await new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddSingleton<ILoggerProvider>(sink);
                    services.AddLogging(logging => logging.SetMinimumLevel(LogLevel.Trace));
                    services.AddSingleton<IUpstreamEndpointClient>(upstream);

                    // GitHub: the fake over real TLS when the test has one, and otherwise a client
                    // that reaches nothing, so no test can mint against the real api.github.com.
                    services.AddSingleton<IUpstreamJsonClient>(gitHub is null ? new NoUpstream() : FakeGitHub.Client());

                    before?.Invoke(services);

                    // TryAdd, so a test that registered its own source in `before` keeps it.
                    services.TryAddSingleton<ISecretSource>(new FixedSecretSource((KeySecretId, AppKeyPem)));

                    BrokerHost.AddServices(services, configuration);
                })
                .Configure(BrokerHost.Configure))
            .StartAsync();

        return new BrokerHostFixture(host, file, sink, upstream, passkeyDirectory);
    }

    // ---- The approver's browser (S-80, S-81) -----------------------------------------------------

    /// <summary>
    /// Sign in at the broker as <paramref name="subject"/>, the way a browser does: open
    /// <paramref name="path"/>, follow the redirect to the authorization server (scripted: it signs in
    /// whoever the test says, with the nonce the broker sent), and come back through the callback.
    /// </summary>
    /// <returns>The browser: its cookies, and the page the callback returned it to.</returns>
    internal async Task<Browser> SignInAsync(string subject, string path)
    {
        var (browser, back) = await TrySignInAsync(subject, path, IdTokenFault.None);

        using (back)
        {
            Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
            Assert.Equal(path, back.Headers.Location!.ToString());
        }

        return browser;
    }

    /// <summary>
    /// The same sign-in, with the scripted authorization server answering an ID token that is wrong in
    /// one way, <paramref name="fault"/>. The caller reads the callback's answer.
    /// </summary>
    internal async Task<(Browser Browser, HttpResponseMessage Callback)> TrySignInAsync(string subject, string path, IdTokenFault fault)
    {
        var browser = new Browser(this);

        using var start = await browser.SendAsync(HttpMethod.Get, path);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);

        var location = start.Headers.Location!.ToString();
        var code = Authorize(location, subject, fault);
        var state = Uri.EscapeDataString(AuthorizeQuery(location)["state"].ToString());

        return (browser, await browser.SendAsync(HttpMethod.Get, $"/sign-in/callback?state={state}&code={code}"));
    }

    /// <summary>
    /// What the scripted authorization server does with the browser it was sent: sign in
    /// <paramref name="subject"/> for the request at <paramref name="location"/>, and hand back the
    /// code the callback will carry.
    /// </summary>
    internal string Authorize(string location, string subject, IdTokenFault fault = IdTokenFault.None)
    {
        Assert.StartsWith(Issuer + "/authorize?", location, StringComparison.Ordinal);

        var query = AuthorizeQuery(location);
        var code = "code-" + Guid.NewGuid().ToString("N");
        _upstream.Codes[code] = (subject, query["nonce"].ToString(), query["code_challenge"].ToString(), fault);
        return code;
    }

    internal static Dictionary<string, Microsoft.Extensions.Primitives.StringValues> AuthorizeQuery(string location) =>
        Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..]);

    /// <summary>A browser at the broker: cookies kept by hand, and the broker's own origin on every POST.</summary>
    internal sealed class Browser(BrokerHostFixture broker)
    {
        internal Dictionary<string, string> Cookies { get; } = new(StringComparer.Ordinal);

        internal async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, string? json = null, string? origin = Resource)
        {
            using var request = new HttpRequestMessage(method, path);

            if (json is not null)
            {
                request.Content = new StringContent(json, Encoding.UTF8, "application/json");
            }

            if (method == HttpMethod.Post && origin is not null)
            {
                request.Headers.Add("Origin", origin);
            }

            if (Cookies.Count > 0)
            {
                request.Headers.Add("Cookie", string.Join("; ", Cookies.Select(c => c.Key + "=" + c.Value)));
            }

            var response = await broker.Client.SendAsync(request);

            if (response.Headers.TryGetValues("Set-Cookie", out var setCookies))
            {
                foreach (var header in setCookies)
                {
                    var pair = header.Split(';')[0];
                    var at = pair.IndexOf('=', StringComparison.Ordinal);
                    var (name, value) = (pair[..at], pair[(at + 1)..]);

                    if (value.Length == 0 || header.Contains("max-age=0", StringComparison.OrdinalIgnoreCase)
                        || header.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase))
                    {
                        Cookies.Remove(name);
                    }
                    else
                    {
                        Cookies[name] = value;
                    }
                }
            }

            return response;
        }

        /// <summary>POST JSON and parse the JSON answer, with its status.</summary>
        internal async Task<(HttpStatusCode Status, JsonElement Body)> PostAsync(string path, string json = "{}", string? origin = Resource)
        {
            using var response = await SendAsync(HttpMethod.Post, path, json, origin);
            var text = await response.Content.ReadAsStringAsync();
            return (response.StatusCode, JsonDocument.Parse(text.Length == 0 ? "{}" : text).RootElement.Clone());
        }
    }

    /// <summary>An access token from the trusted issuer, for the broker unless told otherwise.</summary>
    internal static string Token(string clientId = "client-a", string audience = Resource, string issuer = Issuer)
    {
        if (!ResourceIdentifier.TryRegister(audience, out var resource, out var error))
        {
            throw new InvalidOperationException(error);
        }

        if (!IssuerString.TryCreate(issuer, out var iss, out error))
        {
            throw new InvalidOperationException(error);
        }

        var now = DateTimeOffset.UtcNow;

        var descriptor = new AccessTokenDescriptor(
            iss,
            resource!,
            SubjectId.FromStorage("user-1"),
            ClientIdentifier.ForPreRegistered(clientId),
            GrantId: "grant-1",
            ScopeSet.FromStorage("broker"),
            now,
            now.AddMinutes(30),
            JwtId: "jti-" + Guid.NewGuid().ToString("N"));

        return new JwtTokenMinter().MintAccessToken(descriptor, Key).Wire;
    }

    /// <summary>POST a JSON body to the mint route.</summary>
    internal async Task<HttpResponseMessage> MintAsync(string json, string? token = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/github/token")
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };

        request.Headers.Authorization = new("Bearer", token ?? Token());

        return await Client.SendAsync(request);
    }

    /// <summary>
    /// One JSON-RPC request to the MCP endpoint, as a Streamable HTTP client sends it. The caller reads
    /// the status before the body, because a request the bearer gate refuses never reaches the SDK.
    /// </summary>
    internal async Task<HttpResponseMessage> McpAsync(string method, string @params, string? token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent(
                $$"""{"jsonrpc":"2.0","id":1,"method":"{{method}}","params":{{@params}}}""",
                Encoding.UTF8,
                "application/json"),
        };

        request.Headers.Accept.ParseAdd("application/json, text/event-stream");

        if (token is not null)
        {
            request.Headers.Authorization = new("Bearer", token);
        }

        return await Client.SendAsync(request);
    }

    /// <summary>Call a tool with a valid token for <paramref name="clientId"/>, and parse the JSON-RPC answer.</summary>
    internal async Task<JsonElement> CallToolAsync(string name, string arguments, string clientId = "client-a")
    {
        using var response = await McpAsync("tools/call", $$"""{"name":"{{name}}","arguments":{{arguments}}}""", Token(clientId));

        if (response.StatusCode != System.Net.HttpStatusCode.OK)
        {
            throw new InvalidOperationException($"The MCP endpoint answered {(int)response.StatusCode}.");
        }

        return ParseMcp(await response.Content.ReadAsStringAsync());
    }

    /// <summary>A JSON-RPC answer, whether it came as JSON or as one server-sent event.</summary>
    internal static JsonElement ParseMcp(string body)
    {
        var json = body.TrimStart().StartsWith('{')
            ? body
            : string.Join(
                '\n',
                body.Split('\n')
                    .Where(l => l.StartsWith("data:", StringComparison.Ordinal))
                    .Select(l => l["data:".Length..].Trim()));

        return JsonDocument.Parse(json).RootElement.Clone();
    }

    internal async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, string? token = null)
    {
        using var request = new HttpRequestMessage(method, path);

        if (token is not null)
        {
            request.Headers.Authorization = new("Bearer", token);
        }

        return await Client.SendAsync(request);
    }

    public async ValueTask DisposeAsync()
    {
        await _host.StopAsync();
        _host.Dispose();
        _rules.Dispose();

        if (_passkeyDirectory is not null)
        {
            Directory.Delete(_passkeyDirectory, recursive: true);
        }
    }

    /// <summary>Reaches nothing: the GitHub client of a test that has no fake GitHub.</summary>
    private sealed class NoUpstream : IUpstreamJsonClient
    {
        public Task<FetchOutcome> PostJsonAsync(UpstreamJsonRequest request, CancellationToken cancellationToken) =>
            Task.FromResult<FetchOutcome>(new FetchOutcome.TransportFailed("this test has no upstream"));
    }

    /// <summary>
    /// Answers the authorization server's discovery document and its key set, and its token endpoint
    /// for the codes a test signed somebody in with: an ID token for that subject and nonce, signed
    /// with the key the key set publishes, after checking the PKCE verifier the way a server would.
    /// A code scripted with an <see cref="IdTokenFault"/> gets an ID token wrong in that one way.
    /// </summary>
    private sealed class ScriptedUpstream : IUpstreamEndpointClient
    {
        internal ConcurrentDictionary<string, (string Subject, string Nonce, string Challenge, IdTokenFault Fault)> Codes { get; } = new(StringComparer.Ordinal);

        internal ConcurrentQueue<UpstreamFormRequest> Posts { get; } = new();

        public Task<FetchOutcome> GetAsync(UpstreamDocumentRequest request, CancellationToken cancellationToken) =>
            Task.FromResult<FetchOutcome>(request.Url.ToString().Contains("openid-configuration", StringComparison.Ordinal)
                ? Json($$"""{"issuer":"{{Issuer}}","jwks_uri":"{{Issuer}}/.well-known/jwks.json"}""")
                : Json(Jwks()));

        public Task<FetchOutcome> PostFormAsync(UpstreamFormRequest request, CancellationToken cancellationToken)
        {
            Posts.Enqueue(request);
            var fields = request.Fields.ToDictionary(f => f.Key, f => f.Value, StringComparer.Ordinal);

            if (request.Url.Value != Issuer + "/token"
                || fields.GetValueOrDefault("grant_type") != "authorization_code"
                || !Codes.TryRemove(fields.GetValueOrDefault("code") ?? string.Empty, out var signedIn)
                || signedIn.Challenge != Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(fields.GetValueOrDefault("code_verifier") ?? string.Empty)))
                    .TrimEnd('=').Replace('+', '-').Replace('/', '_'))
            {
                return Task.FromResult<FetchOutcome>(new FetchOutcome.TransportFailed("the scripted authorization server refused this exchange"));
            }

            _ = IssuerString.TryCreate(Issuer, out var issuer, out _);
            var now = DateTimeOffset.UtcNow;

            var idToken = signedIn.Fault is IdTokenFault.None
                ? new JwtTokenMinter().MintIdToken(
                    new IdTokenDescriptor(
                        issuer!,
                        ClientIdentifier.ForPreRegistered(request.ClientId),
                        SubjectId.FromStorage(signedIn.Subject),
                        now,
                        now.AddMinutes(5),
                        Nonce: signedIn.Nonce),
                    Key).Wire
                : HandBuilt(request.ClientId!, signedIn.Subject, signedIn.Nonce, signedIn.Fault, now);

            return Task.FromResult<FetchOutcome>(Json(JsonSerializer.Serialize(new { id_token = idToken, token_type = "Bearer", access_token = "unused" })));
        }

        /// <summary>
        /// An ID token built field by field, so one field can be wrong and every other right. With
        /// <see cref="IdTokenFault.Unchanged"/> nothing is wrong, which is the control that the
        /// builder itself is not what a refusal is refusing.
        /// </summary>
        private static string HandBuilt(string clientId, string subject, string nonce, IdTokenFault fault, DateTimeOffset now)
        {
            var issuedAt = fault is IdTokenFault.Expired ? now.AddMinutes(-10) : now;

            var descriptor = new SecurityTokenDescriptor
            {
                TokenType = fault is IdTokenFault.Type ? TokenTypes.AccessToken : TokenTypes.IdToken,
                Issuer = fault is IdTokenFault.Issuer ? "https://other-issuer.example.com" : Issuer,
                Audience = fault is IdTokenFault.Audience ? "another-client" : clientId,
                IssuedAt = issuedAt.UtcDateTime,
                NotBefore = issuedAt.UtcDateTime,
                Expires = issuedAt.AddMinutes(5).UtcDateTime,
                Claims = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["sub"] = subject,
                    ["nonce"] = fault is IdTokenFault.Nonce ? "another-nonce" : nonce,
                },

                // The same kid either way, so a wrong key is found and its signature checked, rather
                // than refused for naming a key the set does not have.
                SigningCredentials = new SigningCredentials(
                    new RsaSecurityKey(fault is IdTokenFault.Signature ? OtherKey : ((RsaSecurityKey)Key.Key).Rsa) { KeyId = Key.Kid },
                    SecurityAlgorithms.RsaSha256),
            };

            return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(descriptor);
        }

        private static string Jwks()
        {
            var rsa = (RsaSecurityKey)Key.Key;
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(
                new RsaSecurityKey(rsa.Rsa.ExportParameters(false)) { KeyId = Key.Kid });

            return "{\"keys\":[" + JsonSerializer.Serialize(new
            {
                kty = jwk.Kty, kid = Key.Kid, use = "sig", alg = "RS256", n = jwk.N, e = jwk.E,
            }) + "]}";
        }

        private static FetchOutcome.Ok Json(string body)
        {
            _ = MediaType.TryParse("application/json", out var contentType);
            return new FetchOutcome.Ok(Encoding.UTF8.GetBytes(body), contentType, ETag: null, MaxAge: null);
        }
    }
}

/// <summary>What the scripted authorization server gets wrong in the ID token it answers, one thing each.</summary>
internal enum IdTokenFault
{
    /// <summary>Nothing: minted by the product's own <see cref="JwtTokenMinter"/>.</summary>
    None,

    /// <summary>Nothing either, but built by the fixture field by field, as every fault below is.</summary>
    Unchanged,

    /// <summary>A <c>nonce</c> other than the one the broker sent.</summary>
    Nonce,

    /// <summary>An <c>aud</c> naming another client.</summary>
    Audience,

    /// <summary>An <c>iss</c> other than the trusted issuer.</summary>
    Issuer,

    /// <summary>Signed with a key the issuer's key set does not hold, under the kid of one it does.</summary>
    Signature,

    /// <summary>Expired five minutes ago.</summary>
    Expired,

    /// <summary>A <c>typ</c> of <c>at+jwt</c>: an access token's shape, not an ID token's.</summary>
    Type,
}
