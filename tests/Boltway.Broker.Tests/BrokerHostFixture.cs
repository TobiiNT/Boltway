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

    private readonly IHost _host;
    private readonly TempRuleFile _rules;

    private BrokerHostFixture(IHost host, TempRuleFile rules, LogSink logs)
    {
        _host = host;
        _rules = rules;
        Logs = logs;
        Client = host.GetTestClient();
    }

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
        IReadOnlyDictionary<string, string?>? settings = null)
    {
        var file = new TempRuleFile(rules);
        var sink = new LogSink();
        var values = Settings(file.Path, gitHub?.BaseUrl + apiPath);

        foreach (var (name, value) in settings ?? new Dictionary<string, string?>())
        {
            values[name] = value;
        }

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();

        var host = await new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddSingleton<ILoggerProvider>(sink);
                    services.AddLogging(logging => logging.SetMinimumLevel(LogLevel.Trace));
                    services.AddSingleton<IUpstreamEndpointClient>(new ScriptedUpstream());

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

        return new BrokerHostFixture(host, file, sink);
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
    }

    /// <summary>Reaches nothing: the GitHub client of a test that has no fake GitHub.</summary>
    private sealed class NoUpstream : IUpstreamJsonClient
    {
        public Task<FetchOutcome> PostJsonAsync(UpstreamJsonRequest request, CancellationToken cancellationToken) =>
            Task.FromResult<FetchOutcome>(new FetchOutcome.TransportFailed("this test has no upstream"));
    }

    /// <summary>Answers the authorization server's discovery document and its key set.</summary>
    private sealed class ScriptedUpstream : IUpstreamEndpointClient
    {
        public Task<FetchOutcome> GetAsync(UpstreamDocumentRequest request, CancellationToken cancellationToken) =>
            Task.FromResult<FetchOutcome>(request.Url.ToString().Contains("openid-configuration", StringComparison.Ordinal)
                ? Json($$"""{"issuer":"{{Issuer}}","jwks_uri":"{{Issuer}}/.well-known/jwks.json"}""")
                : Json(Jwks()));

        // The key fetch reads documents; nothing in the broker posts a credentialed form yet.
        public Task<FetchOutcome> PostFormAsync(UpstreamFormRequest request, CancellationToken cancellationToken) =>
            throw new NotSupportedException("The broker posts nothing upstream yet.");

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
