using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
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

    internal static Dictionary<string, string?> Settings(string ruleFile) => new(StringComparer.Ordinal)
    {
        ["AUTHORIZATION_SERVER"] = Issuer,
        ["RESOURCE"] = Resource,
        ["RULE_FILE"] = ruleFile,
    };

    internal static async Task<BrokerHostFixture> StartAsync(
        string rules = DefaultRules,
        Action<IServiceCollection>? before = null)
    {
        var file = new TempRuleFile(rules);
        var sink = new LogSink();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(Settings(file.Path)).Build();

        var host = await new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddSingleton<ILoggerProvider>(sink);
                    services.AddLogging(logging => logging.SetMinimumLevel(LogLevel.Trace));
                    services.AddSingleton<IUpstreamEndpointClient>(new ScriptedUpstream());

                    before?.Invoke(services);

                    // TryAdd, so a test that registered its own source in `before` keeps it.
                    services.TryAddSingleton<ISecretSource>(new FixedSecretSource());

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
