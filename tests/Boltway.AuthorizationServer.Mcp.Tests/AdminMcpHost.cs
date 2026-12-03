using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;
using Boltway.Identity.Passwords;
using Boltway.Identity.Subjects;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Scopes;
using Boltway.OAuth.Tokens;
using Boltway.ResourceServer.DependencyInjection;
using Boltway.ResourceServer.Endpoints;
using Boltway.Storage.InMemory;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.Tokens;
using Xunit;
using RsOptions = Boltway.ResourceServer.Configuration.ProtectedResourceOptions;

namespace Boltway.AuthorizationServer.Mcp.Tests;

/// <summary>
/// An administrative resource serving the MCP surface over the real stores, and a client for it.
/// </summary>
/// <remarks>
/// The same arrangement <see cref="DirectoryReadToolsTests"/> builds inline, shared by the write tests,
/// which also need to vary the server's options and the token's subject.
/// </remarks>
internal sealed class AdminMcpHost : IAsyncDisposable
{
    public const string Issuer = "https://auth.example.com";
    public const string Resource = "https://auth.example.com/admin";
    public const string Path = "/admin/mcp";

    private static readonly RSA Rsa = RSA.Create(2048);
    private static readonly SigningKeyHandle Key = new("test-key", SigningAlgorithm.RS256, new RsaSecurityKey(Rsa));

    private readonly IHost _host;
    private readonly HttpClient _client;

    private AdminMcpHost(IHost host)
    {
        _host = host;
        _client = host.GetTestClient();
    }

    public IServiceProvider Services => _host.Services;

    public static async Task<AdminMcpHost> StartAsync(Action<AuthorizationServerOptions>? configure = null)
    {
        var options = new AuthorizationServerOptions();
        configure?.Invoke(options);

        var host = await new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddRouting();

                    services.AddBoltwayProtectedResource((RsOptions rs) =>
                    {
                        rs.Resource = Resource;
                        rs.AuthorizationServer = Issuer;
                        foreach (var scope in AdminScopes.Administrative) rs.ScopesSupported.Add(scope);
                        rs.SigningKeys.Add(Key.Key);
                    });

                    services.AddBoltwayInMemoryStores();
                    services.AddSingleton<IAdminAuditStore, InMemoryAdminAuditStore>();
                    services.AddSingleton<IPasswordHasher>(new Argon2idPasswordHasher());
                    services.AddSingleton<ISubjectIdFactory>(new UlidSubjectIdFactory(TimeProvider.System));
                    services.AddSingleton(options);
                    services.AddSingleton<UserAdministration>();
                    services.AddSingleton<AdminProposals>();

                    services.AddBoltwayAdministrationMcp();
                })
                .Configure(app =>
                {
                    app.UseRouting();
                    app.UseBoltwayProtectedResource();
                    app.UseBoltwayAdministrationMcp(Path);
                    app.UseEndpoints(e =>
                    {
                        ProtectedResourceMetadataEndpoints.MapProtectedResourceMetadata(e);
                        e.MapBoltwayAdministrationMcp(Path);
                    });
                }))
            .StartAsync();

        return new AdminMcpHost(host);
    }

    public static string Token(
        string scope,
        string subject = "01J8XKQ7M3N4P5R6S7T8V9W0AD",
        string client = "https://client.example.com/.well-known/oauth-client")
    {
        var now = DateTimeOffset.UtcNow;

        return new JwtTokenMinter().MintAccessToken(
            new AccessTokenDescriptor(
                IssuerString.TryCreate(Issuer, out var iss, out var e) ? iss : throw new InvalidOperationException(e),
                ResourceIdentifier.TryRegister(Resource, out var aud, out var error) ? aud! : throw new InvalidOperationException(error),
                SubjectId.FromStorage(subject),
                client.StartsWith("https://", StringComparison.Ordinal)
                    ? ClientIdentifier.ForCimd(client)
                    : ClientIdentifier.ForPreRegistered(client),
                GrantId: "grant-1",
                ScopeSet.TryParse(scope, out var scopes, out _) ? scopes : throw new InvalidOperationException(scope),
                now,
                now.AddHours(1),
                JwtId: Guid.NewGuid().ToString("N"),
                Extra: new Dictionary<string, object?>(StringComparer.Ordinal) { ["preferred_username"] = "operator" }),
            Key).Wire;
    }

    public async Task<JsonElement> ListAsync(string token) =>
        Parse(await SendAsync("tools/list", "{}", token));

    public async Task<IReadOnlyList<string>> ToolNamesAsync(string token) =>
        [.. (await ListAsync(token)).GetProperty("result").GetProperty("tools").EnumerateArray()
            .Select(t => t.GetProperty("name").GetString()!)];

    public async Task<JsonElement> CallAsync(string name, string arguments, string token) =>
        Parse(await SendAsync("tools/call", $$"""{"name":"{{name}}","arguments":{{arguments}}}""", token));

    private async Task<string> SendAsync(string method, string @params, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, Path)
        {
            Content = new StringContent(
                $$"""{"jsonrpc":"2.0","id":1,"method":"{{method}}","params":{{@params}}}""",
                Encoding.UTF8,
                "application/json"),
        };

        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        request.Headers.Add("Authorization", $"Bearer {token}");

        var response = await _client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync();
    }

    private static JsonElement Parse(string body)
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

    public static bool IsError(JsonElement message) =>
        message.GetProperty("result").TryGetProperty("isError", out var isError) && isError.GetBoolean();

    public static string Text(JsonElement message) =>
        string.Concat(message.GetProperty("result").GetProperty("content").EnumerateArray()
            .Select(c => c.GetProperty("text").GetString()));

    public static JsonElement Structured(JsonElement message)
    {
        Assert.False(IsError(message), Text(message));
        return message.GetProperty("result").GetProperty("structuredContent");
    }

    public async ValueTask DisposeAsync()
    {
        _client.Dispose();
        await _host.StopAsync();
        _host.Dispose();
    }
}
