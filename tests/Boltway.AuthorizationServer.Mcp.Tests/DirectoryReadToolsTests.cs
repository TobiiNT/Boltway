using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.Mcp;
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
/// The read tier of the administration MCP surface: what each tool answers, which scope opens it,
/// and what it never says.
/// </summary>
/// <remarks>
/// Driven over HTTP through the resource server's own bearer validation, with tokens from the real
/// minter, because the property under test is the path a client actually takes: a token audienced at
/// the administrative resource, carrying a scope, reaching a tool. Calling the tool methods directly
/// would skip the half that decides who the caller is.
/// </remarks>
public sealed class DirectoryReadToolsTests : IAsyncLifetime
{
    private const string Issuer = "https://auth.example.com";
    private const string Resource = "https://auth.example.com/admin";
    private const string Path = "/admin/mcp";

    private static readonly RSA Rsa = RSA.Create(2048);
    private static readonly SigningKeyHandle Key = new("test-key", SigningAlgorithm.RS256, new RsaSecurityKey(Rsa));

    private IHost _host = null!;
    private HttpClient _client = null!;
    private string _ownerSecret = null!;

    /// <summary>Set by a test to present a cookie principal ahead of the MCP endpoint.</summary>
    private static ClaimsPrincipal? _cookiePrincipal;

    public async Task InitializeAsync()
    {
        _host = await new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddRouting();

                    services.AddBoltwayProtectedResource((RsOptions options) =>
                    {
                        options.Resource = Resource;
                        options.AuthorizationServer = Issuer;
                        foreach (var scope in AdminScopes.Administrative) options.ScopesSupported.Add(scope);
                        options.SigningKeys.Add(Key.Key);
                    });

                    services.AddBoltwayInMemoryStores();
                    services.AddSingleton<IAdminAuditStore, InMemoryAdminAuditStore>();
                    services.AddSingleton<IPasswordHasher>(new Argon2idPasswordHasher());
                    services.AddSingleton<ISubjectIdFactory>(new UlidSubjectIdFactory(TimeProvider.System));
                    services.AddSingleton(new AuthorizationServerOptions());
                    services.AddSingleton<UserAdministration>();

                    services.AddBoltwayAdministrationMcp();
                })
                .Configure(app =>
                {
                    app.UseRouting();

                    // A cookie principal arriving ahead of the bearer gate - the N-17 case. Nothing
                    // in this pipeline issues cookies; this is the shape a host that also serves
                    // sign-in pages would hand the endpoint.
                    app.Use(async (http, next) =>
                    {
                        if (_cookiePrincipal is { } principal) http.User = principal;
                        await next(http);
                    });

                    app.UseBoltwayProtectedResource();
                    app.UseBoltwayAdministrationMcp(Path);
                    app.UseEndpoints(e =>
                    {
                        ProtectedResourceMetadataEndpoints.MapProtectedResourceMetadata(e);
                        e.MapBoltwayAdministrationMcp(Path);
                    });
                }))
            .StartAsync();

        _client = _host.GetTestClient();
        _cookiePrincipal = null;

        await SeedAsync();
    }

    public async Task DisposeAsync()
    {
        _cookiePrincipal = null;
        _client.Dispose();
        await _host.StopAsync();
        _host.Dispose();
    }

    private async Task SeedAsync()
    {
        var roles = _host.Services.GetRequiredService<IRoleStore>();
        await roles.StoreAsync(new RoleDefinition("operator", "Operator", ["records.read"]), CancellationToken.None);
        await roles.StoreAsync(new RoleDefinition("member", "Member", []), CancellationToken.None);

        var admin = _host.Services.GetRequiredService<UserAdministration>();
        var realm = RealmId.Default;

        await admin.CreateAsync(Actor.Cli, realm, "ada", "ada@example.com", "operator", CancellationToken.None);
        await admin.CreateAsync(Actor.Cli, realm, "grace", "grace@example.test", "member", CancellationToken.None);
        await admin.CreateAsync(Actor.Cli, realm, "robot", null, "operator", AccountKind.Service, CancellationToken.None);

        var created = await admin.CreateServiceAccountAsync(
            Actor.Cli, realm, "robot", ["users:read"], CancellationToken.None);

        _ownerSecret = created.Secret ?? throw new InvalidOperationException("the service account carried no secret");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // who sees what
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task The_directory_read_scope_lists_every_read_tool()
    {
        var names = await ToolNamesAsync(Token("users:read"));

        Assert.Equal(
            [
                "admin_audit_read",
                "admin_proposal_get",
                "admin_proposal_list",
                "admin_role_list",
                "admin_service_account_get",
                "admin_service_account_list",
                "admin_user_get",
                "admin_user_list",
            ],
            names.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task The_roles_scope_lists_the_role_tool_and_nothing_about_an_account()
    {
        var names = await ToolNamesAsync(Token("roles:read"));

        Assert.Equal(["admin_role_list"], names);
    }

    [Fact]
    public async Task A_token_with_no_administrative_scope_is_offered_nothing()
    {
        Assert.Empty(await ToolNamesAsync(Token("openid")));
    }

    [Fact]
    public async Task A_listed_tool_is_refused_to_a_token_that_lacks_its_scope()
    {
        var result = await CallAsync("admin_user_list", "{}", Token("roles:read"));

        Assert.True(IsError(result));
        Assert.Contains("users:read", Text(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_token_is_the_resource_server_s_401()
    {
        var response = await _client.SendAsync(Request("tools/list", "{}", token: null));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_cookie_principal_carrying_the_scope_does_not_open_the_surface()
    {
        // N-17: the scope is on the principal and the principal is a cookie. The surface reads the
        // validated bearer token and nothing else, so this is unauthenticated rather than admitted.
        _cookiePrincipal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "01J8XKQ7M3N4P5R6S7T8V9W0AD"), new Claim("scope", "users:read users:write")],
            "Cookies"));

        var response = await _client.SendAsync(Request("tools/list", "{}", token: null));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // what the tools answer
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task The_account_list_pages_by_keyset_and_names_the_next_cursor()
    {
        var first = Structured(await CallAsync("admin_user_list", """{"limit":2}""", Token("users:read")));

        var users = first.GetProperty("users");
        Assert.Equal(2, users.GetArrayLength());
        var after = first.GetProperty("next_after").GetString();
        Assert.False(string.IsNullOrEmpty(after));

        var second = Structured(await CallAsync(
            "admin_user_list", $$"""{"limit":2,"after":"{{after}}"}""", Token("users:read")));

        Assert.Equal(1, second.GetProperty("users").GetArrayLength());
        Assert.Equal(JsonValueKind.Null, second.GetProperty("next_after").ValueKind);
    }

    [Fact]
    public async Task One_account_by_handle()
    {
        var ada = Structured(await CallAsync("admin_user_get", """{"handle":"ada"}""", Token("users:read")));

        Assert.Equal("ada", ada.GetProperty("handle").GetString());
        Assert.Equal("ada@example.com", ada.GetProperty("email").GetString());
        Assert.Equal(["operator"], ada.GetProperty("role").EnumerateArray().Select(r => r.GetString()));
    }

    [Fact]
    public async Task An_unknown_handle_is_refused_by_name_rather_than_answered_empty()
    {
        var result = await CallAsync("admin_user_get", """{"handle":"nobody"}""", Token("users:read"));

        Assert.True(IsError(result));
        Assert.Contains("not_found", Text(result), StringComparison.Ordinal);
        Assert.Contains("nobody", Text(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_role_list_carries_each_definition()
    {
        var roles = Structured(await CallAsync("admin_role_list", "{}", Token("roles:read")))
            .GetProperty("roles");

        var ids = roles.EnumerateArray().Select(r => r.GetProperty("id").GetString()).ToList();
        Assert.Contains("operator", ids);
        Assert.Contains("member", ids);
    }

    [Fact]
    public async Task A_service_account_is_described_and_its_secret_is_never_in_the_answer()
    {
        var raw = await CallRawAsync("admin_service_account_get", """{"handle":"robot"}""", Token("users:read"));
        var account = Structured(Parse(raw));

        Assert.Equal("svc-robot", account.GetProperty("client_id").GetString());
        Assert.Equal(["users:read"], account.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()));
        Assert.True(account.GetProperty("enabled").GetBoolean());

        // The whole wire, not the parsed field: a secret anywhere in the response is the failure.
        Assert.DoesNotContain(_ownerSecret, raw, StringComparison.Ordinal);
        Assert.DoesNotContain("bw_cs_", raw, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_account_with_no_service_account_says_so()
    {
        var result = await CallAsync("admin_service_account_get", """{"handle":"ada"}""", Token("users:read"));

        Assert.True(IsError(result));
        Assert.Contains("no_service_account", Text(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_service_account_list_finds_the_ones_among_the_accounts_it_walked()
    {
        var page = Structured(await CallAsync("admin_service_account_list", "{}", Token("users:read")));

        var found = page.GetProperty("service_accounts").EnumerateArray().ToList();
        var only = Assert.Single(found);
        Assert.Equal("robot", only.GetProperty("handle").GetString());
        Assert.Equal("svc-robot", only.GetProperty("client_id").GetString());

        // Three accounts, all walked, so this is the end rather than a page that happened to be empty.
        Assert.Equal(3, page.GetProperty("accounts_scanned").GetInt32());
        Assert.Equal(JsonValueKind.Null, page.GetProperty("next_after").ValueKind);
    }

    [Fact]
    public async Task The_service_account_list_says_when_it_stopped_before_the_end()
    {
        var page = Structured(await CallAsync("admin_service_account_list", """{"limit":1}""", Token("users:read")));

        Assert.Equal(1, page.GetProperty("accounts_scanned").GetInt32());
        Assert.False(string.IsNullOrEmpty(page.GetProperty("next_after").GetString()));
    }

    [Fact]
    public async Task The_audit_trail_reads_back_what_was_done()
    {
        var entries = Structured(await CallAsync("admin_audit_read", "{}", Token("users:read")))
            .GetProperty("entries").EnumerateArray().ToList();

        Assert.Contains(entries, e => e.GetProperty("target_handle").GetString() == "robot");
    }

    [Fact]
    public async Task The_audit_trail_narrows_to_one_account()
    {
        var entries = Structured(await CallAsync("admin_audit_read", """{"handle":"ada"}""", Token("users:read")))
            .GetProperty("entries").EnumerateArray().ToList();

        Assert.NotEmpty(entries);
        Assert.All(entries, e => Assert.Equal("ada", e.GetProperty("target_handle").GetString()));
    }

    [Fact]
    public async Task Every_read_tool_says_it_is_read_only()
    {
        var tools = (await ListAsync(Token("users:read"))).GetProperty("result").GetProperty("tools");

        Assert.All(tools.EnumerateArray(), t =>
            Assert.True(t.GetProperty("annotations").GetProperty("readOnlyHint").GetBoolean()));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // plumbing
    // ─────────────────────────────────────────────────────────────────────────

    private static string Token(string scope, string subject = "01J8XKQ7M3N4P5R6S7T8V9W0AD")
    {
        var now = DateTimeOffset.UtcNow;

        return new JwtTokenMinter().MintAccessToken(
            new AccessTokenDescriptor(
                IssuerString.TryCreate(Issuer, out var iss, out var e) ? iss : throw new InvalidOperationException(e),
                ResourceIdentifier.TryRegister(Resource, out var aud, out var error) ? aud! : throw new InvalidOperationException(error),
                SubjectId.FromStorage(subject),
                ClientIdentifier.ForCimd("https://client.example.com/.well-known/oauth-client"),
                GrantId: "grant-1",
                ScopeSet.TryParse(scope, out var scopes, out _) ? scopes : throw new InvalidOperationException(scope),
                now,
                now.AddHours(1),
                JwtId: Guid.NewGuid().ToString("N"),
                Extra: new Dictionary<string, object?>(StringComparer.Ordinal) { ["preferred_username"] = "operator" }),
            Key).Wire;
    }

    private static HttpRequestMessage Request(string method, string @params, string? token)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, Path)
        {
            Content = new StringContent(
                $$"""{"jsonrpc":"2.0","id":1,"method":"{{method}}","params":{{@params}}}""",
                Encoding.UTF8,
                "application/json"),
        };

        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        if (token is not null) request.Headers.Add("Authorization", $"Bearer {token}");
        return request;
    }

    private async Task<JsonElement> ListAsync(string token)
    {
        var response = await _client.SendAsync(Request("tools/list", "{}", token));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return Parse(await response.Content.ReadAsStringAsync());
    }

    private async Task<List<string>> ToolNamesAsync(string token) =>
        [.. (await ListAsync(token)).GetProperty("result").GetProperty("tools").EnumerateArray()
            .Select(t => t.GetProperty("name").GetString()!)];

    private async Task<string> CallRawAsync(string name, string arguments, string token)
    {
        var response = await _client.SendAsync(
            Request("tools/call", $$"""{"name":"{{name}}","arguments":{{arguments}}}""", token));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync();
    }

    private async Task<JsonElement> CallAsync(string name, string arguments, string token) =>
        Parse(await CallRawAsync(name, arguments, token));

    /// <summary>The JSON-RPC message, whether it came as a plain body or as one event.</summary>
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

    private static bool IsError(JsonElement message) =>
        message.GetProperty("result").TryGetProperty("isError", out var isError) && isError.GetBoolean();

    private static string Text(JsonElement message) =>
        string.Concat(message.GetProperty("result").GetProperty("content").EnumerateArray()
            .Select(c => c.GetProperty("text").GetString()));

    private static JsonElement Structured(JsonElement message)
    {
        Assert.False(IsError(message), Text(message));
        return message.GetProperty("result").GetProperty("structuredContent");
    }
}
