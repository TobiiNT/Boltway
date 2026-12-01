using System.Net;
using System.Text.Json;
using System.Web;
using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Pkce;
using Boltway.Storage.InMemory;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// <c>ClientRecord.IdTokenCarriesEmail</c>: a client the operator marks receives the address in the
/// ID token, under the same <c>email</c> scope that releases it from <c>/userinfo</c>.
/// </summary>
/// <remarks>
/// <para>
/// The case that needed it is a relying party that reads the ID token and nothing else - an
/// identity-aware proxy configured with a generic OIDC provider, whose documentation names the ID
/// token's <c>email</c> claim as where it finds the user and offers no field for a userinfo
/// endpoint. Against a server whose ID token carries only <c>sub</c>, that relying party has no
/// address to put a policy on, so the integration cannot be built at all.
/// </para>
/// <para>
/// Off by default, and each control is the default holding: no flag, no address; the flag without
/// the <c>email</c> scope, no address. A refresh issues the same ID token as the code exchange, so a
/// client is not handed an address for an hour and then a token without it.
/// </para>
/// </remarks>
public sealed class IdTokenEmailTests
{
    private const string ClientId = "https://claude.ai/.well-known/oauth-client";
    private const string RedirectUri = "https://claude.ai/api/mcp/auth_callback";
    private const string Email = "ada@example.com";

    private static async Task<FlowFixture> StartAsync(bool flag, bool verified = true)
    {
        var users = new InMemoryUserStore();
        await users.StoreAsync(
            new UserAccount(SubjectId.FromStorage("user-1"), "ada", Email, EmailVerified: verified, PasswordHash: null),
            CancellationToken.None);

        return await FlowFixture.StartAsync(seed =>
        {
            seed.Client = seed.Client with { IdTokenCarriesEmail = flag };
            seed.ConfigureServices = services => services.AddSingleton<IUserStore>(users);
            seed.ConfigureOptions = o => o.ScopesSupported.Add("email");
        });
    }

    private static async Task<JsonElement> TokensAsync(FlowFixture fixture, string scope)
    {
        var verifier = CodeVerifier.Generate();
        var redirect = await fixture.Client.GetAsync("/authorize?" + string.Join('&',
            "response_type=code",
            "client_id=" + Uri.EscapeDataString(ClientId),
            "redirect_uri=" + Uri.EscapeDataString(RedirectUri),
            "code_challenge=" + verifier.ComputeS256Challenge(),
            "code_challenge_method=S256",
            "scope=" + Uri.EscapeDataString(scope),
            "resource=" + Uri.EscapeDataString(Build.Resource),
            "nonce=n-abc",
            "state=opaque-state"));

        Assert.Equal(HttpStatusCode.SeeOther, redirect.StatusCode);
        var code = HttpUtility.ParseQueryString(new Uri(redirect.Headers.Location!.ToString()).Query)["code"];
        Assert.False(string.IsNullOrEmpty(code), $"No code in {redirect.Headers.Location}");

        using var response = await fixture.Client.PostAsync("/token", new FormUrlEncodedContent(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code!,
                ["client_id"] = ClientId,
                ["redirect_uri"] = RedirectUri,
                ["code_verifier"] = verifier.Value,
            }));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync()).RootElement.Clone();
    }

    private static JsonElement Payload(string jwt)
    {
        var payload = jwt.Split('.')[1];
        var padded = payload.Replace('-', '+').Replace('_', '/').PadRight((payload.Length + 3) / 4 * 4, '=');
        return JsonDocument.Parse(Convert.FromBase64String(padded)).RootElement.Clone();
    }

    [Fact]
    public async Task A_marked_client_granted_email_gets_the_address_in_the_id_token_and_again_after_a_refresh()
    {
        await using var fixture = await StartAsync(flag: true);

        var tokens = await TokensAsync(fixture, "openid email offline_access mcp:tools");

        var idToken = Payload(tokens.GetProperty("id_token").GetString()!);
        Assert.Equal(Email, idToken.GetProperty("email").GetString());
        Assert.True(idToken.GetProperty("email_verified").GetBoolean());
        Assert.Equal("user-1", idToken.GetProperty("sub").GetString());
        Assert.False(idToken.TryGetProperty("role", out _)); // the address, and nothing the flag does not name

        using var refreshed = await fixture.Client.PostAsync("/token", new FormUrlEncodedContent(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!,
                ["client_id"] = ClientId,
            }));
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        var again = JsonDocument.Parse(await refreshed.Content.ReadAsByteArrayAsync()).RootElement;
        Assert.Equal(Email, Payload(again.GetProperty("id_token").GetString()!).GetProperty("email").GetString());
    }

    [Fact]
    public async Task An_unverified_address_goes_out_marked_unverified_never_as_verified()
    {
        await using var fixture = await StartAsync(flag: true, verified: false);

        var idToken = Payload((await TokensAsync(fixture, "openid email mcp:tools")).GetProperty("id_token").GetString()!);

        Assert.Equal(Email, idToken.GetProperty("email").GetString());
        Assert.False(idToken.GetProperty("email_verified").GetBoolean());
    }

    [Fact]
    public async Task Without_the_flag_the_id_token_carries_no_address()
    {
        await using var fixture = await StartAsync(flag: false);

        var idToken = Payload((await TokensAsync(fixture, "openid email mcp:tools")).GetProperty("id_token").GetString()!);

        Assert.False(idToken.TryGetProperty("email", out _));
        Assert.False(idToken.TryGetProperty("email_verified", out _));
    }

    [Fact]
    public async Task With_the_flag_and_without_the_email_scope_the_id_token_carries_no_address()
    {
        await using var fixture = await StartAsync(flag: true);

        var idToken = Payload((await TokensAsync(fixture, "openid mcp:tools")).GetProperty("id_token").GetString()!);

        Assert.False(idToken.TryGetProperty("email", out _));
        Assert.False(idToken.TryGetProperty("email_verified", out _));
    }
}
