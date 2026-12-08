using System.Net;
using System.Text.Json;
using System.Web;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.DependencyInjection;
using Boltway.AuthorizationServer.Metadata;
using Boltway.OAuth.Primitives.Encoding;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Pkce;
using Boltway.Storage.InMemory;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// The <c>name</c> claim: in the access token and the ID token of an account that has a display
/// name, and nowhere when it has none.
/// </summary>
/// <remarks>
/// <para>
/// The <c>client_credentials</c> half is in <see cref="ServiceAccountEndToEndTests"/> and the
/// <c>/userinfo</c> half in <see cref="UserInfoSurfaceTests"/>. What is pinned here is the
/// authorization-code path and what it shares with them: the claim comes from the account record as
/// it is when the token is minted, so a refresh after a rename carries the new name, and an unnamed
/// account gets no claim rather than an empty one.
/// </para>
/// <para>
/// The claim describes and never identifies. <c>sub</c> and <c>preferred_username</c> are asserted
/// beside it everywhere, because a resource server that attributed an action to a <c>name</c> would
/// be attributing it to whatever somebody typed.
/// </para>
/// </remarks>
public sealed class DisplayNameClaimTests
{
    private const string Handle = "ada";
    private const string ClientId = "https://claude.ai/.well-known/oauth-client";
    private const string RedirectUri = "https://claude.ai/api/mcp/auth_callback";

    private static readonly SubjectId SignedIn = SubjectId.FromStorage("user-1");
    private static readonly CodeVerifier Verifier = CodeVerifier.Generate();

    private sealed record World(FlowFixture Fixture, InMemoryUserStore Users);

    /// <summary>A server with one account, optionally named, optionally naming it in access tokens.</summary>
    /// <remarks>
    /// <paramref name="accessTokenMapper"/> is the shipped <c>AddSubjectClaimsFromAccounts</c>, the way
    /// a host turns it on; without it the access token names nobody, and the ID token still reads the
    /// account.
    /// </remarks>
    private static async Task<World> StartAsync(
        string? displayName = "Ada Lovelace",
        bool accessTokenMapper = true,
        bool idTokenCarriesEmail = false)
    {
        var roles = new InMemoryRoleStore();
        var users = new InMemoryUserStore(roles);

        await users.StoreAsync(
            new UserAccount(SignedIn, Handle, "ada@example.com", EmailVerified: true, PasswordHash: null)
            {
                DisplayName = displayName,
            },
            CancellationToken.None);

        var fixture = await FlowFixture.StartAsync(seed =>
        {
            seed.Client = seed.Client with { IdTokenCarriesEmail = idTokenCarriesEmail };

            seed.ConfigureServices = services =>
            {
                services.AddSingleton<IUserStore>(users);
                services.AddSingleton<IRoleStore>(roles);

                if (accessTokenMapper)
                {
                    services.AddSubjectClaimsFromAccounts();
                }
            };

            seed.ConfigureOptions = o => o.ScopesSupported.Add("email");
        });

        return new World(fixture, users);
    }

    private static async Task<JsonElement> TokensAsync(FlowFixture fixture, string scope)
    {
        var redirect = await fixture.Client.GetAsync("/authorize?" + string.Join('&',
            "response_type=code",
            "client_id=" + Uri.EscapeDataString(ClientId),
            "redirect_uri=" + Uri.EscapeDataString(RedirectUri),
            "code_challenge=" + Verifier.ComputeS256Challenge(),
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
                ["code_verifier"] = Verifier.Value,
            }));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        return JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync()).RootElement.Clone();
    }

    private static async Task<JsonElement> RefreshedAsync(FlowFixture fixture, JsonElement tokens)
    {
        using var response = await fixture.Client.PostAsync("/token", new FormUrlEncodedContent(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!,
                ["client_id"] = ClientId,
            }));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        return JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync()).RootElement.Clone();
    }

    private static JsonElement Payload(string jwt)
    {
        Assert.True(Base64Url.TryDecode(jwt.Split('.')[1], out var payload), "The token's payload is not base64url.");

        return JsonDocument.Parse(payload).RootElement.Clone();
    }

    private static JsonElement Access(JsonElement tokens) => Payload(tokens.GetProperty("access_token").GetString()!);

    private static JsonElement Id(JsonElement tokens) => Payload(tokens.GetProperty("id_token").GetString()!);

    // ─────────────────────────────────────────────────────────────────────────
    // The access token
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_named_account_says_its_name_in_the_access_token()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        var access = Access(await TokensAsync(fixture, "mcp:tools"));

        Assert.Equal("Ada Lovelace", access.GetProperty("name").GetString());

        // Beside the identifying claims, never in place of them.
        Assert.Equal(Handle, access.GetProperty("preferred_username").GetString());
        Assert.Equal(SignedIn.Value, access.GetProperty("sub").GetString());
    }

    /// <summary>The name is free text, so it is written as the JSON string it is, whatever is in it.</summary>
    [Fact]
    public async Task A_name_with_quotes_markup_and_non_ascii_text_survives_the_token()
    {
        const string Name = "Ada \"Countess\" <b>Lovelace</b> Áda ☕";

        var world = await StartAsync(Name);
        await using var fixture = world.Fixture;

        var tokens = await TokensAsync(fixture, "openid mcp:tools");

        Assert.Equal(Name, Access(tokens).GetProperty("name").GetString());
        Assert.Equal(Name, Id(tokens).GetProperty("name").GetString());
    }

    /// <summary>An account nobody named has no <c>name</c>, not an empty one.</summary>
    [Fact]
    public async Task An_unnamed_account_has_no_name_in_the_access_token()
    {
        var world = await StartAsync(displayName: null);
        await using var fixture = world.Fixture;

        var access = Access(await TokensAsync(fixture, "mcp:tools"));

        Assert.False(access.TryGetProperty("name", out _));

        // The mapper ran, so this is the claim being absent rather than the mapper.
        Assert.Equal(Handle, access.GetProperty("preferred_username").GetString());
    }

    /// <summary>Without the account mapper the access token names nobody, the name included.</summary>
    /// <remarks>
    /// The default <c>SubjectClaimsTests</c> pins for the handle, kept for the name: a deployment that
    /// never opted in to account claims must not start putting a person's words into its tokens
    /// because the directory gained a column.
    /// </remarks>
    [Fact]
    public async Task Without_the_account_mapper_the_access_token_carries_no_name()
    {
        var world = await StartAsync(accessTokenMapper: false);
        await using var fixture = world.Fixture;

        var access = Access(await TokensAsync(fixture, "mcp:tools"));

        Assert.False(access.TryGetProperty("name", out _));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // The ID token
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The ID token names the person whenever <c>openid</c> was granted, with no flag.</summary>
    /// <remarks>
    /// No <c>IdTokenCarriesEmail</c> and no <c>email</c> scope: the name is what a client needs to
    /// greet the person it just signed in, and unlike the address it is not something the person
    /// has to consent to release to the client that asked for their identity.
    /// </remarks>
    [Fact]
    public async Task A_named_account_says_its_name_in_the_id_token()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        var id = Id(await TokensAsync(fixture, "openid mcp:tools"));

        Assert.Equal("Ada Lovelace", id.GetProperty("name").GetString());
        Assert.Equal(SignedIn.Value, id.GetProperty("sub").GetString());

        // Only the name: the address stays behind its flag and its scope.
        Assert.False(id.TryGetProperty("email", out _));
        Assert.False(id.TryGetProperty("preferred_username", out _));
    }

    /// <summary>A client marked to receive the address gets the name beside it.</summary>
    [Fact]
    public async Task The_name_and_the_address_travel_together_when_both_are_asked_for()
    {
        var world = await StartAsync(idTokenCarriesEmail: true);
        await using var fixture = world.Fixture;

        var id = Id(await TokensAsync(fixture, "openid email mcp:tools"));

        Assert.Equal("Ada Lovelace", id.GetProperty("name").GetString());
        Assert.Equal("ada@example.com", id.GetProperty("email").GetString());
        Assert.True(id.GetProperty("email_verified").GetBoolean());
    }

    [Fact]
    public async Task An_unnamed_account_has_no_name_in_the_id_token()
    {
        var world = await StartAsync(displayName: null, idTokenCarriesEmail: true);
        await using var fixture = world.Fixture;

        var id = Id(await TokensAsync(fixture, "openid email mcp:tools"));

        Assert.False(id.TryGetProperty("name", out _));
        Assert.Equal("ada@example.com", id.GetProperty("email").GetString());
    }

    /// <summary>With no <c>openid</c> there is no ID token, and so no claim to put the name in.</summary>
    [Fact]
    public async Task Without_openid_there_is_no_id_token()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        var tokens = await TokensAsync(fixture, "mcp:tools");

        Assert.False(tokens.TryGetProperty("id_token", out _));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // After the name changes
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>A refresh carries the name as the directory holds it then, in both tokens.</summary>
    /// <remarks>
    /// Read from the account on every mint rather than copied from the grant, so a rename reaches a
    /// signed-in client within one access-token lifetime and a cleared name stops being said as soon
    /// as the next token is issued. The grant stores no name to go stale.
    /// </remarks>
    [Fact]
    public async Task A_refresh_carries_the_name_the_directory_holds_now()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        var first = await TokensAsync(fixture, "openid offline_access mcp:tools");

        Assert.Equal("Ada Lovelace", Access(first).GetProperty("name").GetString());

        await world.Users.SetDisplayNameAsync(SignedIn, "Ada King", CancellationToken.None);

        var second = await RefreshedAsync(fixture, first);

        Assert.Equal("Ada King", Access(second).GetProperty("name").GetString());
        Assert.Equal("Ada King", Id(second).GetProperty("name").GetString());

        await world.Users.SetDisplayNameAsync(SignedIn, null, CancellationToken.None);

        var third = await RefreshedAsync(fixture, second);

        Assert.False(Access(third).TryGetProperty("name", out _));
        Assert.False(Id(third).TryGetProperty("name", out _));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // The metadata
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The document says <c>name</c> is a claim this server can emit, now that it can.</summary>
    /// <remarks>
    /// <c>MetadataHonestyTests</c> holds the two lists equal in both directions. This is the other
    /// half of that bargain, so removing the claim from both together - which that test would let
    /// through - is a failure here.
    /// </remarks>
    [Fact]
    public void The_metadata_lists_name_as_a_supported_claim()
    {
        Assert.Contains("name", MetadataBuilder.ClaimsSupported);
    }
}
