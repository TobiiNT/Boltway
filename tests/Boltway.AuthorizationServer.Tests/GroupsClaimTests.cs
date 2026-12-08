using System.Net;
using System.Text.Json;
using System.Web;
using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.Metadata;
using Boltway.OAuth.Primitives.Diagnostics;
using Boltway.OAuth.Primitives.Encoding;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Pkce;
using Boltway.OAuth.Primitives.Scopes;
using Boltway.Storage.InMemory;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// The groups claim: what a token says about which groups its subject belongs to.
/// </summary>
/// <remarks>
/// <para>
/// Every test drives a real exchange at <c>/token</c> and reads the bytes that come back, because the
/// promises are about the wire: the claim is absent unless a deployment turned it on, it is the
/// flattened set of names, it is the same after a refresh as before, and a subject over the limit is
/// refused rather than handed a shortened list.
/// </para>
/// <para>
/// Each refusal test has a control beside it that crosses the same path and is accepted, because a
/// test asserting a refusal proves nothing about a path that refuses everything.
/// </para>
/// </remarks>
public sealed class GroupsClaimTests
{
    private const string ClientId = "https://claude.ai/.well-known/oauth-client";
    private const string RedirectUri = "https://claude.ai/api/mcp/auth_callback";

    /// <summary>The subject <see cref="AuthorizationServerOptionsSeed.SignedInUser"/> uses.</summary>
    private static readonly SubjectId SignedIn = SubjectId.FromStorage("user-1");

    private static readonly CodeVerifier Verifier = CodeVerifier.Generate();

    // ─────────────────────────────────────────────────────────────────────────
    // Fixtures
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A directory where the signed-in account is in <c>writers</c>, which sits inside
    /// <c>editorial</c>, which sits inside <c>staff</c>; and an <c>unrelated</c> group it is not in.
    /// </summary>
    private static InMemoryGroupStore Directory()
    {
        var groups = new InMemoryGroupStore();

        foreach (var name in new[] { "staff", "editorial", "writers", "unrelated" })
        {
            groups.StoreAsync(new GroupDefinition(name, name), CancellationToken.None).GetAwaiter().GetResult();
        }

        Nest(groups, "staff", "editorial");
        Nest(groups, "editorial", "writers");

        groups.AddMemberAsync(RealmId.Default, "writers", GroupMember.User(SignedIn), CancellationToken.None)
            .GetAwaiter().GetResult();

        return groups;
    }

    private static void Nest(InMemoryGroupStore groups, string outer, string inner) =>
        groups.AddMemberAsync(RealmId.Default, outer, GroupMember.Group(inner), CancellationToken.None)
            .GetAwaiter().GetResult();

    private static Task<FlowFixture> StartAsync(
        InMemoryGroupStore groups, Action<GroupsClaimOptions>? claim = null, Action<AuthorizationServerOptionsSeed>? extra = null)
    {
        var users = new InMemoryUserStore();

        users.StoreAsync(new UserAccount(SignedIn, "ada", null, false, null), CancellationToken.None)
            .GetAwaiter().GetResult();

        return FlowFixture.StartAsync(seed =>
        {
            seed.ConfigureServices = services =>
            {
                services.AddSingleton<IUserStore>(users);
                services.AddSingleton<IGroupStore>(groups);
            };

            seed.ConfigureOptions = options =>
            {
                options.GroupsClaim.Enabled = true;
                claim?.Invoke(options.GroupsClaim);
            };

            extra?.Invoke(seed);
        });
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Driving the flow
    // ─────────────────────────────────────────────────────────────────────────

    private static async Task<string> CodeAsync(FlowFixture fixture, string scope = "mcp:tools offline_access")
    {
        var response = await fixture.Client.GetAsync("/authorize?" + string.Join('&',
            "response_type=code",
            "client_id=" + Uri.EscapeDataString(ClientId),
            "redirect_uri=" + Uri.EscapeDataString(RedirectUri),
            "code_challenge=" + Verifier.ComputeS256Challenge(),
            "code_challenge_method=S256",
            "scope=" + Uri.EscapeDataString(scope),
            "resource=" + Uri.EscapeDataString(Build.Resource),
            "state=opaque-state"));

        Assert.Equal(HttpStatusCode.SeeOther, response.StatusCode);

        var code = HttpUtility.ParseQueryString(new Uri(response.Headers.Location!.ToString()).Query)["code"];
        Assert.False(string.IsNullOrEmpty(code), $"No code in {response.Headers.Location}");

        return code!;
    }

    private static Task<HttpResponseMessage> ExchangeAsync(FlowFixture fixture, string code) =>
        fixture.Client.PostAsync("/token", new FormUrlEncodedContent(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["client_id"] = ClientId,
                ["redirect_uri"] = RedirectUri,
                ["code_verifier"] = Verifier.Value,
            }));

    private static Task<HttpResponseMessage> RefreshAsync(FlowFixture fixture, string refreshToken) =>
        fixture.Client.PostAsync("/token", new FormUrlEncodedContent(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = refreshToken,
                ["client_id"] = ClientId,
            }));

    private static async Task<JsonElement> BodyAsync(HttpResponseMessage response) =>
        JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync()).RootElement.Clone();

    /// <summary>A JWT's payload, decoded rather than validated - the question is what is on the wire.</summary>
    private static JsonElement Payload(string wire)
    {
        Assert.True(Base64Url.TryDecode(wire.Split('.')[1], out var payload), "The token's payload is not base64url.");

        return JsonDocument.Parse(payload).RootElement.Clone();
    }

    private static async Task<JsonElement> AccessTokenAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        return Payload((await BodyAsync(response)).GetProperty("access_token").GetString()!);
    }

    private static string[] Present(JsonElement payload, string claim = "groups") =>
        Groups(payload, claim) ?? throw new Xunit.Sdk.XunitException($"The token carries no `{claim}` claim.");

    private static string[]? Groups(JsonElement payload, string claim = "groups")
    {
        if (!payload.TryGetProperty(claim, out var value))
        {
            return null;
        }

        // An array always, and the type is part of the promise: a resource server branching on the
        // JSON type reads one group wrong the day somebody joins a second.
        Assert.Equal(JsonValueKind.Array, value.ValueKind);

        return [.. value.EnumerateArray().Select(e => e.GetString()!)];
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Off unless asked for
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// With the claim off, a token carries no groups, however many the account belongs to.
    /// </summary>
    /// <remarks>
    /// The default, and the reason it is the default: turning this server's version up must not
    /// change a token an existing deployment issues.
    /// </remarks>
    [Fact]
    public async Task Off_by_default_a_token_carries_no_groups()
    {
        await using var fixture = await StartAsync(Directory(), claim => claim.Enabled = false);

        var payload = await AccessTokenAsync(await ExchangeAsync(fixture, await CodeAsync(fixture)));

        Assert.Null(Groups(payload));
        Assert.False(new AuthorizationServerOptions().GroupsClaim.Enabled);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // What the claim says
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// The access token carries every group the account reaches, by name, each once, in order.
    /// </summary>
    [Fact]
    public async Task The_access_token_carries_the_flattened_groups_by_name()
    {
        await using var fixture = await StartAsync(Directory());

        var payload = await AccessTokenAsync(await ExchangeAsync(fixture, await CodeAsync(fixture)));

        Assert.Equal(["editorial", "staff", "writers"], Present(payload));
    }

    /// <summary>A refresh carries the same claim, read again from the directory.</summary>
    /// <remarks>
    /// The same method mints both, and this is what holds it: a claim present after sign-in and gone
    /// after the first refresh is the "it stopped working overnight" failure. And it is read again,
    /// not copied from the grant, so removing somebody reaches their next token.
    /// </remarks>
    [Fact]
    public async Task A_refresh_carries_the_claim_and_sees_a_removal()
    {
        var groups = Directory();

        await using var fixture = await StartAsync(groups);

        var first = await ExchangeAsync(fixture, await CodeAsync(fixture));
        var refreshToken = (await BodyAsync(first)).GetProperty("refresh_token").GetString()!;

        Assert.Equal(["editorial", "staff", "writers"], Present(await AccessTokenAsync(first)));

        // Out of `editorial` by unnesting `writers`: everything that edge reached goes with it.
        await groups.RemoveMemberAsync(RealmId.Default, "editorial", GroupMember.Group("writers"), CancellationToken.None);

        var refreshed = await RefreshAsync(fixture, refreshToken);

        Assert.Equal(["writers"], Present(await AccessTokenAsync(refreshed)));
    }

    /// <summary>
    /// An account in no group gets an empty array, not an absent claim.
    /// </summary>
    /// <remarks>
    /// Absent means "this server did not say", which is what a resource server reads from a
    /// deployment with the claim off. Empty means "this server looked and found none", and the two
    /// must stay distinguishable.
    /// </remarks>
    [Fact]
    public async Task An_account_in_no_group_carries_an_empty_array()
    {
        await using var fixture = await StartAsync(new InMemoryGroupStore());

        var payload = await AccessTokenAsync(await ExchangeAsync(fixture, await CodeAsync(fixture)));

        Assert.Equal([], Present(payload));
    }

    /// <summary>The deployment names the claim.</summary>
    [Fact]
    public async Task The_claim_name_is_the_deployments()
    {
        await using var fixture = await StartAsync(Directory(), claim => claim.ClaimName = "teams");

        var payload = await AccessTokenAsync(await ExchangeAsync(fixture, await CodeAsync(fixture)));

        Assert.Equal(["editorial", "staff", "writers"], Present(payload, "teams"));
        Assert.Null(Groups(payload));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // The ID token
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The ID token does not carry the claim unless the deployment asks for that too.</summary>
    [Fact]
    public async Task The_id_token_carries_the_claim_only_when_asked()
    {
        await using (var off = await StartAsync(Directory()))
        {
            var body = await BodyAsync(await ExchangeAsync(off, await CodeAsync(off, "openid mcp:tools")));

            Assert.Null(Groups(Payload(body.GetProperty("id_token").GetString()!)));
            Assert.NotNull(Groups(Payload(body.GetProperty("access_token").GetString()!)));
        }

        await using var on = await StartAsync(Directory(), claim => claim.IncludeInIdToken = true);

        var asked = await BodyAsync(await ExchangeAsync(on, await CodeAsync(on, "openid mcp:tools")));

        Assert.Equal(
            ["editorial", "staff", "writers"],
            Present(Payload(asked.GetProperty("id_token").GetString()!)));
    }

    /// <summary>
    /// <c>claims_supported</c> names the claim exactly when the ID token can carry it.
    /// </summary>
    /// <remarks>
    /// The list describes the ID token and <c>/userinfo</c>; the access token is not in its scope.
    /// So the claim is advertised with <c>IncludeInIdToken</c> and not without it, under whatever name
    /// the deployment chose.
    /// </remarks>
    [Fact]
    public void Claims_supported_names_the_claim_when_the_id_token_carries_it()
    {
        Assert.DoesNotContain("groups", Document(_ => { }).ClaimsSupported!);
        Assert.DoesNotContain("groups", Document(o => o.GroupsClaim.Enabled = true).ClaimsSupported!);

        Assert.Contains("teams", Document(o =>
        {
            o.GroupsClaim.Enabled = true;
            o.GroupsClaim.IncludeInIdToken = true;
            o.GroupsClaim.ClaimName = "teams";
        }).ClaimsSupported!);
    }

    private static AuthorizationServerMetadata Document(Action<AuthorizationServerOptions> configure)
    {
        var options = new AuthorizationServerOptions
        {
            Issuer = Build.Issuer,
            RefreshTokenDerivationKey = Build.DerivationKey,
        };

        options.ScopesSupported.Add("openid");
        options.ScopesSupported.Add("offline_access");
        configure(options);

        return MetadataBuilder.Build(options);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // The limit
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Over the limit, the exchange is refused with a stable reason - and the code survives it.
    /// </summary>
    /// <remarks>
    /// The account reaches three groups and the limit is two. Refused as <c>invalid_grant</c>, logged
    /// as <see cref="ReasonCode.GroupClaimLimitExceeded"/>, and checked before the code is redeemed:
    /// once an administrator removes one membership the same code exchanges, which is the proof that
    /// the refusal spent nothing.
    /// </remarks>
    [Fact]
    public async Task Over_the_limit_the_exchange_is_refused_and_the_code_is_not_spent()
    {
        var groups = Directory();

        await using var fixture = await StartAsync(groups, claim => claim.MaxGroups = 2);

        var code = await CodeAsync(fixture);
        var refused = await ExchangeAsync(fixture, code);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal("invalid_grant", (await BodyAsync(refused)).GetProperty("error").GetString());

        var line = Assert.Single(fixture.Logs.Rejections);
        Assert.Equal(nameof(ReasonCode.GroupClaimLimitExceeded), line.Property("Reason"));

        await groups.RemoveMemberAsync(RealmId.Default, "staff", GroupMember.Group("editorial"), CancellationToken.None);

        Assert.Equal(["editorial", "writers"], Present(await AccessTokenAsync(await ExchangeAsync(fixture, code))));
    }

    /// <summary>The control: exactly at the limit is issued, whole.</summary>
    [Fact]
    public async Task At_the_limit_the_token_is_issued_whole()
    {
        await using var fixture = await StartAsync(Directory(), claim => claim.MaxGroups = 3);

        var payload = await AccessTokenAsync(await ExchangeAsync(fixture, await CodeAsync(fixture)));

        Assert.Equal(["editorial", "staff", "writers"], Present(payload));
    }

    /// <summary>
    /// A refresh over the limit is refused before the refresh token rotates, so it works again once
    /// the membership is fixed.
    /// </summary>
    [Fact]
    public async Task Over_the_limit_a_refresh_is_refused_and_the_refresh_token_survives()
    {
        var groups = Directory();

        await using var fixture = await StartAsync(groups, claim => claim.MaxGroups = 3);

        var first = await ExchangeAsync(fixture, await CodeAsync(fixture));
        var refreshToken = (await BodyAsync(first)).GetProperty("refresh_token").GetString()!;

        Assert.Equal(3, Present(await AccessTokenAsync(first)).Length);

        // A fourth group after sign-in, which is the order this happens in a real directory.
        await groups.AddMemberAsync(RealmId.Default, "unrelated", GroupMember.User(SignedIn), CancellationToken.None);

        var refused = await RefreshAsync(fixture, refreshToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal("invalid_grant", (await BodyAsync(refused)).GetProperty("error").GetString());
        Assert.Equal(nameof(ReasonCode.GroupClaimLimitExceeded), Assert.Single(fixture.Logs.Rejections).Property("Reason"));

        await groups.RemoveMemberAsync(RealmId.Default, "unrelated", GroupMember.User(SignedIn), CancellationToken.None);

        // The same refresh token, which a refusal after rotation would have spent.
        var recovered = await RefreshAsync(fixture, refreshToken);

        Assert.Equal(["editorial", "staff", "writers"], Present(await AccessTokenAsync(recovered)));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Machine tokens
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A <c>client_credentials</c> token carries the groups of the account the client acts as.
    /// </summary>
    /// <remarks>
    /// The client is made a member by putting its owner in the group, because the token is issued
    /// for the owner's subject - the same account a person's token is about, read the same way.
    /// </remarks>
    [Fact]
    public async Task A_service_accounts_token_carries_its_owners_groups()
    {
        await using var fixture = await StartAsync(Directory(), extra: seed =>
        {
            _ = ScopeSet.TryParse("mcp:tools", out var scopes, out _);

            seed.Client = Build.Client(ClientId, ClientType.Confidential) with
            {
                GrantTypes = ["client_credentials"],
                AllowedScopes = scopes,
                Owner = SignedIn,
            };

            seed.ConfigureOptions += o => o.GrantTypesSupported.Add("client_credentials");
        });

        var response = await fixture.Client.PostAsync("/token", new FormUrlEncodedContent(
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = ClientId,
                ["resource"] = Build.Resource,
            }));

        var payload = await AccessTokenAsync(response);

        Assert.Equal(SignedIn.Value, payload.GetProperty("sub").GetString());
        Assert.Equal(["editorial", "staff", "writers"], Present(payload));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Startup
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The claim on with nowhere to read groups from is a startup failure, not an empty claim.</summary>
    [Fact]
    public async Task On_with_no_group_store_the_server_refuses_to_start()
    {
        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => FlowFixture.StartAsync(seed =>
            seed.ConfigureOptions = o => o.GroupsClaim.Enabled = true));

        Assert.Contains("IGroupStore", thrown.ToString(), StringComparison.Ordinal);
    }

    /// <summary>A claim name this server already writes, and a limit out of range, are refused at startup.</summary>
    [Theory]
    [InlineData("sub", 100)]
    [InlineData("role", 100)]
    [InlineData("name", 100)]
    [InlineData("has space", 100)]
    [InlineData("groups", 0)]
    [InlineData("groups", GroupsClaimOptions.MaxGroupsCeiling + 1)]
    public void A_bad_setting_is_refused(string name, int limit)
    {
        var options = new GroupsClaimOptions { ClaimName = name, MaxGroups = limit };

        Assert.False(options.TryValidate(out var errors));
        Assert.Single(errors);
    }

    /// <summary>The control: the defaults validate.</summary>
    [Fact]
    public void The_defaults_validate()
    {
        var options = new GroupsClaimOptions();

        Assert.True(options.TryValidate(out _));
        Assert.Equal("groups", options.ClaimName);
        Assert.Equal(100, options.MaxGroups);
        Assert.False(options.IncludeInIdToken);
    }
}
