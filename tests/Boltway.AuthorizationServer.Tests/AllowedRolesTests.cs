using System.Net;
using System.Text.Json;
using System.Web;
using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Resources;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.OAuth.Primitives.Pkce;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// <see cref="ClientRecord.AllowedRoles"/> and <see cref="ResourceRegistration.AllowedRoles"/> - which
/// accounts may sign in to a client, or obtain a token for a resource, at all. X-43.
/// </summary>
/// <remarks>
/// <para>
/// The question <see cref="IScopeEntitlementPolicy"/> cannot answer. It narrows scopes per account and
/// never sees the client, so a client that asks for nothing but <c>openid email</c> - every ordinary
/// sign-in - is reachable by every account in the directory. Measured 2026-12-02 against a
/// third-party CMS signing in through this server: an account holding none of the roles the CMS
/// was set up for still got a user created on the CMS side.
/// </para>
/// <para>
/// Every refusal here has a sibling that proves the same path accepts an account holding the role,
/// because a gate that refused everyone would pass every refusal test.
/// </para>
/// </remarks>
public sealed class AllowedRolesTests
{
    private const string ClientId = "https://claude.ai/.well-known/oauth-client";

    private static readonly CodeVerifier Verifier = CodeVerifier.Generate();

    /// <summary>Who <see cref="FlowFixture"/> signs in by default.</summary>
    private static readonly OAuth.Primitives.Ids.SubjectId Subject = OAuth.Primitives.Ids.SubjectId.FromStorage("user-1");

    private static async Task<FlowFixture> StartAsync(
        IReadOnlyList<string>? clientRoles = null,
        IReadOnlyList<string>? resourceRoles = null,
        IReadOnlyList<string>? held = null,
        bool accountExists = true,
        Action<InMemoryDirectory>? capture = null) =>
        await FlowFixture.StartAsync(seed =>
        {
            seed.Client = Build.Client(ClientId, ClientType.Confidential) with { AllowedRoles = clientRoles };

            seed.ConfigureServices = services =>
            {
                var directory = new InMemoryDirectory();

                if (accountExists)
                {
                    directory.Add(seed.SignedInUser!.Value.Subject, held ?? []);
                }

                capture?.Invoke(directory);

                services.AddSingleton<IUserStore>(directory.Users);
                services.AddSingleton<IRoleStore>(directory.Roles);

                if (resourceRoles is not null)
                {
                    // Replaces the fixture's registry: the last registration of a service is the one
                    // resolved, and this one differs only in the gate on the first resource.
                    services.AddSingleton<IResourceRegistry>(new TestResourceRegistry()
                        .Add(Build.Resource, "mcp:tools")
                        .Add(Build.OtherResource, "mcp:tools")
                        .AllowRoles(Build.Resource, resourceRoles));
                }
            };
        });

    private static string AuthorizeUrl(string scope = "openid mcp:tools offline_access") =>
        "/authorize?response_type=code"
        + "&client_id=" + HttpUtility.UrlEncode(ClientId)
        + "&redirect_uri=" + HttpUtility.UrlEncode("https://claude.ai/api/mcp/auth_callback")
        + "&scope=" + HttpUtility.UrlEncode(scope)
        + "&resource=" + HttpUtility.UrlEncode(Build.Resource)
        + "&state=xyz&code_challenge=" + Verifier.ComputeS256Challenge() + "&code_challenge_method=S256";

    private static System.Collections.Specialized.NameValueCollection Query(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.SeeOther, response.StatusCode);
        return HttpUtility.ParseQueryString(response.Headers.Location!.Query);
    }

    private static void AssertAccessDenied(HttpResponseMessage response)
    {
        var query = Query(response);

        Assert.Equal("access_denied", query["error"]);
        Assert.Null(query["code"]);

        // The state goes back like every other redirected error: a client that cannot match the
        // response to its request cannot tell its user what happened.
        Assert.Equal("xyz", query["state"]);
    }

    private static void AssertCodeIssued(HttpResponseMessage response) =>
        Assert.False(string.IsNullOrEmpty(Query(response)["code"]), response.Headers.Location!.ToString());

    // ─────────────────────────────────────────────────────────────────────────
    // The client's list
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>An account holding the client's role signs in. The control for the refusal below.</summary>
    [Fact]
    public async Task An_account_holding_the_clients_role_is_issued_a_code()
    {
        await using var fixture = await StartAsync(clientRoles: ["editor"], held: ["editor"]);

        AssertCodeIssued(await fixture.Client.GetAsync(AuthorizeUrl()));
    }

    /// <summary>
    /// An account holding none of the client's roles is refused with <c>access_denied</c>, even for a
    /// bare sign-in.
    /// </summary>
    /// <remarks>
    /// <c>openid</c> alone is the case that matters: it is all an ordinary relying party asks for, so a
    /// scope filter has nothing to remove, and before this check the account was signed in.
    /// </remarks>
    [Fact]
    public async Task An_account_holding_none_of_the_clients_roles_is_refused()
    {
        await using var fixture = await StartAsync(clientRoles: ["editor"], held: ["staff"]);

        AssertAccessDenied(await fixture.Client.GetAsync(AuthorizeUrl("openid")));
    }

    /// <summary>Holding any one of several listed roles is enough.</summary>
    [Fact]
    public async Task Any_one_listed_role_is_enough()
    {
        await using var fixture = await StartAsync(clientRoles: ["editor", "reviewer"], held: ["staff", "reviewer"]);

        AssertCodeIssued(await fixture.Client.GetAsync(AuthorizeUrl()));
    }

    /// <summary>
    /// Roles are compared ordinally: <c>Editor</c> is not <c>editor</c>.
    /// </summary>
    /// <remarks>
    /// The same comparison every other consumer of a role string makes. A case-insensitive gate would
    /// be the one place two role ids that the directory keeps apart were treated as one.
    /// </remarks>
    [Fact]
    public async Task Roles_are_compared_ordinally()
    {
        await using var fixture = await StartAsync(clientRoles: ["editor"], held: ["Editor"]);

        AssertAccessDenied(await fixture.Client.GetAsync(AuthorizeUrl()));
    }

    /// <summary>
    /// An empty list admits nobody.
    /// </summary>
    /// <remarks>
    /// Empty is not absent. Reading <c>[]</c> as "no restriction" would make the smallest edit to a
    /// list - removing its last role - open the client to every account, which is the opposite of
    /// what the person making it was doing. The host refuses an empty list at startup for the same
    /// reason; the library fails closed in case some other configuration source produces one.
    /// </remarks>
    [Fact]
    public async Task An_empty_list_admits_nobody()
    {
        await using var fixture = await StartAsync(clientRoles: [], held: ["editor"]);

        AssertAccessDenied(await fixture.Client.GetAsync(AuthorizeUrl()));
    }

    /// <summary>
    /// A session naming an account the directory no longer has is refused.
    /// </summary>
    /// <remarks>
    /// Reachable: a session outlives the account it names. Treating a missing account as one with no
    /// restriction would make deleting an account the way past the gate.
    /// </remarks>
    [Fact]
    public async Task A_session_naming_no_account_is_refused()
    {
        await using var fixture = await StartAsync(clientRoles: ["editor"], accountExists: false);

        AssertAccessDenied(await fixture.Client.GetAsync(AuthorizeUrl()));
    }

    /// <summary>
    /// With no list anywhere, nothing changes - not even a directory read.
    /// </summary>
    /// <remarks>
    /// The default for every client and resource that existed before the property, and the session
    /// here names an account the directory does not have: if the gate ran at all it would refuse.
    /// </remarks>
    [Fact]
    public async Task No_list_means_no_restriction()
    {
        await using var fixture = await StartAsync(accountExists: false);

        AssertCodeIssued(await fixture.Client.GetAsync(AuthorizeUrl()));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // The resource's list
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>An account holding the resource's role obtains a code for it. The control.</summary>
    [Fact]
    public async Task An_account_holding_the_resources_role_is_issued_a_code()
    {
        await using var fixture = await StartAsync(resourceRoles: ["staff"], held: ["staff"]);

        AssertCodeIssued(await fixture.Client.GetAsync(AuthorizeUrl()));
    }

    /// <summary>
    /// An account holding none of a requested resource's roles is refused, whatever client asked.
    /// </summary>
    /// <remarks>
    /// The list on the resource is the one that reaches clients nobody registered: a client that
    /// describes itself by a metadata URL has no entry to carry a list, so a resource that only some
    /// accounts may use has to say so itself.
    /// </remarks>
    [Fact]
    public async Task An_account_holding_none_of_the_resources_roles_is_refused()
    {
        await using var fixture = await StartAsync(resourceRoles: ["staff"], held: ["editor"]);

        AssertAccessDenied(await fixture.Client.GetAsync(AuthorizeUrl()));
    }

    /// <summary>
    /// A resource's list binds only requests for that resource.
    /// </summary>
    /// <remarks>
    /// The same account, refused for the gated resource above, is issued a code for the other one.
    /// A gate that read every registration rather than the requested ones would refuse here.
    /// </remarks>
    [Fact]
    public async Task A_resources_list_does_not_reach_another_resource()
    {
        await using var fixture = await StartAsync(resourceRoles: ["staff"], held: ["editor"]);

        var url = AuthorizeUrl().Replace(
            HttpUtility.UrlEncode(Build.Resource), HttpUtility.UrlEncode(Build.OtherResource), StringComparison.Ordinal);

        AssertCodeIssued(await fixture.Client.GetAsync(url));
    }

    /// <summary>
    /// Both lists apply: an account must satisfy the client's and every requested resource's.
    /// </summary>
    [Fact]
    public async Task Both_lists_must_be_satisfied()
    {
        await using var fixture = await StartAsync(clientRoles: ["editor"], resourceRoles: ["staff"], held: ["editor"]);

        AssertAccessDenied(await fixture.Client.GetAsync(AuthorizeUrl()));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // After the code: refresh
    // ─────────────────────────────────────────────────────────────────────────

    private static FormUrlEncodedContent Form(params (string Key, string Value)[] fields) =>
        new(fields.ToDictionary(f => f.Key, f => f.Value, StringComparer.Ordinal));

    private static async Task<string> RefreshTokenAsync(FlowFixture fixture)
    {
        var code = Query(await fixture.Client.GetAsync(AuthorizeUrl()))["code"]!;

        var exchanged = await fixture.Client.PostAsync("/token", Form(
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", ClientId),
            ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
            ("code_verifier", Verifier.Value)));

        Assert.Equal(HttpStatusCode.OK, exchanged.StatusCode);

        var body = JsonDocument.Parse(await exchanged.Content.ReadAsByteArrayAsync()).RootElement;
        return body.GetProperty("refresh_token").GetString()!;
    }

    private static Task<HttpResponseMessage> RefreshAsync(FlowFixture fixture, string refreshToken) =>
        fixture.Client.PostAsync("/token", Form(
            ("grant_type", "refresh_token"),
            ("refresh_token", refreshToken),
            ("client_id", ClientId)));

    /// <summary>A refresh by an account that still holds the role succeeds. The control.</summary>
    [Fact]
    public async Task A_refresh_by_an_account_still_holding_the_role_succeeds()
    {
        await using var fixture = await StartAsync(clientRoles: ["editor"], held: ["editor"]);

        var refreshToken = await RefreshTokenAsync(fixture);

        Assert.Equal(HttpStatusCode.OK, (await RefreshAsync(fixture, refreshToken)).StatusCode);
    }

    /// <summary>
    /// Losing the role ends the grant at the next refresh, with <c>invalid_grant</c>.
    /// </summary>
    /// <remarks>
    /// Checking only at <c>/authorize</c> would leave a grant made while somebody held the role minting
    /// tokens after they lost it, for as long as the refresh family lives - the longest-lived thing
    /// this server issues. The scope entitlement is re-checked here for the same reason.
    /// </remarks>
    [Fact]
    public async Task Losing_the_clients_role_ends_the_grant_at_the_next_refresh()
    {
        InMemoryDirectory? directory = null;

        await using var fixture = await StartAsync(
            clientRoles: ["editor"], held: ["editor"], capture: d => directory = d);

        var refreshToken = await RefreshTokenAsync(fixture);

        await directory!.SetRolesAsync(Subject, ["staff"]);

        var refused = await RefreshAsync(fixture, refreshToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            "invalid_grant",
            JsonDocument.Parse(await refused.Content.ReadAsByteArrayAsync()).RootElement.GetProperty("error").GetString());
    }

    /// <summary>The same for a resource's list: the grant's resources are checked again on refresh.</summary>
    [Fact]
    public async Task Losing_the_resources_role_ends_the_grant_at_the_next_refresh()
    {
        InMemoryDirectory? directory = null;

        await using var fixture = await StartAsync(
            resourceRoles: ["staff"], held: ["staff"], capture: d => directory = d);

        var refreshToken = await RefreshTokenAsync(fixture);

        await directory!.SetRolesAsync(Subject, ["editor"]);

        Assert.Equal(HttpStatusCode.BadRequest, (await RefreshAsync(fixture, refreshToken)).StatusCode);
    }
}

/// <summary>An in-memory user and role store pair, with the roles an account holds defined first.</summary>
internal sealed class InMemoryDirectory
{
    public Storage.InMemory.InMemoryRoleStore Roles { get; } = new();

    public Storage.InMemory.InMemoryUserStore Users { get; }

    private readonly HashSet<string> _defined = new(StringComparer.Ordinal);

    public InMemoryDirectory() => Users = new Storage.InMemory.InMemoryUserStore(Roles);

    public void Add(OAuth.Primitives.Ids.SubjectId subject, IReadOnlyList<string> roles)
    {
        Users.StoreAsync(new UserAccount(subject, "ada", null, false, null), CancellationToken.None)
            .GetAwaiter().GetResult();

        SetRolesAsync(subject, roles).GetAwaiter().GetResult();
    }

    /// <summary>
    /// Defines each role, then assigns them. Assignment refuses an id the realm does not define, so a
    /// fixture that wants an account holding a role has to say what that role is first.
    /// </summary>
    public async Task SetRolesAsync(OAuth.Primitives.Ids.SubjectId subject, IReadOnlyList<string> roles)
    {
        // Roles are add-only in the store, so each is defined once however many times it is held.
        foreach (var role in roles.Where(_defined.Add))
        {
            await Roles.StoreAsync(new RoleDefinition(role, role, []), CancellationToken.None);
        }

        await Users.SetRolesAsync(subject, roles, CancellationToken.None);
    }
}
