using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;
using Boltway.Identity.Subjects;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Scopes;
using Boltway.Storage.InMemory;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// E-57: the members of one group, nested groups opened, readable with a scope that holds nothing
/// else.
/// </summary>
/// <remarks>
/// <para>
/// The question this answers is "who is in this group", asked by a resource server that has no
/// business reading the directory. Before the scope existed the only credential that could ask it
/// was <c>users:read</c>, which also reads every account's address and role.
/// </para>
/// <para>
/// The principal is stubbed the way <c>GroupAdministrationTests</c> stubs it: what is under test is
/// what this library decides about an already-validated bearer principal.
/// </para>
/// </remarks>
public sealed class FlattenedGroupMembersTests
{
    /// <summary>The scope the next request's principal carries.</summary>
    /// <remarks>Static, and this class's own, so no other test class can change it underneath.</remarks>
    private static string? s_scopes;

    private static async Task<FlowFixture> StartAsync()
    {
        var fixture = await FlowFixture.StartAsync(seed =>
        {
            seed.ConfigureServices = services =>
            {
                services.AddSingleton<IUserStore>(new InMemoryUserStore());
                services.AddSingleton<IGroupStore>(new InMemoryGroupStore());
                services.AddSingleton<Boltway.AuthorizationServer.Abstractions.Clients.IClientStore>(new InMemoryClientStore());
                services.AddSingleton<IAdminAuditStore>(new InMemoryAdminAuditStore());
                services.AddSingleton<ISubjectIdFactory>(new UlidSubjectIdFactory(TimeProvider.System));
            };

            seed.ConfigureOptions = o =>
            {
                o.AdministrationEnabled = true;
                o.ScopesSupported.Add(AdminScopes.Read);
                o.ScopesSupported.Add(AdminScopes.Write);
                o.ScopesSupported.Add(AdminScopes.RolesRead);
                o.ScopesSupported.Add(AdminScopes.GroupMembersRead);
            };

            seed.ConfigureApp = app => app.Use(async (http, next) =>
            {
                if (s_scopes is { } scopes)
                {
                    http.User = new ClaimsPrincipal(new ClaimsIdentity(
                        [new Claim("sub", "01J8XKQ7M3N4P5R6S7T8V9W0OP"), new Claim("scope", scopes)],
                        "Bearer"));
                }

                await next(http);
            });
        });

        // The directory is built with the directory-wide pair, then the test narrows the token.
        s_scopes = AdminScopes.Read + " " + AdminScopes.Write;

        return fixture;
    }

    private static async Task<HttpResponseMessage> PostAsync(FlowFixture fixture, string path, object body)
    {
        var response = await fixture.Client.PostAsJsonAsync(new Uri(path, UriKind.Relative), body);
        Assert.True(response.IsSuccessStatusCode, path + " answered " + (int)response.StatusCode);
        return response;
    }

    /// <summary>
    /// <c>root</c> holds <c>ada</c> and <c>team</c>; <c>team</c> holds <c>ada</c> again, a disabled
    /// <c>bob</c> and <c>inner</c>; <c>inner</c> holds <c>cy</c>.
    /// </summary>
    private static async Task SeedAsync(FlowFixture fixture)
    {
        foreach (var handle in new[] { "ada", "bob", "cy", "outsider" })
        {
            await PostAsync(fixture, "/admin/users", new { handle });
        }

        foreach (var name in new[] { "root", "team", "inner", "elsewhere" })
        {
            await PostAsync(fixture, "/admin/groups", new { name });
        }

        await PostAsync(fixture, "/admin/groups/root/members", new { user = "ada" });
        await PostAsync(fixture, "/admin/groups/root/members", new { group = "team" });
        await PostAsync(fixture, "/admin/groups/team/members", new { user = "ada" });
        await PostAsync(fixture, "/admin/groups/team/members", new { user = "bob" });
        await PostAsync(fixture, "/admin/groups/team/members", new { group = "inner" });
        await PostAsync(fixture, "/admin/groups/inner/members", new { user = "cy" });
        await PostAsync(fixture, "/admin/groups/elsewhere/members", new { user = "outsider" });

        var disabled = await fixture.Client.PatchAsJsonAsync(
            new Uri("/admin/users/bob", UriKind.Relative), new { enabled = false });

        Assert.Equal(HttpStatusCode.OK, disabled.StatusCode);
    }

    private static Task<HttpResponseMessage> GetFlattenedAsync(FlowFixture fixture, string group) =>
        fixture.Client.GetAsync(new Uri($"/admin/groups/{group}/members/flattened", UriKind.Relative));

    /// <summary>
    /// Nested groups are opened, an account that is reachable twice is listed once, the disabled one
    /// is flagged, and nothing else about anyone is on the wire.
    /// </summary>
    [Fact]
    public async Task Members_are_flattened_once_each_with_only_a_handle_and_an_active_flag()
    {
        await using var fixture = await StartAsync();
        await SeedAsync(fixture);

        s_scopes = AdminScopes.GroupMembersRead;

        var response = await GetFlattenedAsync(fixture, "root");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        Assert.Equal(["group", "members"], body.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal("root", body.GetProperty("group").GetString());

        var members = body.GetProperty("members").EnumerateArray().ToList();

        // ada is reachable directly and through team; bob and cy only through nesting; the group
        // names themselves are not members; `outsider` belongs to a group this one does not contain.
        Assert.Equal(["ada", "bob", "cy"], members.Select(m => m.GetProperty("handle").GetString()));
        Assert.Equal([true, false, true], members.Select(m => m.GetProperty("active").GetBoolean()));

        // The narrowness is the point, so it is asserted as the absence of everything else rather
        // than as the presence of two fields.
        foreach (var member in members)
        {
            Assert.Equal(
                ["active", "handle"],
                member.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        }
    }

    /// <summary>
    /// The control: a directory-wide token still answers, so nothing that held <c>users:read</c>
    /// lost what it had.
    /// </summary>
    [Fact]
    public async Task The_directory_wide_read_scope_still_answers()
    {
        await using var fixture = await StartAsync();
        await SeedAsync(fixture);

        s_scopes = AdminScopes.Read;

        var response = await GetFlattenedAsync(fixture, "root");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(
            3,
            (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("members").GetArrayLength());

        // And the direct-members endpoint it sits beside is unchanged for the same token.
        var direct = await fixture.Client.GetAsync(new Uri("/admin/groups/root/members", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, direct.StatusCode);
    }

    /// <summary>A group that is not defined is said so, rather than answered with an empty list.</summary>
    [Fact]
    public async Task A_group_that_does_not_exist_is_named()
    {
        await using var fixture = await StartAsync();

        s_scopes = AdminScopes.GroupMembersRead;

        var response = await GetFlattenedAsync(fixture, "nobody");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(
            "no_such_group",
            (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    /// <summary>
    /// A token without either allowing scope is refused here, so the scope is checked and not just
    /// advertised. <c>roles:read</c> is the sibling narrow scope and does not stand in for it.
    /// </summary>
    [Theory]
    [InlineData("roles:read")]
    [InlineData("openid")]
    public async Task A_token_without_an_allowing_scope_is_refused(string scopes)
    {
        await using var fixture = await StartAsync();
        await SeedAsync(fixture);

        s_scopes = scopes;

        var response = await GetFlattenedAsync(fixture, "root");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    /// <summary>
    /// The new scope opens exactly one route. Every other <c>/admin</c> route, in every method it
    /// accepts, refuses a token carrying only it.
    /// </summary>
    /// <remarks>
    /// Driven from the routing table rather than from a list, so an endpoint added later is held to
    /// it without anybody remembering to extend this test. The control is the same walk with
    /// <c>users:read users:write</c>, which must get past the scope check on at least one route: a
    /// walk that refuses everything proves nothing about the scope.
    /// </remarks>
    [Fact]
    public async Task The_scope_is_refused_on_every_other_admin_route()
    {
        await using var fixture = await StartAsync();
        await SeedAsync(fixture);

        var routes = fixture.Services.GetRequiredService<EndpointDataSource>().Endpoints
            .OfType<RouteEndpoint>()
            .Where(e => "/" + e.RoutePattern.RawText!.TrimStart('/') is var p
                && p.StartsWith(AuthorizationServerPaths.AdminPrefix, StringComparison.Ordinal)
                && p != "/admin/groups/{name}/members/flattened")
            .SelectMany(e => (e.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods ?? [])
                .Select(m => (Method: m, Path: "/" + e.RoutePattern.RawText!.TrimStart('/'))))
            .Distinct()
            .ToList();

        Assert.NotEmpty(routes);

        async Task<HttpStatusCode> SendAsync((string Method, string Path) route)
        {
            var path = System.Text.RegularExpressions.Regex.Replace(route.Path, @"\{[^}]+\}", "x");
            using var request = new HttpRequestMessage(new HttpMethod(route.Method), new Uri(path, UriKind.Relative))
            {
                Content = JsonContent.Create(new { }),
            };

            return (await fixture.Client.SendAsync(request)).StatusCode;
        }

        s_scopes = AdminScopes.GroupMembersRead;

        foreach (var route in routes)
        {
            Assert.True(
                HttpStatusCode.Forbidden == await SendAsync(route),
                $"{route.Method} {route.Path} did not refuse a token carrying only {AdminScopes.GroupMembersRead}.");
        }

        // The control: with the directory-wide pair the same walk gets past the scope check
        // somewhere, so a 403 above is the scope speaking and not the whole surface being shut.
        s_scopes = AdminScopes.Read + " " + AdminScopes.Write;

        var passed = 0;

        foreach (var route in routes)
        {
            if (await SendAsync(route) is not HttpStatusCode.Forbidden)
            {
                passed++;
            }
        }

        Assert.True(passed > 0, "no admin route answered the directory-wide pair; the walk measured nothing.");
    }

    /// <summary>
    /// An anonymised member is still a member row naming a stored account: it is listed under the
    /// tombstone handle and inactive, which is what E-57 says rather than leaving the reader to guess.
    /// </summary>
    [Fact]
    public async Task An_anonymised_member_is_listed_under_its_tombstone_and_inactive()
    {
        await using var fixture = await StartAsync();
        await SeedAsync(fixture);

        var anonymised = await fixture.Client.PostAsync(
            new Uri("/admin/users/cy/anonymise", UriKind.Relative), content: null);

        Assert.Equal(HttpStatusCode.OK, anonymised.StatusCode);

        s_scopes = AdminScopes.GroupMembersRead;

        var members = (await (await GetFlattenedAsync(fixture, "root")).Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("members").EnumerateArray().ToList();

        Assert.Equal(3, members.Count);
        Assert.DoesNotContain(members, m => m.GetProperty("handle").GetString() == "cy");

        // ada and bob are as they were; the third is the tombstone, inactive.
        Assert.Single(members, m => m.GetProperty("handle").GetString() is not ("ada" or "bob")
            && !m.GetProperty("active").GetBoolean());
    }

    /// <summary>
    /// The scope is gated like the rest of the administrative scopes: the role policy withholds it
    /// from an ordinary account and leaves it with an account holding a role the deployment named.
    /// </summary>
    [Fact]
    public async Task The_role_policy_withholds_the_scope_from_an_ordinary_account_and_not_from_an_administrator()
    {
        Assert.Contains(AdminScopes.GroupMembersRead, AdminScopes.Administrative);

        var policy = new AdminRoleScopePolicy(["founder"]);
        Assert.True(ScopeSet.TryParse("openid groups:members:read", out var requested, out _));

        UserAccount Account(string role) =>
            new(SubjectId.FromStorage("01KZAWCB5XY91G8N9XG84WR1EN"), "someone", null, false, null, null)
            { Roles = [role] };

        var ordinary = await policy.FilterAsync(Account("employee"), requested, CancellationToken.None);

        Assert.False(ordinary.Contains(AdminScopes.GroupMembersRead));
        Assert.True(ordinary.Contains("openid"));

        // The control: the same request from a named role keeps it.
        var administrator = await policy.FilterAsync(Account("founder"), requested, CancellationToken.None);

        Assert.True(administrator.Contains(AdminScopes.GroupMembersRead));
    }
}
