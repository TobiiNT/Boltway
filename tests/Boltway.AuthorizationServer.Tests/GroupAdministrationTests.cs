using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.Identity.Subjects;
using Boltway.Storage.InMemory;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// E-56: groups on the admin API - defined, reworded, listed, and their members changed - and
/// every change in the audit log.
/// </summary>
/// <remarks>
/// The principal is stubbed the way <c>AdminSurfaceTests</c> stubs it: what is under test is what
/// this library decides about an already-validated bearer principal, not how one is validated.
/// </remarks>
public sealed class GroupAdministrationTests
{
    /// <summary>The scope the next request's principal carries, or null for none.</summary>
    /// <remarks>Static, and this class's own, so no other test class can change it underneath.</remarks>
    private static string? s_scopes;

    private const string Handle = "ada";

    private static async Task<FlowFixture> StartAsync()
    {
        var users = new InMemoryUserStore();
        var audit = new InMemoryAdminAuditStore();

        var fixture = await FlowFixture.StartAsync(seed =>
        {
            seed.ConfigureServices = services =>
            {
                services.AddSingleton<IUserStore>(users);
                services.AddSingleton<IGroupStore>(new InMemoryGroupStore());
                services.AddSingleton<IAdminAuditStore>(audit);
                services.AddSingleton<ISubjectIdFactory>(new UlidSubjectIdFactory(TimeProvider.System));
            };

            seed.ConfigureOptions = o =>
            {
                o.AdministrationEnabled = true;
                o.ScopesSupported.Add(AdminScopes.Read);
                o.ScopesSupported.Add(AdminScopes.Write);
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

        s_scopes = AdminScopes.Read + " " + AdminScopes.Write;

        var created = await fixture.Client.PostAsJsonAsync(
            new Uri("/admin/users", UriKind.Relative), new { handle = Handle });

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        return fixture;
    }

    private static Task<HttpResponseMessage> CreateAsync(FlowFixture fixture, string name, string? displayName = null) =>
        fixture.Client.PostAsJsonAsync(
            new Uri("/admin/groups", UriKind.Relative), new { name, display_name = displayName });

    private static Task<HttpResponseMessage> AddAsync(FlowFixture fixture, string group, object member) =>
        fixture.Client.PostAsJsonAsync(new Uri($"/admin/groups/{group}/members", UriKind.Relative), member);

    private static async Task<JsonElement> JsonAsync(HttpResponseMessage response) =>
        await response.Content.ReadFromJsonAsync<JsonElement>();

    /// <summary>
    /// A group is created, listed, reworded, given an account and a group, listed with its members,
    /// and the members removed.
    /// </summary>
    [Fact]
    public async Task A_group_is_created_listed_reworded_and_its_members_changed()
    {
        await using var fixture = await StartAsync();

        var created = await CreateAsync(fixture, "writers");

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        // The display name defaults to the name, so every surface has something to show.
        Assert.Equal("writers", (await JsonAsync(created)).GetProperty("display_name").GetString());

        Assert.Equal(HttpStatusCode.Created, (await CreateAsync(fixture, "editors", "Biên tập viên")).StatusCode);

        // Add-only: a second group under a taken name is refused, not merged.
        Assert.Equal(HttpStatusCode.Conflict, (await CreateAsync(fixture, "writers")).StatusCode);

        var listed = await fixture.Client.GetFromJsonAsync<JsonElement>(new Uri("/admin/groups", UriKind.Relative));

        Assert.Equal(
            ["editors", "writers"],
            listed.GetProperty("groups").EnumerateArray().Select(g => g.GetProperty("name").GetString()));

        var reworded = await fixture.Client.PatchAsJsonAsync(
            new Uri("/admin/groups/writers", UriKind.Relative), new { display_name = "Người viết" });

        Assert.Equal(HttpStatusCode.OK, reworded.StatusCode);
        Assert.Equal("Người viết", (await JsonAsync(reworded)).GetProperty("display_name").GetString());

        var addedUser = await AddAsync(fixture, "writers", new { user = Handle });
        Assert.Equal(HttpStatusCode.OK, addedUser.StatusCode);
        Assert.Equal("added", (await JsonAsync(addedUser)).GetProperty("status").GetString());

        // A retry converges rather than failing.
        Assert.Equal("already_member", (await JsonAsync(await AddAsync(fixture, "writers", new { user = Handle })))
            .GetProperty("status").GetString());

        Assert.Equal(HttpStatusCode.OK, (await AddAsync(fixture, "writers", new { group = "editors" })).StatusCode);

        var members = (await fixture.Client.GetFromJsonAsync<JsonElement>(
            new Uri("/admin/groups/writers/members", UriKind.Relative))).GetProperty("members").EnumerateArray().ToList();

        Assert.Equal(2, members.Count);
        Assert.Equal("user", members[0].GetProperty("kind").GetString());
        Assert.Equal(Handle, members[0].GetProperty("handle").GetString());
        Assert.Equal("group", members[1].GetProperty("kind").GetString());
        Assert.Equal("editors", members[1].GetProperty("name").GetString());

        Assert.Equal(HttpStatusCode.NoContent, (await fixture.Client.DeleteAsync(
            new Uri($"/admin/groups/writers/members/users/{Handle}", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await fixture.Client.DeleteAsync(
            new Uri("/admin/groups/writers/members/groups/editors", UriKind.Relative))).StatusCode);

        // Not a member any more: said, rather than answered with the same 204.
        Assert.Equal(HttpStatusCode.NotFound, (await fixture.Client.DeleteAsync(
            new Uri("/admin/groups/writers/members/groups/editors", UriKind.Relative))).StatusCode);

        Assert.Empty((await fixture.Client.GetFromJsonAsync<JsonElement>(
            new Uri("/admin/groups/writers/members", UriKind.Relative))).GetProperty("members").EnumerateArray());
    }

    /// <summary>A loop is refused with 409, and the refusal names the chain.</summary>
    [Fact]
    public async Task A_cycle_is_refused_and_the_refusal_names_the_chain()
    {
        await using var fixture = await StartAsync();

        foreach (var name in new[] { "a", "b", "c" })
        {
            await CreateAsync(fixture, name);
        }

        await AddAsync(fixture, "a", new { group = "b" });
        await AddAsync(fixture, "b", new { group = "c" });

        var refused = await AddAsync(fixture, "c", new { group = "a" });

        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);

        var body = await JsonAsync(refused);

        Assert.Equal("group_cycle", body.GetProperty("error").GetString());
        Assert.Contains("c > a > b > c", body.GetProperty("error_description").GetString(), StringComparison.Ordinal);
        Assert.Equal(["c", "a", "b", "c"], body.GetProperty("cycle").EnumerateArray().Select(e => e.GetString()));
    }

    /// <summary>Each thing that is not there is named as what is not there.</summary>
    [Fact]
    public async Task What_does_not_exist_is_named()
    {
        await using var fixture = await StartAsync();

        await CreateAsync(fixture, "writers");

        async Task<string?> ErrorAsync(HttpResponseMessage response)
        {
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            return (await JsonAsync(response)).GetProperty("error").GetString();
        }

        Assert.Equal("no_such_group", await ErrorAsync(await AddAsync(fixture, "nobody", new { user = Handle })));
        Assert.Equal("no_such_account", await ErrorAsync(await AddAsync(fixture, "writers", new { user = "nobody" })));
        Assert.Equal("no_such_group", await ErrorAsync(await AddAsync(fixture, "writers", new { group = "nobody" })));
        Assert.Equal("no_such_group", await ErrorAsync(await fixture.Client.GetAsync(
            new Uri("/admin/groups/nobody/members", UriKind.Relative))));
        Assert.Equal("no_such_group", await ErrorAsync(await fixture.Client.PatchAsJsonAsync(
            new Uri("/admin/groups/nobody", UriKind.Relative), new { display_name = "Nobody" })));
    }

    /// <summary>A member body naming both an account and a group, or neither, is refused before anything is written.</summary>
    [Fact]
    public async Task A_member_is_an_account_or_a_group_never_both()
    {
        await using var fixture = await StartAsync();

        await CreateAsync(fixture, "writers");

        Assert.Equal(HttpStatusCode.BadRequest, (await AddAsync(fixture, "writers", new { user = Handle, group = "writers" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await AddAsync(fixture, "writers", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await CreateAsync(fixture, "has space")).StatusCode);
    }

    /// <summary>Reading needs <c>users:read</c>; every change needs <c>users:write</c>.</summary>
    [Fact]
    public async Task The_read_scope_reads_and_cannot_write()
    {
        await using var fixture = await StartAsync();

        s_scopes = AdminScopes.Read;

        Assert.Equal(HttpStatusCode.OK, (await fixture.Client.GetAsync(new Uri("/admin/groups", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await CreateAsync(fixture, "writers")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await AddAsync(fixture, "writers", new { user = Handle })).StatusCode);

        s_scopes = null;

        Assert.Equal(HttpStatusCode.Unauthorized, (await fixture.Client.GetAsync(new Uri("/admin/groups", UriKind.Relative))).StatusCode);
    }

    /// <summary>Every change reaches the audit log, the refused ones included.</summary>
    [Fact]
    public async Task Every_group_change_reaches_the_audit_log()
    {
        await using var fixture = await StartAsync();

        await CreateAsync(fixture, "writers");
        await fixture.Client.PatchAsJsonAsync(new Uri("/admin/groups/writers", UriKind.Relative), new { display_name = "Writers" });
        await AddAsync(fixture, "writers", new { user = Handle });
        await AddAsync(fixture, "writers", new { group = "writers" });
        await fixture.Client.DeleteAsync(new Uri($"/admin/groups/writers/members/users/{Handle}", UriKind.Relative));

        var entries = (await fixture.Client.GetFromJsonAsync<JsonElement>(new Uri("/admin/audit", UriKind.Relative)))
            .EnumerateArray()
            .Where(e => e.GetProperty("action").GetString()!.StartsWith("group.", StringComparison.Ordinal))
            .Select(e => (Action: e.GetProperty("action").GetString(), Outcome: e.GetProperty("outcome").GetString()))
            .Reverse()
            .ToList();

        Assert.Equal(
            [
                ("group.create", "succeeded"),
                ("group.name", "succeeded"),
                ("group.member.add", "succeeded"),
                ("group.member.add", "refused"),
                ("group.member.remove", "succeeded"),
            ],
            entries);
    }
}
