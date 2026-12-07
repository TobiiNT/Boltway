using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.Identity.Subjects;
using Boltway.OAuth.Primitives.Ids;
using Boltway.Storage.InMemory;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// E-57's guards, which the happy-path tests cannot reach because the real group store refuses
/// what they need: a loop is refused when it is written, and a membership never outlives its group
/// or its account through the admin API.
/// </summary>
/// <remarks>
/// A directory restored from two backups, or written by something other than the add call, can hold
/// all of these, so each is built here by serving the answers directly. The store counts its reads
/// and throws past a bound, so removing the visited-set check fails the loop test with an error
/// rather than hanging the run.
/// </remarks>
public sealed class FlattenedGroupMembersEdgeTests
{
    private const int ReadBound = 50;

    private static string? s_scopes;

    private static readonly SubjectId Ada = SubjectId.FromStorage("sub-ada");
    private static readonly SubjectId Bob = SubjectId.FromStorage("sub-bob");
    private static readonly SubjectId Gone = SubjectId.FromStorage("sub-not-in-the-directory");
    private static readonly SubjectId Elsewhere = SubjectId.FromStorage("sub-other-realm");

    /// <summary>Serves a fixed set of groups and nothing else.</summary>
    private sealed class FixedGroupStore(Dictionary<string, GroupMember[]> groups) : IGroupStore
    {
        private int _reads;

        public Task<IReadOnlyList<GroupMember>?> ListMembersAsync(
            RealmId realm, string name, CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref _reads) > ReadBound)
            {
                throw new InvalidOperationException($"More than {ReadBound} group reads: the walk is not terminating.");
            }

            return Task.FromResult<IReadOnlyList<GroupMember>?>(groups.TryGetValue(name, out var m) ? m : null);
        }

        public Task<IReadOnlyList<GroupDefinition>> ListAsync(RealmId realm, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<GroupDefinition?> FindAsync(RealmId realm, string name, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task StoreAsync(GroupDefinition group, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<bool> SetDisplayNameAsync(
            RealmId realm, string name, string displayName, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<GroupMembershipResult> AddMemberAsync(
            RealmId realm, string name, GroupMember member, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<GroupMembershipResult> RemoveMemberAsync(
            RealmId realm, string name, GroupMember member, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<IReadOnlyList<string>> FindGroupsOfAsync(
            RealmId realm, GroupMember member, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private static async Task<FlowFixture> StartAsync(Dictionary<string, GroupMember[]> groups)
    {
        var users = new InMemoryUserStore();

        await users.StoreAsync(new UserAccount(Ada, "ada", null, false, null), CancellationToken.None);
        await users.StoreAsync(new UserAccount(Bob, "bob", null, false, null), CancellationToken.None);
        await users.StoreAsync(
            new UserAccount(Elsewhere, "zed", null, false, null) { Realm = RealmId.FromStorage("other") },
            CancellationToken.None);

        var fixture = await FlowFixture.StartAsync(seed =>
        {
            seed.ConfigureServices = services =>
            {
                services.AddSingleton<IUserStore>(users);
                services.AddSingleton<IGroupStore>(new FixedGroupStore(groups));
                services.AddSingleton<IAdminAuditStore>(new InMemoryAdminAuditStore());
                services.AddSingleton<ISubjectIdFactory>(new UlidSubjectIdFactory(TimeProvider.System));
            };

            seed.ConfigureOptions = o =>
            {
                o.AdministrationEnabled = true;
                o.ScopesSupported.Add(AdminScopes.Read);
                o.ScopesSupported.Add(AdminScopes.Write);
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

        s_scopes = AdminScopes.GroupMembersRead;

        return fixture;
    }

    private static async Task<string[]> HandlesAsync(FlowFixture fixture, string group)
    {
        var response = await fixture.Client.GetAsync(new Uri($"/admin/groups/{group}/members/flattened", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        return (await response.Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("members").EnumerateArray().Select(m => m.GetProperty("handle").GetString()!).ToArray();
    }

    /// <summary>A loop already in the directory ends, and every account in it is listed once.</summary>
    [Fact]
    public async Task A_group_loop_that_is_already_stored_terminates()
    {
        await using var fixture = await StartAsync(new()
        {
            ["a"] = [GroupMember.User(Ada), GroupMember.Group("b")],
            ["b"] = [GroupMember.User(Bob), GroupMember.Group("a")],
        });

        Assert.Equal(["ada", "bob"], await HandlesAsync(fixture, "a"));
    }

    /// <summary>A nested group the realm no longer defines contributes nothing and does not fail the read.</summary>
    [Fact]
    public async Task A_nested_group_that_is_no_longer_defined_is_skipped()
    {
        await using var fixture = await StartAsync(new()
        {
            ["a"] = [GroupMember.User(Ada), GroupMember.Group("removed")],
        });

        Assert.Equal(["ada"], await HandlesAsync(fixture, "a"));
    }

    /// <summary>An account the directory no longer holds is omitted; the one beside it is not.</summary>
    [Fact]
    public async Task An_account_the_directory_no_longer_holds_is_omitted()
    {
        await using var fixture = await StartAsync(new()
        {
            ["a"] = [GroupMember.User(Gone), GroupMember.User(Ada)],
        });

        Assert.Equal(["ada"], await HandlesAsync(fixture, "a"));
    }

    /// <summary>
    /// An account in another realm does not surface its handle in this realm's answer, and the one
    /// in this realm, listed beside it, does.
    /// </summary>
    [Fact]
    public async Task An_account_from_another_realm_is_omitted()
    {
        await using var fixture = await StartAsync(new()
        {
            ["a"] = [GroupMember.User(Elsewhere), GroupMember.User(Ada)],
        });

        Assert.Equal(["ada"], await HandlesAsync(fixture, "a"));
    }
}
