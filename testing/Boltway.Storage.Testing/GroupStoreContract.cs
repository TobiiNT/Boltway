using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.Storage.Testing;

/// <summary>
/// The <see cref="IGroupStore"/> contract, run against every implementation.
/// </summary>
/// <remarks>
/// <para>
/// Most of what is under test is the two things a naive implementation gets wrong: refusing a
/// nesting cycle with the chain that makes it, and flattening nested membership into each group
/// exactly once. The second is what a token carries, so a store that answers it differently from
/// the others gives the same person a different claim depending on which database the deployment
/// chose.
/// </para>
/// <para>
/// Each test asks for a fresh store, so the relational derivations hand back a fresh database and
/// nothing one test defines can satisfy another.
/// </para>
/// </remarks>
public abstract class GroupStoreContract
{
    /// <summary>A fresh, empty store.</summary>
    protected abstract IGroupStore NewGroupStore();

    private static readonly SubjectId Ada = SubjectId.FromStorage("01J8XKQ7M3N4P5R6S7T8V9W0AD");
    private static readonly SubjectId Bao = SubjectId.FromStorage("01J8XKQ7M3N4P5R6S7T8V9W0BA");

    private static readonly RealmId Other = RealmId.FromStorage("other");

    private static async Task<IGroupStore> WithGroupsAsync(IGroupStore store, params string[] names)
    {
        foreach (var name in names)
        {
            await store.StoreAsync(new GroupDefinition(name, name), CancellationToken.None);
        }

        return store;
    }

    private static Task<GroupMembershipResult> NestAsync(IGroupStore store, string outer, string inner) =>
        store.AddMemberAsync(RealmId.Default, outer, GroupMember.Group(inner), CancellationToken.None);

    // -------------------------------------------------- definitions

    /// <summary>A group is stored, found, listed in name order, and reworded.</summary>
    [Fact]
    public async Task A_group_is_stored_found_listed_and_reworded()
    {
        var store = NewGroupStore();

        await store.StoreAsync(new GroupDefinition("writers", "Writers"), CancellationToken.None);
        await store.StoreAsync(new GroupDefinition("editors", "Biên tập viên"), CancellationToken.None);

        var found = await store.FindAsync(RealmId.Default, "editors", CancellationToken.None);

        Assert.NotNull(found);
        Assert.Equal("Biên tập viên", found.DisplayName);

        var listed = await store.ListAsync(RealmId.Default, CancellationToken.None);

        Assert.Equal(["editors", "writers"], listed.Select(g => g.Name));

        Assert.True(await store.SetDisplayNameAsync(RealmId.Default, "writers", "Người viết", CancellationToken.None));
        Assert.Equal("Người viết", (await store.FindAsync(RealmId.Default, "writers", CancellationToken.None))!.DisplayName);

        Assert.False(await store.SetDisplayNameAsync(RealmId.Default, "nobody", "Nobody", CancellationToken.None));
    }

    /// <summary>Add-only: a second group with the same name is refused, and the first is untouched.</summary>
    [Fact]
    public async Task A_name_the_realm_already_defines_is_refused()
    {
        var store = NewGroupStore();

        await store.StoreAsync(new GroupDefinition("writers", "Writers"), CancellationToken.None);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => store.StoreAsync(new GroupDefinition("writers", "Someone else's"), CancellationToken.None));

        Assert.Equal("Writers", (await store.FindAsync(RealmId.Default, "writers", CancellationToken.None))!.DisplayName);
    }

    /// <summary>Names are compared ordinally: two that differ only by case are two groups.</summary>
    /// <remarks>
    /// The resource server compares the claim value ordinally, so folding here would make one group
    /// on this side and two on the other.
    /// </remarks>
    [Fact]
    public async Task Names_are_ordinal()
    {
        var store = await WithGroupsAsync(NewGroupStore(), "writers", "Writers");

        Assert.Equal(2, (await store.ListAsync(RealmId.Default, CancellationToken.None)).Count);
        Assert.Null(await store.FindAsync(RealmId.Default, "WRITERS", CancellationToken.None));
    }

    /// <summary>Two realms may hold the same name, and neither sees the other's.</summary>
    [Fact]
    public async Task Realms_do_not_see_each_others_groups()
    {
        var store = NewGroupStore();

        await store.StoreAsync(new GroupDefinition("writers", "Default writers"), CancellationToken.None);
        await store.StoreAsync(new GroupDefinition("writers", "Other writers") { Realm = Other }, CancellationToken.None);

        Assert.Equal("Default writers", (await store.FindAsync(RealmId.Default, "writers", CancellationToken.None))!.DisplayName);
        Assert.Equal("Other writers", (await store.FindAsync(Other, "writers", CancellationToken.None))!.DisplayName);

        await store.AddMemberAsync(Other, "writers", GroupMember.User(Ada), CancellationToken.None);

        Assert.Empty(await store.FindGroupsOfAsync(RealmId.Default, GroupMember.User(Ada), CancellationToken.None));
        Assert.Equal(["writers"], await store.FindGroupsOfAsync(Other, GroupMember.User(Ada), CancellationToken.None));
    }

    // -------------------------------------------------- members

    /// <summary>
    /// Members are added, listed accounts-first, removed, and a repeat is reported rather than refused.
    /// </summary>
    [Fact]
    public async Task Members_are_added_listed_and_removed()
    {
        var store = await WithGroupsAsync(NewGroupStore(), "writers", "editors");

        Assert.Equal(GroupMembershipStatus.Added,
            (await store.AddMemberAsync(RealmId.Default, "writers", GroupMember.User(Bao), CancellationToken.None)).Status);
        Assert.Equal(GroupMembershipStatus.Added,
            (await store.AddMemberAsync(RealmId.Default, "writers", GroupMember.Group("editors"), CancellationToken.None)).Status);
        Assert.Equal(GroupMembershipStatus.Added,
            (await store.AddMemberAsync(RealmId.Default, "writers", GroupMember.User(Ada), CancellationToken.None)).Status);

        Assert.Equal(GroupMembershipStatus.AlreadyMember,
            (await store.AddMemberAsync(RealmId.Default, "writers", GroupMember.User(Ada), CancellationToken.None)).Status);

        var members = await store.ListMembersAsync(RealmId.Default, "writers", CancellationToken.None);

        Assert.Equal(
            [GroupMember.User(Ada), GroupMember.User(Bao), GroupMember.Group("editors")],
            members);

        Assert.Equal(GroupMembershipStatus.Removed,
            (await store.RemoveMemberAsync(RealmId.Default, "writers", GroupMember.User(Ada), CancellationToken.None)).Status);
        Assert.Equal(GroupMembershipStatus.NotMember,
            (await store.RemoveMemberAsync(RealmId.Default, "writers", GroupMember.User(Ada), CancellationToken.None)).Status);

        Assert.Equal(
            [GroupMember.User(Bao), GroupMember.Group("editors")],
            await store.ListMembersAsync(RealmId.Default, "writers", CancellationToken.None));
    }

    /// <summary>A group that does not exist is named as the reason, on every operation.</summary>
    [Fact]
    public async Task An_undefined_group_is_reported_rather_than_created()
    {
        var store = await WithGroupsAsync(NewGroupStore(), "writers");

        Assert.Null(await store.ListMembersAsync(RealmId.Default, "nobody", CancellationToken.None));

        Assert.Equal(GroupMembershipStatus.NoSuchGroup,
            (await store.AddMemberAsync(RealmId.Default, "nobody", GroupMember.User(Ada), CancellationToken.None)).Status);
        Assert.Equal(GroupMembershipStatus.NoSuchGroup,
            (await store.RemoveMemberAsync(RealmId.Default, "nobody", GroupMember.User(Ada), CancellationToken.None)).Status);

        // The member side too: nesting a group nobody defined is refused, not stored as a dangling
        // name that would start meaning something the day somebody creates it.
        Assert.Equal(GroupMembershipStatus.NoSuchMemberGroup,
            (await NestAsync(store, "writers", "nobody")).Status);

        Assert.Empty((await store.ListMembersAsync(RealmId.Default, "writers", CancellationToken.None))!);
    }

    // -------------------------------------------------- cycles

    /// <summary>A group cannot contain itself.</summary>
    [Fact]
    public async Task A_group_cannot_contain_itself()
    {
        var store = await WithGroupsAsync(NewGroupStore(), "writers");

        var refused = await NestAsync(store, "writers", "writers");

        Assert.Equal(GroupMembershipStatus.Cycle, refused.Status);
        Assert.Equal(["writers", "writers"], refused.Cycle);
        Assert.Empty((await store.ListMembersAsync(RealmId.Default, "writers", CancellationToken.None))!);
    }

    /// <summary>
    /// A loop through several levels is refused, the refusal names every group on it, and nothing
    /// is written.
    /// </summary>
    /// <remarks>
    /// <c>a</c> contains <c>b</c> contains <c>c</c>. Adding <c>a</c> to <c>c</c> would make
    /// <c>c</c> contain <c>a</c>, which contains <c>b</c>, which contains <c>c</c> - and the chain is
    /// that sentence, in order, so the reader can see which edge to undo.
    /// </remarks>
    [Fact]
    public async Task A_cycle_through_nesting_is_refused_and_names_the_chain()
    {
        var store = await WithGroupsAsync(NewGroupStore(), "a", "b", "c");

        Assert.Equal(GroupMembershipStatus.Added, (await NestAsync(store, "a", "b")).Status);
        Assert.Equal(GroupMembershipStatus.Added, (await NestAsync(store, "b", "c")).Status);

        var refused = await NestAsync(store, "c", "a");

        Assert.Equal(GroupMembershipStatus.Cycle, refused.Status);
        Assert.Equal(["c", "a", "b", "c"], refused.Cycle);
        Assert.Empty((await store.ListMembersAsync(RealmId.Default, "c", CancellationToken.None))!);
    }

    /// <summary>
    /// The control for the test above: a diamond is not a cycle, and is accepted.
    /// </summary>
    /// <remarks>
    /// A check that refused any group reachable twice would pass every cycle test and refuse the
    /// ordinary shape of an organisation, where two teams share a sub-team.
    /// </remarks>
    [Fact]
    public async Task A_diamond_is_not_a_cycle()
    {
        var store = await WithGroupsAsync(NewGroupStore(), "top", "left", "right", "shared");

        Assert.Equal(GroupMembershipStatus.Added, (await NestAsync(store, "top", "left")).Status);
        Assert.Equal(GroupMembershipStatus.Added, (await NestAsync(store, "top", "right")).Status);
        Assert.Equal(GroupMembershipStatus.Added, (await NestAsync(store, "left", "shared")).Status);
        Assert.Equal(GroupMembershipStatus.Added, (await NestAsync(store, "right", "shared")).Status);
    }

    // -------------------------------------------------- flattening

    /// <summary>
    /// An account's groups are every group it reaches, each once, in name order.
    /// </summary>
    [Fact]
    public async Task An_accounts_groups_are_flattened_through_nesting_once_each()
    {
        var store = await WithGroupsAsync(NewGroupStore(), "top", "left", "right", "shared", "unrelated");

        await NestAsync(store, "top", "left");
        await NestAsync(store, "top", "right");
        await NestAsync(store, "left", "shared");
        await NestAsync(store, "right", "shared");

        await store.AddMemberAsync(RealmId.Default, "shared", GroupMember.User(Ada), CancellationToken.None);
        await store.AddMemberAsync(RealmId.Default, "unrelated", GroupMember.User(Bao), CancellationToken.None);

        Assert.Equal(
            ["left", "right", "shared", "top"],
            await store.FindGroupsOfAsync(RealmId.Default, GroupMember.User(Ada), CancellationToken.None));

        // From a group as well: what contains it, not itself.
        Assert.Equal(
            ["left", "right", "top"],
            await store.FindGroupsOfAsync(RealmId.Default, GroupMember.Group("shared"), CancellationToken.None));
    }

    /// <summary>Removing a member takes effect on the next read, through every level.</summary>
    [Fact]
    public async Task Removing_a_nesting_edge_removes_everything_it_reached()
    {
        var store = await WithGroupsAsync(NewGroupStore(), "outer", "inner");

        await NestAsync(store, "outer", "inner");
        await store.AddMemberAsync(RealmId.Default, "inner", GroupMember.User(Ada), CancellationToken.None);

        Assert.Equal(["inner", "outer"],
            await store.FindGroupsOfAsync(RealmId.Default, GroupMember.User(Ada), CancellationToken.None));

        await store.RemoveMemberAsync(RealmId.Default, "outer", GroupMember.Group("inner"), CancellationToken.None);

        Assert.Equal(["inner"],
            await store.FindGroupsOfAsync(RealmId.Default, GroupMember.User(Ada), CancellationToken.None));
    }

    /// <summary>An account that belongs to nothing has no groups - an empty list, not null.</summary>
    [Fact]
    public async Task An_account_in_no_group_has_none()
    {
        var store = await WithGroupsAsync(NewGroupStore(), "writers");

        Assert.Empty(await store.FindGroupsOfAsync(RealmId.Default, GroupMember.User(Ada), CancellationToken.None));
    }

    /// <summary>
    /// Concurrent additions that would each be fine alone and form a loop together: at most one
    /// lands.
    /// </summary>
    /// <remarks>
    /// The race the interface's remarks name. Run as many rounds as is cheap; a store that checks
    /// outside the write it guards lets both through on some of them.
    /// </remarks>
    [Fact]
    public async Task Two_additions_that_would_close_a_loop_together_cannot_both_land()
    {
        for (var round = 0; round < 10; round++)
        {
            var store = await WithGroupsAsync(NewGroupStore(), "x", "y");

            var results = await Task.WhenAll(
                Task.Run(() => NestAsync(store, "x", "y")),
                Task.Run(() => NestAsync(store, "y", "x")));

            Assert.Equal(1, results.Count(r => r.Status is GroupMembershipStatus.Added));
            Assert.Equal(1, results.Count(r => r.Status is GroupMembershipStatus.Cycle));
        }
    }
}
