using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.PublicApi.Tests;

/// <summary>
/// Groups, from an assembly with no <c>InternalsVisibleTo</c> grant: a group store a deployment
/// writes against its own directory, the claim switched on, and the administrative surface's results.
/// </summary>
/// <remarks>
/// The build is the test. A deployment holding its groups somewhere else implements
/// <see cref="IGroupStore"/>, and it can only do that while every type the interface names - the
/// member, the outcome and its cycle - is public and constructible.
/// </remarks>
public sealed class GroupsCompileTests
{
    /// <summary>A store with one group holding one account, written as a customer would.</summary>
    private sealed class CustomerGroupStore : IGroupStore
    {
        private static readonly GroupDefinition Only = new("staff", "Staff");

        public Task<IReadOnlyList<GroupDefinition>> ListAsync(RealmId realm, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<GroupDefinition>>([Only]);

        public Task<GroupDefinition?> FindAsync(RealmId realm, string name, CancellationToken cancellationToken) =>
            Task.FromResult(name == Only.Name ? Only : null);

        public Task StoreAsync(GroupDefinition group, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("This directory is read-only from here.");

        public Task<bool> SetDisplayNameAsync(RealmId realm, string name, string displayName, CancellationToken cancellationToken) =>
            Task.FromResult(false);

        public Task<IReadOnlyList<GroupMember>?> ListMembersAsync(RealmId realm, string name, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<GroupMember>?>(
                name == Only.Name ? [GroupMember.User(SubjectId.FromStorage("01J8XKQ7M3N4P5R6S7T8V9W0AD"))] : null);

        public Task<GroupMembershipResult> AddMemberAsync(RealmId realm, string name, GroupMember member, CancellationToken cancellationToken) =>
            Task.FromResult(member.Kind is GroupMemberKind.Group && member.Id == name
                ? new GroupMembershipResult(GroupMembershipStatus.Cycle) { Cycle = [name, name] }
                : new GroupMembershipResult(GroupMembershipStatus.AlreadyMember));

        public Task<GroupMembershipResult> RemoveMemberAsync(RealmId realm, string name, GroupMember member, CancellationToken cancellationToken) =>
            Task.FromResult(new GroupMembershipResult(GroupMembershipStatus.NotMember));

        public Task<IReadOnlyList<string>> FindGroupsOfAsync(RealmId realm, GroupMember member, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<string>>([Only.Name]);
    }

    [Fact]
    public async Task A_customer_can_implement_the_group_store()
    {
        IGroupStore store = new CustomerGroupStore();

        var refused = await store.AddMemberAsync(RealmId.Default, "staff", GroupMember.Group("staff"), CancellationToken.None);

        Assert.Equal(GroupMembershipStatus.Cycle, refused.Status);
        Assert.Equal(["staff", "staff"], refused.Cycle);
        Assert.Equal(GroupMemberKind.User, GroupMember.FromStorage(GroupMemberKind.User, "x").Kind);
    }

    [Fact]
    public void A_deployment_can_turn_the_claim_on_from_the_public_api()
    {
        var options = new AuthorizationServerOptions { Issuer = "https://auth.example.com" };
        options.ScopesSupported.Add("openid");
        options.ScopesSupported.Add("offline_access");
        options.RefreshTokenDerivationKey = new byte[32];

        options.GroupsClaim.Enabled = true;
        options.GroupsClaim.ClaimName = "teams";
        options.GroupsClaim.MaxGroups = 25;
        options.GroupsClaim.IncludeInIdToken = true;

        Assert.True(options.TryValidate(out var errors), string.Join(Environment.NewLine, errors));
        Assert.Equal(GroupsClaimOptions.DefaultClaimName, new GroupsClaimOptions().ClaimName);
    }

    [Fact]
    public void The_administrative_results_are_constructible()
    {
        var change = new GroupMemberChangeResult(GroupMemberChangeStatus.Cycle) { Cycle = ["a", "b", "a"] };
        var listing = new GroupMemberListing(GroupMember.Group("a"), Handle: null);

        Assert.Equal(3, change.Cycle.Count);
        Assert.Null(listing.Handle);
    }
}
