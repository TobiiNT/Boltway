using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.Storage.Testing;

/// <summary>
/// What every <see cref="IAdminProposalStore"/> must do. Derive, implement
/// <see cref="NewProposalStore"/>, and the facts run against the store.
/// </summary>
/// <remarks>
/// The property that matters most is the compare-and-set: a proposal approved twice at once is a change
/// made twice, and for a secret-minting change that is a second live credential nobody saw.
/// </remarks>
public abstract class AdminProposalStoreContract
{
    /// <summary>A fresh, empty store.</summary>
    /// <returns>The store under test.</returns>
    protected abstract IAdminProposalStore NewProposalStore();

    private static readonly DateTimeOffset Start = new(2026, 12, 3, 9, 0, 0, TimeSpan.Zero);

    private static AdminProposal Proposal(
        string id = "p1",
        string realm = "default",
        DateTimeOffset? at = null,
        TimeSpan? lifetime = null)
    {
        var proposedAt = at ?? Start;

        return new AdminProposal(
            id,
            RealmId.FromStorage(realm),
            "role.grant",
            "ada",
            """{"role":"admin"}""",
            SubjectId.FromStorage("01J8XKQ7M3N4P5R6S7T8V9W0XY"),
            "https://client.example.com/.well-known/oauth-client",
            proposedAt,
            proposedAt + (lifetime ?? TimeSpan.FromHours(1)));
    }

    /// <summary>Every field comes back as it went in.</summary>
    [Fact]
    public async Task Every_field_survives_a_round_trip()
    {
        var store = NewProposalStore();

        await store.StoreAsync(Proposal(), CancellationToken.None);

        var read = await store.FindAsync("p1", CancellationToken.None);

        Assert.NotNull(read);
        Assert.Equal(RealmId.Default, read.Realm);
        Assert.Equal("role.grant", read.Action);
        Assert.Equal("ada", read.Target);
        Assert.Equal("""{"role":"admin"}""", read.Payload);
        Assert.Equal("01J8XKQ7M3N4P5R6S7T8V9W0XY", read.ProposedBy?.Value);
        Assert.Equal("https://client.example.com/.well-known/oauth-client", read.ProposedByClient);
        Assert.Equal(Start, read.ProposedAt);
        Assert.Equal(Start.AddHours(1), read.ExpiresAt);
        Assert.Equal(AdminProposalStatus.Pending, read.Status);
        Assert.Null(read.DecidedBy);
        Assert.Null(read.DecidedAt);
    }

    /// <summary>An id nobody stored is null, not an exception.</summary>
    [Fact]
    public async Task An_unknown_id_is_null()
    {
        Assert.Null(await NewProposalStore().FindAsync("nope", CancellationToken.None));
    }

    /// <summary>The pending list is the realm's, newest first, without the expired ones.</summary>
    [Fact]
    public async Task The_pending_list_is_one_realm_newest_first_and_unexpired()
    {
        var store = NewProposalStore();

        await store.StoreAsync(Proposal("old", at: Start), CancellationToken.None);
        await store.StoreAsync(Proposal("new", at: Start.AddMinutes(5)), CancellationToken.None);
        await store.StoreAsync(Proposal("elsewhere", realm: "other", at: Start.AddMinutes(1)), CancellationToken.None);
        await store.StoreAsync(Proposal("stale", at: Start.AddMinutes(2), lifetime: TimeSpan.FromMinutes(1)), CancellationToken.None);

        var pending = await store.ListPendingAsync(RealmId.Default, Start.AddMinutes(10), 50, CancellationToken.None);

        Assert.Equal(["new", "old"], pending.Select(p => p.Id));
    }

    /// <summary>A decided proposal is no longer pending.</summary>
    [Fact]
    public async Task A_decided_proposal_leaves_the_pending_list()
    {
        var store = NewProposalStore();
        await store.StoreAsync(Proposal(), CancellationToken.None);

        await store.TryTransitionAsync(
            "p1", AdminProposalStatus.Pending, AdminProposalStatus.Rejected, null, "console", Start, null, CancellationToken.None);

        Assert.Empty(await store.ListPendingAsync(RealmId.Default, Start, 50, CancellationToken.None));
    }

    /// <summary>The limit is honoured.</summary>
    [Fact]
    public async Task The_pending_list_honours_its_limit()
    {
        var store = NewProposalStore();

        for (var i = 0; i < 3; i++)
        {
            await store.StoreAsync(Proposal($"p{i}", at: Start.AddMinutes(i)), CancellationToken.None);
        }

        Assert.Equal(2, (await store.ListPendingAsync(RealmId.Default, Start, 2, CancellationToken.None)).Count);
    }

    /// <summary>A transition records who decided, when, and why.</summary>
    [Fact]
    public async Task A_transition_records_the_decision()
    {
        var store = NewProposalStore();
        await store.StoreAsync(Proposal(), CancellationToken.None);

        var decider = SubjectId.FromStorage("01J8XKQ7M3N4P5R6S7T8V9W0ZZ");

        Assert.True(await store.TryTransitionAsync(
            "p1", AdminProposalStatus.Pending, AdminProposalStatus.Approved, decider, "console",
            Start.AddMinutes(3), null, CancellationToken.None));

        Assert.True(await store.TryTransitionAsync(
            "p1", AdminProposalStatus.Approved, AdminProposalStatus.Failed, decider, "console",
            Start.AddMinutes(3), "no_such_role", CancellationToken.None));

        var read = await store.FindAsync("p1", CancellationToken.None);

        Assert.Equal(AdminProposalStatus.Failed, read!.Status);
        Assert.Equal(decider, read.DecidedBy);
        Assert.Equal("console", read.DecidedByClient);
        Assert.Equal(Start.AddMinutes(3), read.DecidedAt);
        Assert.Equal("no_such_role", read.Detail);
    }

    /// <summary>
    /// The compare-and-set: a transition from a status the proposal is no longer in does nothing and
    /// says so. Two approvals racing get one true and one false.
    /// </summary>
    [Fact]
    public async Task A_transition_from_a_status_it_has_left_does_nothing()
    {
        var store = NewProposalStore();
        await store.StoreAsync(Proposal(), CancellationToken.None);

        var first = await store.TryTransitionAsync(
            "p1", AdminProposalStatus.Pending, AdminProposalStatus.Approved, null, "a", Start, null, CancellationToken.None);
        var second = await store.TryTransitionAsync(
            "p1", AdminProposalStatus.Pending, AdminProposalStatus.Rejected, null, "b", Start, null, CancellationToken.None);

        Assert.True(first);
        Assert.False(second);
        Assert.Equal(AdminProposalStatus.Approved, (await store.FindAsync("p1", CancellationToken.None))!.Status);
    }

    /// <summary>Racing transitions from the same status: exactly one wins.</summary>
    [Fact]
    public async Task Of_racing_transitions_exactly_one_wins()
    {
        var store = NewProposalStore();
        await store.StoreAsync(Proposal(), CancellationToken.None);

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(i => store.TryTransitionAsync(
            "p1", AdminProposalStatus.Pending, AdminProposalStatus.Approved, null, $"c{i}", Start, null,
            CancellationToken.None)));

        Assert.Single(results, won => won);
    }

    /// <summary>A transition on an id nobody stored is false, not an exception.</summary>
    [Fact]
    public async Task A_transition_on_an_unknown_id_is_false()
    {
        Assert.False(await NewProposalStore().TryTransitionAsync(
            "nope", AdminProposalStatus.Pending, AdminProposalStatus.Approved, null, null, Start, null, CancellationToken.None));
    }
}
