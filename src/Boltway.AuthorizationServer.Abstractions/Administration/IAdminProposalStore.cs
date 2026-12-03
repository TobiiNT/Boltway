using Boltway.OAuth.Primitives.Ids;

namespace Boltway.AuthorizationServer.Abstractions.Administration;

/// <summary>Where an administrative proposal stands.</summary>
public enum AdminProposalStatus
{
    /// <summary>Waiting for a person to approve or reject it.</summary>
    Pending,

    /// <summary>Approved, and the change it describes was made.</summary>
    Approved,

    /// <summary>Rejected; nothing was changed.</summary>
    Rejected,

    /// <summary>Approved, and the change was then refused or failed; what happened is in the detail.</summary>
    Failed,
}

/// <summary>
/// A change to the directory that somebody asked for and a person has to approve before it happens.
/// </summary>
/// <param name="Id">Opaque and unguessable: it is what an approval names.</param>
/// <param name="Realm">The directory it is about.</param>
/// <param name="Action">What it would do, one of a fixed set the server knows how to carry out.</param>
/// <param name="Target">The account handle, or the role id for a change to a role, it would act on.</param>
/// <param name="Payload">The rest of what it would do, as JSON; never a secret, which is minted at approval.</param>
/// <param name="ProposedBy">The subject of the token that asked, when it carried one.</param>
/// <param name="ProposedByClient">The client that asked.</param>
/// <param name="ProposedAt">When it was asked.</param>
/// <param name="ExpiresAt">After this it can no longer be approved.</param>
/// <remarks>
/// <para>
/// <b>What it is for.</b> A model that may be reading strangers' documents can be talked into asking
/// for anything; this is the shape in which it can ask without anything happening. The change is made
/// only when a person approves it from somewhere the model cannot reach, and a secret the change mints
/// is shown to that person in that response and stored nowhere.
/// </para>
/// <para>
/// The decision fields are set once, by <see cref="IAdminProposalStore.TryTransitionAsync"/>.
/// </para>
/// </remarks>
public sealed record AdminProposal(
    string Id,
    RealmId Realm,
    string Action,
    string Target,
    string Payload,
    SubjectId? ProposedBy,
    string? ProposedByClient,
    DateTimeOffset ProposedAt,
    DateTimeOffset ExpiresAt)
{
    /// <summary>Where it stands.</summary>
    public AdminProposalStatus Status { get; init; } = AdminProposalStatus.Pending;

    /// <summary>Who approved or rejected it.</summary>
    public SubjectId? DecidedBy { get; init; }

    /// <summary>The client they did it through.</summary>
    public string? DecidedByClient { get; init; }

    /// <summary>When it was decided.</summary>
    public DateTimeOffset? DecidedAt { get; init; }

    /// <summary>Why it failed, for <see cref="AdminProposalStatus.Failed"/>. Never a secret.</summary>
    public string? Detail { get; init; }
}

/// <summary>Holds administrative proposals until a person decides them.</summary>
/// <remarks>
/// <para>
/// <b>Durable, because the person deciding is not the caller asking.</b> A proposal is made by one
/// request and approved by another, minutes or hours later, possibly on another replica. A store that
/// forgot them on a restart would lose exactly the changes somebody was about to approve.
/// </para>
/// <para>
/// <b>A decision is a compare-and-set.</b> Two people approving the same proposal at once must not
/// both carry it out, so <see cref="TryTransitionAsync"/> moves a proposal only from the status the
/// caller saw, and says whether it did.
/// </para>
/// </remarks>
public interface IAdminProposalStore
{
    /// <summary>Keep a new proposal.</summary>
    /// <param name="proposal">It, as pending.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    Task StoreAsync(AdminProposal proposal, CancellationToken cancellationToken);

    /// <summary>One proposal, in whatever status, or null.</summary>
    /// <param name="id">Its id.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>The proposal, or null when there is none with that id.</returns>
    Task<AdminProposal?> FindAsync(string id, CancellationToken cancellationToken);

    /// <summary>The proposals still waiting in a realm, newest first, leaving out any that have expired.</summary>
    /// <param name="realm">The directory.</param>
    /// <param name="now">What "expired" is measured against.</param>
    /// <param name="limit">How many at most.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>Pending proposals whose <see cref="AdminProposal.ExpiresAt"/> is after <paramref name="now"/>.</returns>
    Task<IReadOnlyList<AdminProposal>> ListPendingAsync(
        RealmId realm, DateTimeOffset now, int limit, CancellationToken cancellationToken);

    /// <summary>Move a proposal from <paramref name="expected"/> to <paramref name="target"/>, and only from there.</summary>
    /// <param name="id">Its id.</param>
    /// <param name="expected">The status the caller saw.</param>
    /// <param name="target">The status to move it to.</param>
    /// <param name="decidedBy">Who decided.</param>
    /// <param name="decidedByClient">Through which client.</param>
    /// <param name="at">When.</param>
    /// <param name="detail">Why, for a failure; never a secret.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <returns>True when this call moved it; false when it was not in <paramref name="expected"/> or does not exist.</returns>
    Task<bool> TryTransitionAsync(
        string id,
        AdminProposalStatus expected,
        AdminProposalStatus target,
        SubjectId? decidedBy,
        string? decidedByClient,
        DateTimeOffset at,
        string? detail,
        CancellationToken cancellationToken);
}
