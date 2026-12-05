using System.Collections.Concurrent;
using System.Collections.Immutable;
using Boltway.Broker.Matching;

namespace Boltway.Broker.Approvals;

/// <summary>Where a held request stands.</summary>
public enum ApprovalState
{
    /// <summary>Waiting for a signature.</summary>
    Pending,

    /// <summary>Signed; waiting for its client to collect.</summary>
    Approved,

    /// <summary>Its client is collecting it now: the one mint is under way.</summary>
    Collecting,

    /// <summary>Collected. Nothing more can come of it.</summary>
    Collected,
}

/// <summary>
/// One request a rule held for a person (S-80): exactly what was asked, by whom, under which rule,
/// its hash, and where it stands.
/// </summary>
/// <remarks>
/// <para>
/// <b>It holds no credential, ever.</b> The token is minted when the client that asked collects it,
/// and leaves in that one response (S-77); a store that kept requests in a database would keep
/// requests, never tokens.
/// </para>
/// <para>
/// <b>Changed only by compare-and-set on <see cref="Version"/>.</b> Every transition, issuing a
/// challenge, spending one, approving, collecting, replaces the version it read with the next one or
/// fails, so two signatures racing for one challenge, or two collections racing for one approval,
/// cannot both win.
/// </para>
/// </remarks>
public sealed record PendingApproval
{
    /// <summary>The approval id: 128 random bits, base64url. The client holds it; it grants nothing alone.</summary>
    public required string Id { get; init; }

    /// <summary>The client that asked, and the only one that may collect.</summary>
    public required string ClientId { get; init; }

    /// <summary>The rule that held it.</summary>
    public required string RuleId { get; init; }

    /// <summary>Who may approve it: the rule's approvers when it was held.</summary>
    public required ImmutableSortedSet<string> Approvers { get; init; }

    /// <summary>Exactly what was asked, and exactly what a collection mints.</summary>
    public required CredentialRequest Request { get; init; }

    /// <summary>SHA-256 of the request's canonical form; see <see cref="ApprovalRequestHash"/>.</summary>
    public required ImmutableArray<byte> RequestHash { get; init; }

    /// <summary>When it was held.</summary>
    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>When it stops being approvable or collectable. Nothing is minted after this.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }

    /// <summary>Where it stands.</summary>
    public ApprovalState State { get; init; } = ApprovalState.Pending;

    /// <summary>The one challenge outstanding for it, base64url, or <see langword="null"/>.</summary>
    public string? Challenge { get; init; }

    /// <summary>When <see cref="Challenge"/> was issued.</summary>
    public DateTimeOffset? ChallengeIssuedAt { get; init; }

    /// <summary>Every challenge already answered, so an answer sent again is named as a replay.</summary>
    public ImmutableHashSet<string> SpentChallenges { get; init; } = ImmutableHashSet.Create<string>(StringComparer.Ordinal);

    /// <summary>The subject that approved it.</summary>
    public string? ApprovedBy { get; init; }

    /// <summary>The passkey that signed it, base64url.</summary>
    public string? ApprovedWith { get; init; }

    /// <summary>When it was approved.</summary>
    public DateTimeOffset? ApprovedAt { get; init; }

    /// <summary>Incremented by every change; the compare-and-set key.</summary>
    public long Version { get; init; }

    /// <summary>Whether it can no longer be approved or collected.</summary>
    /// <param name="now">The time.</param>
    public bool IsExpired(DateTimeOffset now) => now >= ExpiresAt;

    /// <summary>The next version, for a transition.</summary>
    internal PendingApproval Next() => this with { Version = Version + 1 };
}

/// <summary>
/// Where held requests live. Replaceable, registered with <c>TryAdd</c>; the default is in memory.
/// Decision record section 4.7.
/// </summary>
/// <remarks>
/// <para>
/// <b>The default is per process</b>, so a restart drops every held request (its client asks again),
/// and two replicas do not see each other's: an approval signed on one cannot be collected from the
/// other. That is a row of <i>Before the second replica</i>. A replacement shared between replicas must
/// keep <see cref="ReplaceAsync"/> an atomic compare-and-set; a read followed by a write is two
/// signatures for one challenge.
/// </para>
/// </remarks>
public interface IApprovalStore
{
    /// <summary>Hold a new request. Its id is new.</summary>
    Task AddAsync(PendingApproval approval, CancellationToken cancellationToken);

    /// <summary>The request with this id, or <see langword="null"/>.</summary>
    Task<PendingApproval?> FindAsync(string approvalId, CancellationToken cancellationToken);

    /// <summary>
    /// Replace <paramref name="current"/> with <paramref name="replacement"/> only if the stored version is
    /// still <paramref name="current"/>'s.
    /// </summary>
    /// <returns>Whether it was replaced.</returns>
    Task<bool> ReplaceAsync(PendingApproval current, PendingApproval replacement, CancellationToken cancellationToken);

    /// <summary>How many requests of one client are still unexpired and not collected.</summary>
    Task<int> CountOpenAsync(string clientId, DateTimeOffset now, CancellationToken cancellationToken);
}

/// <summary>The default <see cref="IApprovalStore"/>: a dictionary in this process.</summary>
/// <remarks>
/// A request is dropped an hour after it expired, when the next one is added. Kept that long rather
/// than at once so a client collecting late is told <c>approval_expired</c> rather than
/// <c>approval_unknown</c>, which would read as though it never existed.
/// </remarks>
public sealed class InMemoryApprovalStore : IApprovalStore
{
    private static readonly TimeSpan KeepAfterExpiry = TimeSpan.FromHours(1);

    private readonly ConcurrentDictionary<string, PendingApproval> _approvals = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public Task AddAsync(PendingApproval approval, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(approval);

        foreach (var (id, old) in _approvals)
        {
            if (old.ExpiresAt + KeepAfterExpiry < approval.CreatedAt)
            {
                _approvals.TryRemove(id, out _);
            }
        }

        if (!_approvals.TryAdd(approval.Id, approval))
        {
            throw new InvalidOperationException("An approval id was issued twice.");
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<PendingApproval?> FindAsync(string approvalId, CancellationToken cancellationToken) =>
        Task.FromResult(_approvals.TryGetValue(approvalId, out var found) ? found : null);

    /// <inheritdoc />
    public Task<bool> ReplaceAsync(PendingApproval current, PendingApproval replacement, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(replacement);

        // TryUpdate compares with the record's value equality, and every field of the stored value,
        // the version included, must still be what the caller read.
        return Task.FromResult(_approvals.TryUpdate(current.Id, replacement, current));
    }

    /// <inheritdoc />
    public Task<int> CountOpenAsync(string clientId, DateTimeOffset now, CancellationToken cancellationToken) =>
        Task.FromResult(_approvals.Values.Count(a =>
            string.Equals(a.ClientId, clientId, StringComparison.Ordinal) && !a.IsExpired(now) && a.State is not ApprovalState.Collected));
}
