using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.Storage.InMemory;

/// <summary>Administrative proposals, held in this process.</summary>
/// <remarks>
/// <para>
/// <b>Per process, and that matters more here than for most stores.</b> A proposal is made by one request
/// and approved by another, possibly much later: a restart between them loses it, and a second replica
/// cannot see it at all. Use a relational store anywhere a proposal has to survive to be approved.
/// </para>
/// <para>
/// One lock around the dictionary, because the transition is a read-compare-write that two approvals must
/// not interleave.
/// </para>
/// </remarks>
public sealed class InMemoryAdminProposalStore : IAdminProposalStore
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, AdminProposal> _proposals = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public Task StoreAsync(AdminProposal proposal, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(proposal);

        lock (_gate)
        {
            if (!_proposals.TryAdd(proposal.Id, proposal))
            {
                throw new InvalidOperationException($"A proposal with id '{proposal.Id}' already exists.");
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<AdminProposal?> FindAsync(string id, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            return Task.FromResult(_proposals.GetValueOrDefault(id));
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<AdminProposal>> ListPendingAsync(
        RealmId realm, DateTimeOffset now, int limit, CancellationToken cancellationToken)
    {
        var value = realm.OrDefault.Value;

        lock (_gate)
        {
            IReadOnlyList<AdminProposal> pending =
            [
                .. _proposals.Values
                    .Where(p => p.Status is AdminProposalStatus.Pending
                        && p.ExpiresAt > now
                        && string.Equals(p.Realm.OrDefault.Value, value, StringComparison.Ordinal))
                    .OrderByDescending(p => p.ProposedAt)
                    .ThenBy(p => p.Id, StringComparer.Ordinal)
                    .Take(Math.Max(0, limit)),
            ];

            return Task.FromResult(pending);
        }
    }

    /// <inheritdoc />
    public Task<bool> TryTransitionAsync(
        string id,
        AdminProposalStatus expected,
        AdminProposalStatus target,
        SubjectId? decidedBy,
        string? decidedByClient,
        DateTimeOffset at,
        string? detail,
        CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (!_proposals.TryGetValue(id, out var proposal) || proposal.Status != expected)
            {
                return Task.FromResult(false);
            }

            _proposals[id] = proposal with
            {
                Status = target,
                DecidedBy = decidedBy,
                DecidedByClient = decidedByClient,
                DecidedAt = at,
                Detail = detail,
            };

            return Task.FromResult(true);
        }
    }
}
