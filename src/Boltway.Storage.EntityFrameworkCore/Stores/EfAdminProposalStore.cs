using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.OAuth.Primitives.Ids;
using Boltway.Storage.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Boltway.Storage.EntityFrameworkCore.Stores;

/// <summary>Administrative proposals in the relational store.</summary>
/// <remarks>
/// <b>The transition is one <c>UPDATE ... WHERE id = @id AND status = @expected</c>.</b> Reading the row,
/// checking its status and writing it back would let two approvals both see "pending" and both carry the
/// change out; the database deciding which update matched is what makes the second one a no-op.
/// </remarks>
/// <param name="contextFactory">Creates a context per call.</param>
/// <param name="metrics">Store timings.</param>
public sealed class EfAdminProposalStore(
    IDbContextFactory<AuthDbContext> contextFactory, StorageMetrics metrics) : IAdminProposalStore
{
    /// <inheritdoc />
    public async Task StoreAsync(AdminProposal proposal, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(proposal);

        using var timing = metrics.Track("AdminProposalStore.StoreAsync");

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);

        context.AdminProposals.Add(new AdminProposalRow
        {
            Id = proposal.Id,
            Realm = proposal.Realm.OrDefault.Value!,
            Action = proposal.Action,
            Target = proposal.Target,
            Payload = proposal.Payload,
            ProposedBy = proposal.ProposedBy?.Value,
            ProposedByClient = proposal.ProposedByClient,
            ProposedAt = proposal.ProposedAt.UtcTicks,
            ExpiresAt = proposal.ExpiresAt.UtcTicks,
            Status = Wire(proposal.Status),
            DecidedBy = proposal.DecidedBy?.Value,
            DecidedByClient = proposal.DecidedByClient,
            DecidedAt = proposal.DecidedAt?.UtcTicks,
            Detail = proposal.Detail,
        });

        await context.SaveChangesAsync(cancellationToken);
    }

    /// <inheritdoc />
    public async Task<AdminProposal?> FindAsync(string id, CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("AdminProposalStore.FindAsync");

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);

        var row = await context.AdminProposals.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == id, cancellationToken);

        return row is null ? null : Read(row);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<AdminProposal>> ListPendingAsync(
        RealmId realm, DateTimeOffset now, int limit, CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("AdminProposalStore.ListPendingAsync");

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);

        var value = realm.OrDefault.Value;
        var pending = Wire(AdminProposalStatus.Pending);
        var ticks = now.UtcTicks;

        var rows = await context.AdminProposals.AsNoTracking()
            .Where(p => p.Realm == value && p.Status == pending && p.ExpiresAt > ticks)
            .OrderByDescending(p => p.ProposedAt)
            .ThenBy(p => p.Id)
            .Take(Math.Max(0, limit))
            .ToListAsync(cancellationToken);

        return [.. rows.Select(Read)];
    }

    /// <inheritdoc />
    public async Task<bool> TryTransitionAsync(
        string id,
        AdminProposalStatus expected,
        AdminProposalStatus target,
        SubjectId? decidedBy,
        string? decidedByClient,
        DateTimeOffset at,
        string? detail,
        CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("AdminProposalStore.TryTransitionAsync");

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);

        var from = Wire(expected);
        var to = Wire(target);
        var by = decidedBy?.Value;
        var ticks = at.UtcTicks;

        var updated = await context.AdminProposals
            .Where(p => p.Id == id && p.Status == from)
            .ExecuteUpdateAsync(
                set => set
                    .SetProperty(p => p.Status, to)
                    .SetProperty(p => p.DecidedBy, by)
                    .SetProperty(p => p.DecidedByClient, decidedByClient)
                    .SetProperty(p => p.DecidedAt, ticks)
                    .SetProperty(p => p.Detail, detail),
                cancellationToken);

        return updated == 1;
    }

    private static AdminProposal Read(AdminProposalRow row) =>
        new(
            row.Id,
            RealmId.FromStorage(row.Realm),
            row.Action,
            row.Target,
            row.Payload,
            row.ProposedBy is null ? null : SubjectId.FromStorage(row.ProposedBy),
            row.ProposedByClient,
            new DateTimeOffset(row.ProposedAt, TimeSpan.Zero),
            new DateTimeOffset(row.ExpiresAt, TimeSpan.Zero))
        {
            Status = Parse(row.Status),
            DecidedBy = row.DecidedBy is null ? null : SubjectId.FromStorage(row.DecidedBy),
            DecidedByClient = row.DecidedByClient,
            DecidedAt = row.DecidedAt is { } decided ? new DateTimeOffset(decided, TimeSpan.Zero) : null,
            Detail = row.Detail,
        };

    private static string Wire(AdminProposalStatus status) => status switch
    {
        AdminProposalStatus.Pending => "pending",
        AdminProposalStatus.Approved => "approved",
        AdminProposalStatus.Rejected => "rejected",
        AdminProposalStatus.Failed => "failed",
        _ => throw new ArgumentOutOfRangeException(nameof(status), status, "Not a proposal status this store knows."),
    };

    // A value this build does not know is refused rather than read as pending: a row written by a newer
    // build would otherwise become approvable again.
    private static AdminProposalStatus Parse(string status) => status switch
    {
        "pending" => AdminProposalStatus.Pending,
        "approved" => AdminProposalStatus.Approved,
        "rejected" => AdminProposalStatus.Rejected,
        "failed" => AdminProposalStatus.Failed,
        _ => throw new InvalidOperationException($"Stored proposal status '{status}' is not one this build knows."),
    };
}
