using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.OAuth.Primitives.Ids;
using Boltway.Storage.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Boltway.Storage.EntityFrameworkCore.Stores;

/// <summary>Groups and their members, in a relational database.</summary>
/// <remarks>
/// <para>
/// <b>The walks are one query per level of nesting, never one per group.</b> Both the cycle check
/// and the flattening read every edge out of the current frontier in a single
/// <c>WHERE … IN (…)</c>, so a directory nested four deep costs four round trips however wide it is.
/// A recursive CTE would be one, and is provider-specific SQL in a model two providers share - the
/// trade <c>AuthDbContext</c> already declines for a partial index.
/// </para>
/// <para>
/// <b>The cycle check runs inside the write it guards.</b>
/// <see cref="IRelationalStoreBehavior.BeginWriteAsync"/> excludes every other writer until the
/// commit, so two additions that would each be fine alone and close a loop together are serialized,
/// and the second one sees the first.
/// </para>
/// </remarks>
internal sealed class EfGroupStore(
    IDbContextFactory<AuthDbContext> contextFactory, IRelationalStoreBehavior behavior, StorageMetrics metrics)
    : IGroupStore
{
    private const int GroupKind = (int)GroupMemberKind.Group;

    /// <inheritdoc />
    public async Task<IReadOnlyList<GroupDefinition>> ListAsync(RealmId realm, CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("GroupStore.ListAsync");

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);

        var realmValue = realm.OrDefault.Value;

        var rows = await context.Groups
            .AsNoTracking()
            .Where(g => g.Realm == realmValue)
            .ToListAsync(cancellationToken);

        // Ordered here rather than by the database, because "ordered by name" means ordinal and a
        // database's ORDER BY means its collation.
        return [.. rows.Select(ToDefinition).OrderBy(g => g.Name, StringComparer.Ordinal)];
    }

    /// <inheritdoc />
    public async Task<GroupDefinition?> FindAsync(RealmId realm, string name, CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("GroupStore.FindAsync");

        if (string.IsNullOrWhiteSpace(name)) return null;

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);

        var row = await FindRowAsync(context, realm.OrDefault.Value, name, cancellationToken);

        return row is null ? null : ToDefinition(row);
    }

    /// <inheritdoc />
    public async Task StoreAsync(GroupDefinition group, CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("GroupStore.StoreAsync");

        ArgumentNullException.ThrowIfNull(group);

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);
        await using var transaction = await behavior.BeginWriteAsync(context, cancellationToken);

        var realmValue = group.Realm.OrDefault.Value;
        var name = group.Name;

        // Checked as well as enforced by the key, so the refusal names the rule rather than "a
        // constraint failed"; the catch turns a raced insert into the same sentence.
        if (await context.Groups.AnyAsync(g => g.Realm == realmValue && g.Name == name, cancellationToken))
        {
            throw Taken(realmValue, name, inner: null);
        }

        context.Groups.Add(new GroupRow { Realm = realmValue, Name = name, DisplayName = group.DisplayName });

        try
        {
            await context.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException ex) when (behavior.IsUniqueViolation(ex))
        {
            throw Taken(realmValue, name, ex);
        }

        await transaction.CommitAsync(cancellationToken);
    }

    /// <inheritdoc />
    public async Task<bool> SetDisplayNameAsync(
        RealmId realm, string name, string displayName, CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("GroupStore.SetDisplayNameAsync");

        if (string.IsNullOrWhiteSpace(name)) return false;

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);

        var realmValue = realm.OrDefault.Value;

        if (await FindRowAsync(context, realmValue, name, cancellationToken) is not { } row)
        {
            return false;
        }

        // Through the constructor, so a blank or oversized display name is refused with the sentence
        // a new group would get rather than truncated or rejected by the column.
        var cleaned = new GroupDefinition(row.Name, displayName);

        var updated = await context.Groups
            .Where(g => g.Realm == realmValue && g.Name == name)
            .ExecuteUpdateAsync(set => set.SetProperty(g => g.DisplayName, cleaned.DisplayName), cancellationToken);

        return updated > 0;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<GroupMember>?> ListMembersAsync(
        RealmId realm, string name, CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("GroupStore.ListMembersAsync");

        if (string.IsNullOrWhiteSpace(name)) return null;

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);

        var realmValue = realm.OrDefault.Value;

        if (await FindRowAsync(context, realmValue, name, cancellationToken) is null)
        {
            return null;
        }

        var rows = await context.GroupMembers
            .AsNoTracking()
            .Where(m => m.Realm == realmValue && m.GroupName == name)
            .ToListAsync(cancellationToken);

        return
        [
            .. rows
                .OrderBy(m => m.MemberKind)
                .ThenBy(m => m.MemberId, StringComparer.Ordinal)
                .Select(m => GroupMember.FromStorage((GroupMemberKind)m.MemberKind, m.MemberId)),
        ];
    }

    /// <inheritdoc />
    public async Task<GroupMembershipResult> AddMemberAsync(
        RealmId realm, string name, GroupMember member, CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("GroupStore.AddMemberAsync");

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);
        await using var transaction = await behavior.BeginWriteAsync(context, cancellationToken);

        var realmValue = realm.OrDefault.Value;

        if (await FindRowAsync(context, realmValue, name, cancellationToken) is null)
        {
            return new GroupMembershipResult(GroupMembershipStatus.NoSuchGroup);
        }

        var kind = (int)member.Kind;
        var id = member.Id;

        if (member.Kind is GroupMemberKind.Group)
        {
            if (await FindRowAsync(context, realmValue, id, cancellationToken) is null)
            {
                return new GroupMembershipResult(GroupMembershipStatus.NoSuchMemberGroup);
            }

            if (await ChainAsync(context, realmValue, from: id, to: name, cancellationToken) is { } chain)
            {
                return new GroupMembershipResult(GroupMembershipStatus.Cycle) { Cycle = [name, .. chain] };
            }
        }

        if (await context.GroupMembers.AnyAsync(
                m => m.Realm == realmValue && m.GroupName == name && m.MemberKind == kind && m.MemberId == id,
                cancellationToken))
        {
            return new GroupMembershipResult(GroupMembershipStatus.AlreadyMember);
        }

        context.GroupMembers.Add(new GroupMemberRow
        {
            Realm = realmValue,
            GroupName = name,
            MemberKind = kind,
            MemberId = id,
        });

        await context.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);

        return new GroupMembershipResult(GroupMembershipStatus.Added);
    }

    /// <inheritdoc />
    public async Task<GroupMembershipResult> RemoveMemberAsync(
        RealmId realm, string name, GroupMember member, CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("GroupStore.RemoveMemberAsync");

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);
        await using var transaction = await behavior.BeginWriteAsync(context, cancellationToken);

        var realmValue = realm.OrDefault.Value;

        if (await FindRowAsync(context, realmValue, name, cancellationToken) is null)
        {
            return new GroupMembershipResult(GroupMembershipStatus.NoSuchGroup);
        }

        var kind = (int)member.Kind;
        var id = member.Id;

        var removed = await context.GroupMembers
            .Where(m => m.Realm == realmValue && m.GroupName == name && m.MemberKind == kind && m.MemberId == id)
            .ExecuteDeleteAsync(cancellationToken);

        await transaction.CommitAsync(cancellationToken);

        return new GroupMembershipResult(
            removed > 0 ? GroupMembershipStatus.Removed : GroupMembershipStatus.NotMember);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<string>> FindGroupsOfAsync(
        RealmId realm, GroupMember member, CancellationToken cancellationToken)
    {
        using var timing = metrics.Track("GroupStore.FindGroupsOfAsync");

        await using var context = await contextFactory.CreateDbContextAsync(cancellationToken);

        var realmValue = realm.OrDefault.Value;
        var found = new HashSet<string>(StringComparer.Ordinal);

        // The first level is whatever the member is; every level after it is a group.
        var kind = (int)member.Kind;
        List<string> frontier = [member.Id];

        while (frontier.Count > 0)
        {
            var current = frontier;
            var currentKind = kind;

            var containing = await context.GroupMembers
                .AsNoTracking()
                .Where(m => m.Realm == realmValue && m.MemberKind == currentKind && current.Contains(m.MemberId))
                .Select(m => m.GroupName)
                .Distinct()
                .ToListAsync(cancellationToken);

            // The visited set is what ends the walk on a directory holding a cycle that something
            // other than AddMemberAsync wrote: a group already seen is never walked again.
            frontier = [.. containing.Where(found.Add)];
            kind = GroupKind;
        }

        return [.. found.Order(StringComparer.Ordinal)];
    }

    /// <summary>
    /// The nested groups from <paramref name="from"/> down to <paramref name="to"/>, both included,
    /// or <see langword="null"/> when <paramref name="from"/> does not contain it.
    /// </summary>
    /// <remarks>
    /// Breadth first, a level per query, so the chain a refusal names is the shortest loop - the
    /// one where the edge to undo is easiest to see.
    /// </remarks>
    private static async Task<List<string>?> ChainAsync(
        AuthDbContext context, string realmValue, string from, string to, CancellationToken cancellationToken)
    {
        var parent = new Dictionary<string, string?>(StringComparer.Ordinal) { [from] = null };
        List<string> frontier = [from];

        while (frontier.Count > 0)
        {
            if (frontier.Contains(to, StringComparer.Ordinal))
            {
                var chain = new List<string>();

                for (string? step = to; step is not null; step = parent[step])
                {
                    chain.Add(step);
                }

                chain.Reverse();
                return chain;
            }

            var current = frontier;

            var edges = await context.GroupMembers
                .AsNoTracking()
                .Where(m => m.Realm == realmValue && m.MemberKind == GroupKind && current.Contains(m.GroupName))
                .Select(m => new { m.GroupName, m.MemberId })
                .ToListAsync(cancellationToken);

            var next = new List<string>();

            // In a fixed order, so the same directory always names the same chain.
            foreach (var edge in edges
                         .OrderBy(e => e.GroupName, StringComparer.Ordinal)
                         .ThenBy(e => e.MemberId, StringComparer.Ordinal))
            {
                if (parent.TryAdd(edge.MemberId, edge.GroupName))
                {
                    next.Add(edge.MemberId);
                }
            }

            frontier = next;
        }

        return null;
    }

    private static Task<GroupRow?> FindRowAsync(
        AuthDbContext context, string realmValue, string name, CancellationToken cancellationToken) =>
        context.Groups
            .AsNoTracking()
            .SingleOrDefaultAsync(g => g.Realm == realmValue && g.Name == name, cancellationToken);

    private static GroupDefinition ToDefinition(GroupRow row) =>
        new(row.Name, row.DisplayName) { Realm = RealmId.FromStorage(row.Realm) };

    private static InvalidOperationException Taken(string realmValue, string name, Exception? inner) =>
        new($"Realm `{realmValue}` already defines a group `{name}`. Groups are add-only: taking one "
            + "over would change what every token naming it turns out to have meant.", inner);
}
