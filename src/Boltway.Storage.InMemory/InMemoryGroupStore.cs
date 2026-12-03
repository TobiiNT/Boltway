using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.Storage.InMemory;

/// <summary>Groups and their members, in memory.</summary>
/// <remarks>
/// Ships for the reason the other in-memory stores do: the shared contract needs a second
/// implementation, or it describes one data access layer rather than a behaviour. One lock over the
/// whole store, so the cycle check and the insert it guards are one step - the property the
/// relational store gets from its write transaction.
/// </remarks>
public sealed class InMemoryGroupStore : IGroupStore
{
    // Keyed by (realm, name), ordinal on both, for the reason InMemoryRoleStore gives about ids:
    // every consumer of the claim compares ordinally.
    private readonly Dictionary<(string Realm, string Name), Entry> _groups = new(Comparer.Instance);

    private readonly Lock _gate = new();

    /// <summary>A group and its direct members.</summary>
    private sealed class Entry(GroupDefinition definition)
    {
        public GroupDefinition Definition { get; set; } = definition;

        public HashSet<GroupMember> Members { get; } = [];
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<GroupDefinition>> ListAsync(RealmId realm, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            var realmValue = realm.OrDefault.Value;

            IReadOnlyList<GroupDefinition> found =
            [
                .. _groups
                    .Where(g => string.Equals(g.Key.Realm, realmValue, StringComparison.Ordinal))
                    .Select(g => g.Value.Definition)
                    .OrderBy(g => g.Name, StringComparer.Ordinal),
            ];

            return Task.FromResult(found);
        }
    }

    /// <inheritdoc />
    public Task<GroupDefinition?> FindAsync(RealmId realm, string name, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            return Task.FromResult(Find(realm, name)?.Definition);
        }
    }

    /// <inheritdoc />
    public Task StoreAsync(GroupDefinition group, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(group);

        lock (_gate)
        {
            var key = (group.Realm.OrDefault.Value, group.Name);

            if (_groups.ContainsKey(key))
            {
                throw new InvalidOperationException(
                    $"Realm `{key.Value}` already defines a group `{group.Name}`. Groups are add-only: "
                    + "taking one over would change what every token naming it turns out to have meant.");
            }

            _groups[key] = new Entry(group with { Realm = group.Realm.OrDefault });
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<bool> SetDisplayNameAsync(
        RealmId realm, string name, string displayName, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (Find(realm, name) is not { } entry)
            {
                return Task.FromResult(false);
            }

            // Through the constructor, so a blank or oversized display name is refused with the same
            // sentence a new group would get.
            entry.Definition = new GroupDefinition(entry.Definition.Name, displayName)
            {
                Realm = entry.Definition.Realm,
            };

            return Task.FromResult(true);
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<GroupMember>?> ListMembersAsync(
        RealmId realm, string name, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (Find(realm, name) is not { } entry)
            {
                return Task.FromResult<IReadOnlyList<GroupMember>?>(null);
            }

            IReadOnlyList<GroupMember> members =
            [
                .. entry.Members
                    .OrderBy(m => m.Kind)
                    .ThenBy(m => m.Id, StringComparer.Ordinal),
            ];

            return Task.FromResult<IReadOnlyList<GroupMember>?>(members);
        }
    }

    /// <inheritdoc />
    public Task<GroupMembershipResult> AddMemberAsync(
        RealmId realm, string name, GroupMember member, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (Find(realm, name) is not { } entry)
            {
                return Task.FromResult(new GroupMembershipResult(GroupMembershipStatus.NoSuchGroup));
            }

            if (member.Kind is GroupMemberKind.Group)
            {
                if (Find(realm, member.Id) is null)
                {
                    return Task.FromResult(new GroupMembershipResult(GroupMembershipStatus.NoSuchMemberGroup));
                }

                if (ChainBack(realm, from: member.Id, to: name) is { } chain)
                {
                    return Task.FromResult(new GroupMembershipResult(GroupMembershipStatus.Cycle)
                    {
                        Cycle = [name, .. chain],
                    });
                }
            }

            return Task.FromResult(new GroupMembershipResult(
                entry.Members.Add(member) ? GroupMembershipStatus.Added : GroupMembershipStatus.AlreadyMember));
        }
    }

    /// <inheritdoc />
    public Task<GroupMembershipResult> RemoveMemberAsync(
        RealmId realm, string name, GroupMember member, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (Find(realm, name) is not { } entry)
            {
                return Task.FromResult(new GroupMembershipResult(GroupMembershipStatus.NoSuchGroup));
            }

            return Task.FromResult(new GroupMembershipResult(
                entry.Members.Remove(member) ? GroupMembershipStatus.Removed : GroupMembershipStatus.NotMember));
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<string>> FindGroupsOfAsync(
        RealmId realm, GroupMember member, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            var realmValue = realm.OrDefault.Value;
            var found = new HashSet<string>(StringComparer.Ordinal);
            var frontier = new Queue<GroupMember>([member]);

            // Breadth first, visiting each group once: the visited set is what makes this terminate
            // on a directory holding a cycle that something other than AddMemberAsync wrote.
            while (frontier.TryDequeue(out var current))
            {
                foreach (var (key, entry) in _groups)
                {
                    if (string.Equals(key.Realm, realmValue, StringComparison.Ordinal)
                        && entry.Members.Contains(current)
                        && found.Add(key.Name))
                    {
                        frontier.Enqueue(GroupMember.Group(key.Name));
                    }
                }
            }

            IReadOnlyList<string> ordered = [.. found.Order(StringComparer.Ordinal)];

            return Task.FromResult(ordered);
        }
    }

    /// <summary>
    /// The path of nested groups from <paramref name="from"/> down to <paramref name="to"/>, both
    /// included, or <see langword="null"/> when <paramref name="from"/> does not contain it.
    /// </summary>
    /// <remarks>
    /// Breadth first, so the chain a refusal names is the shortest one - the edge to undo is easiest
    /// to see on the shortest loop.
    /// </remarks>
    private List<string>? ChainBack(RealmId realm, string from, string to)
    {
        var parent = new Dictionary<string, string?>(StringComparer.Ordinal) { [from] = null };
        var frontier = new Queue<string>([from]);

        while (frontier.TryDequeue(out var current))
        {
            if (string.Equals(current, to, StringComparison.Ordinal))
            {
                var chain = new List<string>();

                for (string? step = current; step is not null; step = parent[step])
                {
                    chain.Add(step);
                }

                chain.Reverse();
                return chain;
            }

            if (Find(realm, current) is not { } entry)
            {
                continue;
            }

            foreach (var nested in entry.Members
                         .Where(m => m.Kind is GroupMemberKind.Group)
                         .Select(m => m.Id)
                         .Order(StringComparer.Ordinal))
            {
                if (parent.TryAdd(nested, current))
                {
                    frontier.Enqueue(nested);
                }
            }
        }

        return null;
    }

    private Entry? Find(RealmId realm, string name) =>
        string.IsNullOrWhiteSpace(name) ? null : _groups.GetValueOrDefault((realm.OrDefault.Value, name));

    private sealed class Comparer : IEqualityComparer<(string Realm, string Name)>
    {
        internal static Comparer Instance { get; } = new();

        public bool Equals((string Realm, string Name) x, (string Realm, string Name) y) =>
            string.Equals(x.Realm, y.Realm, StringComparison.Ordinal)
            && string.Equals(x.Name, y.Name, StringComparison.Ordinal);

        public int GetHashCode((string Realm, string Name) obj) =>
            HashCode.Combine(
                StringComparer.Ordinal.GetHashCode(obj.Realm),
                StringComparer.Ordinal.GetHashCode(obj.Name));
    }
}
