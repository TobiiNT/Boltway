using System.Collections.Immutable;
using Boltway.Broker.Rules;

namespace Boltway.Broker.Matching;

/// <summary>
/// What a client asks for: a set of repositories and a level per permission.
/// </summary>
/// <remarks>
/// <para>
/// Held as ordinal sets so that the same request written in a different order is the same request,
/// and so that a repeated repository cannot make a request look larger than it is.
/// </para>
/// <para>
/// <b>Empty is representable on purpose,</b> because the matcher has to refuse it by name (S-73)
/// rather than have it be unconstructible: the wire will carry <c>{"repositories": []}</c> whatever
/// this type allows, and an upstream that receives no restriction reads it as "everything the
/// installation holds".
/// </para>
/// </remarks>
public sealed class CredentialRequest
{
    /// <summary>A request for these repositories and permissions.</summary>
    /// <param name="repositories">The repositories asked for.</param>
    /// <param name="permissions">Permission name to the level asked for.</param>
    /// <exception cref="ArgumentException">A repository or permission name is <see langword="null"/>.</exception>
    public CredentialRequest(
        IEnumerable<string> repositories,
        IEnumerable<KeyValuePair<string, PermissionLevel>> permissions)
    {
        ArgumentNullException.ThrowIfNull(repositories);
        ArgumentNullException.ThrowIfNull(permissions);

        var repositorySet = ImmutableSortedSet.CreateBuilder<string>(StringComparer.Ordinal);

        foreach (var repository in repositories)
        {
            repositorySet.Add(repository ?? throw new ArgumentException("A repository name is null.", nameof(repositories)));
        }

        var permissionMap = ImmutableSortedDictionary.CreateBuilder<string, PermissionLevel>(StringComparer.Ordinal);

        foreach (var (name, level) in permissions)
        {
            ArgumentNullException.ThrowIfNull(name, nameof(permissions));

            // A permission named twice is refused rather than resolved, because either resolution -
            // first wins, highest wins - is a guess about what the caller meant.
            if (!permissionMap.TryAdd(name, level))
            {
                throw new ArgumentException("A permission is named twice.", nameof(permissions));
            }
        }

        Repositories = repositorySet.ToImmutable();
        Permissions = permissionMap.ToImmutable();
    }

    /// <summary>The repositories asked for.</summary>
    public ImmutableSortedSet<string> Repositories { get; }

    /// <summary>Permission name to the level asked for.</summary>
    public ImmutableSortedDictionary<string, PermissionLevel> Permissions { get; }

    /// <summary>Whether nothing was asked for in either half.</summary>
    /// <remarks>
    /// Either half empty counts. Repositories with no permissions is the request an upstream reads as
    /// "every permission the installation holds", and permissions with no repositories as "every
    /// repository" - the two widest credentials there are, from the two smallest-looking requests.
    /// </remarks>
    public bool IsEmpty => Repositories.IsEmpty || Permissions.IsEmpty;

    /// <summary>Whether another request asks for exactly the same thing.</summary>
    /// <param name="other">The other request.</param>
    /// <returns><see langword="true"/> for the same repositories and the same level per permission.</returns>
    public bool IsSameAs(CredentialRequest other)
    {
        ArgumentNullException.ThrowIfNull(other);

        if (!Repositories.SetEquals(other.Repositories) || Permissions.Count != other.Permissions.Count)
        {
            return false;
        }

        foreach (var (name, level) in Permissions)
        {
            if (!other.Permissions.TryGetValue(name, out var theirs) || theirs != level)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>The repositories, comma-separated, for a log line.</summary>
    internal string RepositoriesForLog() => string.Join(",", Repositories);

    /// <summary>The permissions as <c>name:level</c>, comma-separated, for a log line.</summary>
    internal string PermissionsForLog() =>
        string.Join(",", Permissions.Select(p => p.Key + ":" + PermissionLevels.Name(p.Value)));
}
