using Boltway.OAuth.Primitives.Ids;

namespace Boltway.AuthorizationServer.Abstractions.Users;

/// <summary>
/// A group: a stable name a token carries, a display name a person reads, and members that are
/// accounts or other groups.
/// </summary>
/// <remarks>
/// <para>
/// <b>The name is opaque to this library, exactly as a role id is.</b> It is stored, flattened into a
/// claim, and never compared to a constant. <c>platform-team</c>, <c>emea</c> and <c>on-call</c> are
/// all the same to it; what a group means is the resource server's to decide.
/// </para>
/// <para>
/// <b>The name and the display name are separate for the reason <see cref="RoleDefinition"/> gives.</b>
/// The name is written into every token issued while somebody belonged, and a resource server's own
/// configuration names it to match on, so it never changes - there is no rename. The display name is
/// read by people and by nothing else, so it can be reworded or translated freely.
/// </para>
/// <para>
/// <b>Groups and roles answer different questions</b>, which is why this is not a role with members.
/// A role says what an account may do and is assigned to it; a group says which collection of
/// accounts it is part of, and can contain other groups. A deployment can use either, both, or
/// neither.
/// </para>
/// </remarks>
public sealed record GroupDefinition
{
    /// <summary>The longest a name may be, the width of a role id for the same reason.</summary>
    public const int MaxNameLength = 64;

    /// <summary>The longest a display name may be.</summary>
    public const int MaxDisplayNameLength = 128;

    /// <summary>Define a group.</summary>
    /// <param name="name">
    /// What a token carries and what a resource server matches on, ordinally and exactly.
    /// Non-blank, at most <see cref="MaxNameLength"/> characters, and carrying no whitespace: a
    /// leading space is a difference nobody can see in a claim value.
    /// </param>
    /// <param name="displayName">
    /// What to call it in a sentence. Non-blank, at most <see cref="MaxDisplayNameLength"/>
    /// characters, and free to carry spaces - nothing matches on it.
    /// </param>
    /// <exception cref="ArgumentException">Either rule is broken.</exception>
    public GroupDefinition(string name, string displayName)
    {
        Name = ValidName(name, nameof(name));
        DisplayName = ValidDisplayName(displayName, nameof(displayName));
    }

    /// <summary>What a token carries. Never changes once anybody has belonged.</summary>
    public string Name { get; }

    /// <summary>What a person reads. Free to be reworded.</summary>
    public string DisplayName { get; }

    /// <summary>Which directory this group belongs to.</summary>
    /// <remarks>
    /// Realm-scoped because the name is a key a person chose, the same reason usernames and roles
    /// are: two directories must be able to hold an <c>editors</c> that means different things.
    /// </remarks>
    public RealmId Realm { get; init; } = RealmId.Default;

    /// <summary>A group name: present, short enough for its column, and free of whitespace.</summary>
    /// <param name="value">The candidate.</param>
    /// <param name="parameter">The parameter to name in the exception.</param>
    /// <returns>The value, unchanged.</returns>
    /// <exception cref="ArgumentException">It is blank, too long, or carries whitespace.</exception>
    /// <remarks>
    /// Public so a store or an endpoint refuses a malformed name with the same sentence the
    /// constructor would, before it reads anything.
    /// </remarks>
    public static string ValidName(string value, string parameter)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("A group's name cannot be blank.", parameter);
        }

        if (value.Length > MaxNameLength)
        {
            throw new ArgumentException(
                $"`{value}` is longer than the {MaxNameLength} characters a group name may be.", parameter);
        }

        if (value.Any(char.IsWhiteSpace))
        {
            throw new ArgumentException(
                $"`{value}` carries whitespace. A group name is compared ordinally against a claim "
                + "value, where a space is a difference nobody can see.",
                parameter);
        }

        return value;
    }

    private static string ValidDisplayName(string value, string parameter)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("A group's display name cannot be blank.", parameter);
        }

        if (value.Length > MaxDisplayNameLength)
        {
            throw new ArgumentException(
                $"`{value}` is longer than the {MaxDisplayNameLength} characters a display name may be.",
                parameter);
        }

        return value;
    }
}

/// <summary>What kind of thing a group member is.</summary>
public enum GroupMemberKind
{
    /// <summary>Not set. Never stored.</summary>
    Unknown = 0,

    /// <summary>
    /// An account, named by its subject. A service account is an account, so this is also how a
    /// client that acts as one becomes a member.
    /// </summary>
    User = 1,

    /// <summary>Another group in the same realm, named by its name.</summary>
    Group = 2,
}

/// <summary>One member of a group: an account or another group.</summary>
/// <remarks>
/// <para>
/// <b>An account is named by its subject, not its handle.</b> A handle can be changed and an
/// anonymised account's handle is replaced, while the subject is what every grant and token is
/// keyed on; a membership keyed on the handle would silently move to whoever took the name next.
/// </para>
/// <para>
/// <b>A client is not a third kind.</b> Every client that obtains a token on its own behalf here is
/// a service account: it names an owner account and its tokens are issued for that account's
/// subject. Putting the owner in a group is therefore putting the client in it, and a separate kind
/// would be a second way to say the same thing that could disagree with the first.
/// </para>
/// </remarks>
public readonly record struct GroupMember
{
    private GroupMember(GroupMemberKind kind, string id)
    {
        Kind = kind;
        Id = id;
    }

    /// <summary>What kind of member this is.</summary>
    public GroupMemberKind Kind { get; }

    /// <summary>The subject's value for an account; the group's name for a group.</summary>
    public string Id { get; }

    /// <summary>An account, by its subject.</summary>
    /// <param name="subject">The account's subject.</param>
    /// <exception cref="ArgumentException">The subject is empty.</exception>
    public static GroupMember User(SubjectId subject)
    {
        if (string.IsNullOrEmpty(subject.Value))
        {
            throw new ArgumentException("A member account needs a subject.", nameof(subject));
        }

        return new GroupMember(GroupMemberKind.User, subject.Value);
    }

    /// <summary>A group, by its name.</summary>
    /// <param name="name">The group's name.</param>
    /// <exception cref="ArgumentException">The name breaks <see cref="GroupDefinition.ValidName"/>.</exception>
    public static GroupMember Group(string name) =>
        new(GroupMemberKind.Group, GroupDefinition.ValidName(name, nameof(name)));

    /// <summary>Rebuild a member from what a store holds.</summary>
    /// <param name="kind">The stored kind.</param>
    /// <param name="id">The stored id.</param>
    /// <exception cref="ArgumentException">The kind is not one this library defines.</exception>
    public static GroupMember FromStorage(GroupMemberKind kind, string id) => kind switch
    {
        GroupMemberKind.User => User(SubjectId.FromStorage(id)),
        GroupMemberKind.Group => Group(id),
        _ => throw new ArgumentException($"`{kind}` is not a member kind this library stores.", nameof(kind)),
    };
}

/// <summary>How a change to a group's members ended.</summary>
public enum GroupMembershipStatus
{
    /// <summary>Not set. Never returned.</summary>
    Unknown = 0,

    /// <summary>The member was added.</summary>
    Added,

    /// <summary>The member was already there, so nothing was written.</summary>
    AlreadyMember,

    /// <summary>The member was removed.</summary>
    Removed,

    /// <summary>The member was not there, so nothing was written.</summary>
    NotMember,

    /// <summary>The realm defines no group by that name.</summary>
    NoSuchGroup,

    /// <summary>The member is a group the realm does not define.</summary>
    NoSuchMemberGroup,

    /// <summary>
    /// Adding the member would make a group contain itself, directly or through nesting. Nothing was
    /// written, and <see cref="GroupMembershipResult.Cycle"/> names the chain.
    /// </summary>
    Cycle,
}

/// <summary>The outcome of adding or removing a group member.</summary>
/// <param name="Status">How it ended.</param>
public sealed record GroupMembershipResult(GroupMembershipStatus Status)
{
    /// <summary>
    /// For <see cref="GroupMembershipStatus.Cycle"/>, the groups the refused addition would have
    /// joined into a loop, starting and ending with the group being added to; empty otherwise.
    /// </summary>
    /// <remarks>
    /// The whole chain rather than "it would make a cycle", because the change that has to be undone
    /// to make the addition possible is usually several levels away from the two groups the caller
    /// named, and a refusal that does not say where is one the reader has to reconstruct by hand.
    /// </remarks>
    public IReadOnlyList<string> Cycle { get; init; } = [];
}

/// <summary>Stores groups and who belongs to them.</summary>
/// <remarks>
/// <para>
/// <b>A nesting cycle is refused when it is written, never tolerated when it is read.</b>
/// <see cref="AddMemberAsync"/> answers <see cref="GroupMembershipStatus.Cycle"/> instead of storing
/// one, inside the same write that would have stored it. Readers flatten defensively anyway - a
/// directory restored from two backups could hold one - but a cycle is a mistake somebody made, and
/// the moment they made it is the only moment anything can tell them which edge was the mistake.
/// </para>
/// <para>
/// <b>Nothing here checks that a member account exists.</b> The administration layer resolves a
/// handle to a subject before it calls this, and a store that also asked would be a group store
/// that depends on the user store - which a deployment implementing <see cref="IUserStore"/>
/// against its own directory may not be able to satisfy. A member group is checked, because it lives
/// here.
/// </para>
/// <para>
/// <b>There is no delete and no rename.</b> A group's name is in every token issued while somebody
/// belonged, so changing or reusing it is not a tidy-up; it is a change to what those tokens turn
/// out to have meant. Remove the members instead, and the group stops appearing in any token.
/// </para>
/// </remarks>
public interface IGroupStore
{
    /// <summary>Every group in a realm, ordered by name.</summary>
    /// <param name="realm">The directory.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    Task<IReadOnlyList<GroupDefinition>> ListAsync(RealmId realm, CancellationToken cancellationToken);

    /// <summary>One group, or <see langword="null"/> when the realm does not define it.</summary>
    /// <param name="realm">The directory.</param>
    /// <param name="name">The name, matched ordinally and exactly.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    Task<GroupDefinition?> FindAsync(RealmId realm, string name, CancellationToken cancellationToken);

    /// <summary>Add a group. Refuses a name the realm already defines.</summary>
    /// <remarks>
    /// Add-only, the same shape as <see cref="IRoleStore.StoreAsync"/>: an upsert would let a caller
    /// who meant to create a group silently take over one somebody else's tokens already name.
    /// </remarks>
    /// <param name="group">The group.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <exception cref="InvalidOperationException">The realm already defines that name.</exception>
    Task StoreAsync(GroupDefinition group, CancellationToken cancellationToken);

    /// <summary>Reword a group. <see langword="false"/> when the realm does not define it.</summary>
    /// <param name="realm">The directory.</param>
    /// <param name="name">The group's name.</param>
    /// <param name="displayName">The new display name.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <exception cref="ArgumentException">The display name is blank or too long.</exception>
    Task<bool> SetDisplayNameAsync(
        RealmId realm, string name, string displayName, CancellationToken cancellationToken);

    /// <summary>
    /// The direct members of a group, accounts first and then groups, each ordered by id; or
    /// <see langword="null"/> when the realm does not define it.
    /// </summary>
    /// <remarks>
    /// Direct only. Who belongs through nesting is a question about one member at a time, and
    /// <see cref="FindGroupsOfAsync"/> is the call that answers it.
    /// </remarks>
    /// <param name="realm">The directory.</param>
    /// <param name="name">The group's name.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    Task<IReadOnlyList<GroupMember>?> ListMembersAsync(
        RealmId realm, string name, CancellationToken cancellationToken);

    /// <summary>Add a member to a group.</summary>
    /// <remarks>
    /// <para>
    /// Answers <see cref="GroupMembershipStatus.Cycle"/>, with the chain, when the member is a group
    /// that already contains this one directly or through nesting - including the group itself.
    /// The check and the insert are one write: two additions that would each be fine alone and form
    /// a loop together must not both succeed.
    /// </para>
    /// <para>
    /// Adding a member that is already there is <see cref="GroupMembershipStatus.AlreadyMember"/>
    /// rather than a refusal, so a retried request converges instead of failing.
    /// </para>
    /// </remarks>
    /// <param name="realm">The directory, which the group and a member group both belong to.</param>
    /// <param name="name">The group to add to.</param>
    /// <param name="member">The account or group to add.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    Task<GroupMembershipResult> AddMemberAsync(
        RealmId realm, string name, GroupMember member, CancellationToken cancellationToken);

    /// <summary>Remove a member from a group.</summary>
    /// <param name="realm">The directory.</param>
    /// <param name="name">The group to remove from.</param>
    /// <param name="member">The account or group to remove.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <returns>
    /// <see cref="GroupMembershipStatus.Removed"/>, <see cref="GroupMembershipStatus.NotMember"/> or
    /// <see cref="GroupMembershipStatus.NoSuchGroup"/>.
    /// </returns>
    Task<GroupMembershipResult> RemoveMemberAsync(
        RealmId realm, string name, GroupMember member, CancellationToken cancellationToken);

    /// <summary>
    /// Every group a member belongs to, directly or through nesting, as names ordered ordinally and
    /// each named once.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The read the token issuer makes on every token it issues while the groups claim is on, so it
    /// is on the latency budget of every sign-in and every refresh. An implementation should answer
    /// it in one round trip per level of nesting at most, not one per group.
    /// </para>
    /// <para>
    /// It must terminate on a directory that holds a cycle anyway - restored from two backups, or
    /// written by something other than <see cref="AddMemberAsync"/> - by visiting each group once.
    /// </para>
    /// </remarks>
    /// <param name="realm">The directory.</param>
    /// <param name="member">The account or group to start from.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    Task<IReadOnlyList<string>> FindGroupsOfAsync(
        RealmId realm, GroupMember member, CancellationToken cancellationToken);
}
