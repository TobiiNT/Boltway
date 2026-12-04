using System.Collections.Immutable;

namespace Boltway.Broker.Rules;

/// <summary>
/// One rule: which client, what effect, which repositories and permissions, and an optional
/// <see cref="Unless"/>.
/// </summary>
/// <remarks>
/// <para>
/// Built by <see cref="RuleFileLoader"/>, which refuses every value this type would otherwise have
/// to defend against: an empty set, a <c>*</c>, a padded string, an unknown level. A rule that
/// exists is a rule that loaded whole, so nothing downstream re-checks it.
/// </para>
/// <para>
/// Every string is compared ordinally on its raw value (S-75), which is why the sets are built with
/// <see cref="StringComparer.Ordinal"/> rather than the default comparer, whose culture would be
/// the host's.
/// </para>
/// </remarks>
public sealed class BrokerRule
{
    /// <summary>Create a rule. Values are taken as given; <see cref="RuleFileLoader"/> validates them.</summary>
    /// <param name="id">The rule's name, unique in its file. Logged with every decision it makes (S-79).</param>
    /// <param name="clientId">The one <c>client_id</c> this rule is about (S-72).</param>
    /// <param name="effect">What the rule does.</param>
    /// <param name="repositories">The repositories it names.</param>
    /// <param name="permissions">Permission name to the highest level it names.</param>
    /// <param name="unless">A separate deny inside this rule, or <see langword="null"/>.</param>
    /// <param name="approvers">
    /// Who may approve a request this rule holds: the <c>sub</c> of each person at the authorization
    /// server. Only on an <c>approve</c> rule, where it is required; <see cref="RuleFileLoader"/>
    /// enforces both.
    /// </param>
    public BrokerRule(
        string id,
        string clientId,
        RuleEffect effect,
        IEnumerable<string> repositories,
        IEnumerable<KeyValuePair<string, PermissionLevel>> permissions,
        RuleCondition? unless = null,
        IEnumerable<string>? approvers = null)
    {
        ArgumentNullException.ThrowIfNull(id);
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(repositories);
        ArgumentNullException.ThrowIfNull(permissions);

        Id = id;
        ClientId = clientId;
        Effect = effect;
        Repositories = repositories.ToImmutableSortedSet(StringComparer.Ordinal);
        Permissions = permissions.ToImmutableSortedDictionary(StringComparer.Ordinal);
        Unless = unless;
        Approvers = (approvers ?? []).ToImmutableSortedSet(StringComparer.Ordinal);
    }

    /// <summary>The rule's name, unique in its file.</summary>
    public string Id { get; }

    /// <summary>The one client this rule is about.</summary>
    public string ClientId { get; }

    /// <summary>What it does.</summary>
    public RuleEffect Effect { get; }

    /// <summary>The repositories it names. Never empty once loaded.</summary>
    public ImmutableSortedSet<string> Repositories { get; }

    /// <summary>Permission name to level. Never empty once loaded.</summary>
    public ImmutableSortedDictionary<string, PermissionLevel> Permissions { get; }

    /// <summary>
    /// A deny carried inside this rule, or <see langword="null"/>. Evaluated as a separate deny for
    /// the same client (S-74), so it refuses a matching request whichever rule would otherwise have
    /// covered it.
    /// </summary>
    public RuleCondition? Unless { get; }

    /// <summary>
    /// The people who may approve a request this rule holds, by their <c>sub</c> at the
    /// authorization server (S-80). Empty on every rule but an <c>approve</c>.
    /// </summary>
    /// <remarks>
    /// A person approves by signing in to the authorization server as one of these subjects and then
    /// signing the request with a passkey enrolled to that same subject (decision record section 4.5).
    /// The subject is the authorization server's, compared ordinally, so a person is named the way
    /// the server that signs them in names them, and disabling them there stops their approvals too.
    /// </remarks>
    public ImmutableSortedSet<string> Approvers { get; }
}

/// <summary>
/// The condition of an <c>unless</c>: which repositories and which permissions it is about.
/// </summary>
/// <remarks>
/// <para>
/// <b>A member left out means "whatever the rule names" for repositories and "any permission" for
/// permissions.</b> So <c>"unless": {"permissions": {"administration": "read"}}</c> on a rule for
/// <c>service-a</c> and <c>service-b</c> refuses any request touching either repository that asks
/// for <c>administration</c> at any level. Inheriting the rule's repositories keeps an
/// <c>unless</c> from reaching repositories its rule never mentioned unless it names them.
/// </para>
/// <para>
/// When both members are given, both must be touched: one of these repositories, and one of these
/// permissions at or above its level. That is how an <c>unless</c> says "no writes to
/// <c>service-b</c>" without also refusing reads of it.
/// </para>
/// </remarks>
public sealed class RuleCondition
{
    /// <summary>Create a condition. At least one member must be given; the loader enforces that.</summary>
    /// <param name="repositories">The repositories it is about, or <see langword="null"/> for the rule's own.</param>
    /// <param name="permissions">The permissions it is about, or <see langword="null"/> for any.</param>
    public RuleCondition(
        IEnumerable<string>? repositories,
        IEnumerable<KeyValuePair<string, PermissionLevel>>? permissions)
    {
        Repositories = repositories?.ToImmutableSortedSet(StringComparer.Ordinal);
        Permissions = permissions?.ToImmutableSortedDictionary(StringComparer.Ordinal);
    }

    /// <summary>The repositories, or <see langword="null"/> for the enclosing rule's.</summary>
    public ImmutableSortedSet<string>? Repositories { get; }

    /// <summary>Permission name to the lowest level it refuses, or <see langword="null"/> for any permission.</summary>
    public ImmutableSortedDictionary<string, PermissionLevel>? Permissions { get; }
}

/// <summary>Every rule a deployment configured, as one immutable value.</summary>
/// <remarks>
/// An empty set is a legitimate value: it refuses every request (S-72). What it never is, is the
/// result of a file that failed to load - that is a startup failure (S-76), and
/// <see cref="RuleFileLoader"/> has no path that returns an empty set for one.
/// </remarks>
public sealed class RuleSet
{
    /// <summary>Hold these rules.</summary>
    /// <param name="rules">The rules, in file order. The order changes no decision (S-74).</param>
    public RuleSet(IEnumerable<BrokerRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        Rules = [.. rules];
    }

    /// <summary>The rules, in the order they were written.</summary>
    public ImmutableArray<BrokerRule> Rules { get; }
}
