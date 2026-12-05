using System.Collections.Immutable;
using Boltway.Broker.Rules;

namespace Boltway.Broker.Matching;

/// <summary>
/// Decides one request against a rule set. Replaceable; see
/// <c>BrokerServiceCollectionExtensions.AddBoltwayBroker</c> for which side of that call a
/// replacement is registered on.
/// </summary>
/// <remarks>
/// A replacement decides; it does not log and it cannot widen.
/// <see cref="CredentialRequestAuthorizer"/> writes the one attributed line per decision (S-79) and
/// refuses a decision that carries a request other than the one asked (S-73), so neither property
/// depends on a replacement remembering it.
/// </remarks>
public interface IBrokerRuleMatcher
{
    /// <summary>Decide a request.</summary>
    /// <param name="clientId">The token's <c>client_id</c>.</param>
    /// <param name="request">What it asks for.</param>
    /// <param name="rules">Every configured rule.</param>
    /// <returns>The decision, carrying <paramref name="request"/> unchanged.</returns>
    BrokerDecision Match(string clientId, CredentialRequest request, RuleSet rules);
}

/// <summary>
/// The default matcher: default deny, a subset of one rule, strictest wins regardless of order,
/// exact strings. Decision record section 4.3.
/// </summary>
/// <remarks>
/// <para>
/// <b>Two relations, and which one a rule is tested with is the design.</b> A rule <i>covers</i> a
/// request when every repository asked for is in its set and every permission asked for is in its
/// map at a level the rule's level covers. A rule <i>touches</i> a request when the request names at
/// least one of its repositories and asks at least one of its permissions at or above the rule's
/// level for it.
/// </para>
/// <list type="bullet">
/// <item><description>
/// <c>allow</c> is tested with <i>covers</i>, one rule at a time (S-73). Two rules that each cover
/// half a request do not add up to one that covers it: that would be an allowance nobody wrote.
/// </description></item>
/// <item><description>
/// <c>deny</c>, every <c>unless</c>, and <c>approve</c> are tested with <i>touches</i>. Testing them
/// with <i>covers</i> would let a client step around one by asking for more: a deny on
/// <c>service-a</c> would not cover a request for <c>service-a</c> and <c>service-b</c>, and an
/// <c>allow</c> naming both would then hand over <c>service-a</c>. Widening a request must never
/// loosen the answer.
/// </description></item>
/// </list>
/// <para>
/// <b>Only an <c>allow</c> covers a request by itself.</b> An <c>approve</c> rule counts toward
/// covering only a request it also touches, which it then holds for a person; a request inside it but
/// below its levels is not its to give, and is refused unless an <c>allow</c> covers it (the owner's
/// decision of 2026-12-05). So before any <c>approve</c> rule holds a request, one <c>allow</c> must
/// cover it or one <c>approve</c> rule must both cover and touch it, and approval is never sought for
/// something no rule allows.
/// </para>
/// <para>
/// <b>Order independence (S-74)</b> comes from deciding over sets and breaking ties by the ordinal
/// order of rule ids, never by position in the file. When several rules of the deciding kind apply,
/// the one named is the first by id, so the attribution is stable too.
/// </para>
/// </remarks>
public sealed class RuleMatcher : IBrokerRuleMatcher
{
    /// <inheritdoc />
    public BrokerDecision Match(string clientId, CredentialRequest request, RuleSet rules)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(rules);

        // Before anything else, because no rule should get the chance to read nothing as everything.
        if (request.IsEmpty)
        {
            return BrokerDecision.Refused(clientId, request, DecisionReason.EmptyRequest);
        }

        // Ordered by id once, here, so every "first that applies" below is the same rule whatever
        // order the file listed them in.
        var mine = rules.Rules
            .Where(r => string.Equals(r.ClientId, clientId, StringComparison.Ordinal))
            .OrderBy(r => r.Id, StringComparer.Ordinal)
            .ToList();

        if (mine.Count == 0)
        {
            return BrokerDecision.Refused(clientId, request, DecisionReason.NoRuleForClient);
        }

        // Deny first, and a deny rule before an unless when both apply: the reason code then names
        // the stronger statement the operator wrote.
        if (mine.FirstOrDefault(r => r.Effect is RuleEffect.Deny && Touches(r.Repositories, r.Permissions, request)) is { } deny)
        {
            return BrokerDecision.Denied(clientId, request, deny, byUnless: false);
        }

        if (mine.FirstOrDefault(r => r.Unless is { } unless
                && Touches(unless.Repositories ?? r.Repositories, unless.Permissions, request)) is { } narrowed)
        {
            return BrokerDecision.Denied(clientId, request, narrowed, byUnless: true);
        }

        // Only an allow covers on its own. An approve rule counts only for a request it also touches,
        // which it then holds for a person below; a request under its level is not its to give. Read
        // as cover, it handed over contents: read on the repositories of an approve rule on
        // contents: write with no approval, credited to the approve rule (found while building
        // approvals; the owner's decision, 2026-12-05). A level below the approve rule's needs an
        // allow rule of its own.
        var covering = mine.Where(r => Covers(r, request) && r.Effect switch
        {
            RuleEffect.Allow => true,
            RuleEffect.Approve => Touches(r.Repositories, r.Permissions, request),
            _ => false,
        }).ToList();

        if (covering.Count == 0)
        {
            return BrokerDecision.Refused(clientId, request, DecisionReason.NotCoveredByOneRule);
        }

        if (mine.FirstOrDefault(r => r.Effect is RuleEffect.Approve && Touches(r.Repositories, r.Permissions, request)) is { } approve)
        {
            return BrokerDecision.ApprovalRequired(clientId, request, approve);
        }

        // Every covering rule is an allow here: an approve is in `covering` only when it touches, and
        // one that touches returned above.
        return BrokerDecision.Allowed(clientId, request, covering[0]);
    }

    /// <summary>Every repository and every permission asked for is inside this one rule.</summary>
    private static bool Covers(BrokerRule rule, CredentialRequest request)
    {
        foreach (var repository in request.Repositories)
        {
            if (!rule.Repositories.Contains(repository))
            {
                return false;
            }
        }

        foreach (var (name, level) in request.Permissions)
        {
            if (!rule.Permissions.TryGetValue(name, out var allowed) || !PermissionLevels.Covers(allowed, level))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// The request names one of these repositories, and asks one of these permissions at or above the
    /// level given for it. <paramref name="permissions"/> <see langword="null"/> means any permission.
    /// </summary>
    /// <remarks>
    /// A level here is the lowest one refused, which is the reading that makes a deny on
    /// <c>contents: write</c> refuse write and admin and leave read alone. Both halves must be touched
    /// by the request as a whole, not by one repository and permission pair: a request for <c>service-a</c> with
    /// <c>contents: write</c> and <c>issues: read</c> touches a deny on <c>service-a</c> and
    /// <c>contents: write</c>, because the credential it would produce carries both.
    /// </remarks>
    private static bool Touches(
        ImmutableSortedSet<string> repositories,
        ImmutableSortedDictionary<string, PermissionLevel>? permissions,
        CredentialRequest request)
    {
        if (!request.Repositories.Overlaps(repositories))
        {
            return false;
        }

        if (permissions is null)
        {
            return true;
        }

        foreach (var (name, level) in request.Permissions)
        {
            if (permissions.TryGetValue(name, out var lowestRefused) && level >= lowestRefused)
            {
                return true;
            }
        }

        return false;
    }
}
