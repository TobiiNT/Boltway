using Boltway.Broker.Rules;

namespace Boltway.Broker.Matching;

/// <summary>What the broker does with a request.</summary>
public enum DecisionOutcome
{
    /// <summary>Mint the requested credential.</summary>
    Allow,

    /// <summary>Hold the request until a person signs it (S-80).</summary>
    Approve,

    /// <summary>Refuse it.</summary>
    Deny,
}

/// <summary>
/// Why, one value per distinct cause (S-83). Each has a stable wire code; see
/// <see cref="BrokerDecision.ReasonCode"/>.
/// </summary>
/// <remarks>
/// A dozen causes behind one "forbidden" is the failure S-83 exists to prevent: a client cannot tell
/// whether to narrow its request or give up, and an operator cannot tell a missing rule from a deny
/// they wrote. <c>RuleMatcherTests.Every_reason_is_reachable</c> drives each one.
/// </remarks>
public enum DecisionReason
{
    /// <summary><c>allowed</c>: one <c>allow</c> rule covers the request and nothing stricter applies.</summary>
    Allowed,

    /// <summary><c>approval_required</c>: an <c>approve</c> rule applies and no deny does.</summary>
    ApprovalRequired,

    /// <summary><c>empty_request</c>: no repositories or no permissions were asked for (S-73).</summary>
    EmptyRequest,

    /// <summary><c>no_rule_for_client</c>: no rule names this client (S-72).</summary>
    NoRuleForClient,

    /// <summary>
    /// <c>not_covered_by_one_rule</c>: rules name this client, and no single one of them covers the
    /// whole request (S-73).
    /// </summary>
    NotCoveredByOneRule,

    /// <summary><c>denied_by_rule</c>: a <c>deny</c> rule applies (S-74).</summary>
    DeniedByRule,

    /// <summary><c>denied_by_unless</c>: a rule's <c>unless</c> applies (S-74).</summary>
    DeniedByUnless,
}

/// <summary>
/// One decision: the outcome, the reason, the rule that decided, and exactly what was asked.
/// </summary>
/// <remarks>
/// <para>
/// <b>It carries the request and nothing else of the rule's allowance (S-73).</b> There is no
/// property here holding what the rule would have allowed, so the code that mints cannot reach for
/// the wider set: the only repositories and permissions a decision knows are the ones the client
/// named. <see cref="CredentialRequestAuthorizer"/> checks that a replaced matcher kept to that.
/// </para>
/// <para>
/// <see cref="Description"/> names the boundary - which rule, or that no rule covers the client - and
/// carries the client id, the rule id and nothing a client did not send or an operator did not
/// write, so it is safe for a log line and for a refusal body alike (S-77).
/// </para>
/// </remarks>
public sealed class BrokerDecision
{
    private BrokerDecision(
        DecisionOutcome outcome,
        DecisionReason reason,
        string clientId,
        CredentialRequest request,
        BrokerRule? rule,
        string description)
    {
        Outcome = outcome;
        Reason = reason;
        ClientId = clientId;
        Request = request;
        RuleId = rule?.Id;
        RuleEffect = rule?.Effect;
        Description = description;
    }

    /// <summary>What the broker does.</summary>
    public DecisionOutcome Outcome { get; }

    /// <summary>Why.</summary>
    public DecisionReason Reason { get; }

    /// <summary>The stable wire code for <see cref="Reason"/>.</summary>
    public string ReasonCode => Code(Reason);

    /// <summary>The client that asked.</summary>
    public string ClientId { get; }

    /// <summary>Exactly what was asked. Never the deciding rule's wider allowance.</summary>
    public CredentialRequest Request { get; }

    /// <summary>The rule that decided, or <see langword="null"/> when none could.</summary>
    public string? RuleId { get; }

    /// <summary>The deciding rule's effect, or <see langword="null"/> when none decided.</summary>
    public RuleEffect? RuleEffect { get; }

    /// <summary>One sentence naming what refused or allowed, safe to log and to return.</summary>
    public string Description { get; }

    /// <summary>The wire code of a reason.</summary>
    /// <param name="reason">The reason.</param>
    /// <returns>A lower-case, underscore-separated code that never changes once shipped.</returns>
    public static string Code(DecisionReason reason) => reason switch
    {
        DecisionReason.Allowed => "allowed",
        DecisionReason.ApprovalRequired => "approval_required",
        DecisionReason.EmptyRequest => "empty_request",
        DecisionReason.NoRuleForClient => "no_rule_for_client",
        DecisionReason.NotCoveredByOneRule => "not_covered_by_one_rule",
        DecisionReason.DeniedByRule => "denied_by_rule",
        DecisionReason.DeniedByUnless => "denied_by_unless",
        _ => throw new ArgumentOutOfRangeException(nameof(reason), reason, "Not a decision reason."),
    };

    /// <summary>Allowed by <paramref name="rule"/>.</summary>
    /// <param name="clientId">The client.</param>
    /// <param name="request">Exactly what was asked.</param>
    /// <param name="rule">The <c>allow</c> rule that covers it.</param>
    /// <returns>The decision.</returns>
    public static BrokerDecision Allowed(string clientId, CredentialRequest request, BrokerRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return new(DecisionOutcome.Allow, DecisionReason.Allowed, clientId, request, rule,
            $"Allowed for client '{clientId}' by rule '{rule.Id}'.");
    }

    /// <summary>Held for approval by <paramref name="rule"/>.</summary>
    /// <param name="clientId">The client.</param>
    /// <param name="request">Exactly what was asked.</param>
    /// <param name="rule">The <c>approve</c> rule that applies.</param>
    /// <returns>The decision.</returns>
    public static BrokerDecision ApprovalRequired(string clientId, CredentialRequest request, BrokerRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return new(DecisionOutcome.Approve, DecisionReason.ApprovalRequired, clientId, request, rule,
            $"Rule '{rule.Id}' requires a person to approve this request for client '{clientId}'.");
    }

    /// <summary>Refused by <paramref name="rule"/>, a <c>deny</c> or a rule's <c>unless</c>.</summary>
    /// <param name="clientId">The client.</param>
    /// <param name="request">Exactly what was asked.</param>
    /// <param name="rule">The rule that refused.</param>
    /// <param name="byUnless">Whether the rule's <c>unless</c> refused rather than a <c>deny</c> rule.</param>
    /// <returns>The decision.</returns>
    public static BrokerDecision Denied(string clientId, CredentialRequest request, BrokerRule rule, bool byUnless)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return byUnless
            ? new(DecisionOutcome.Deny, DecisionReason.DeniedByUnless, clientId, request, rule,
                $"Refused for client '{clientId}' by the unless of rule '{rule.Id}'.")
            : new(DecisionOutcome.Deny, DecisionReason.DeniedByRule, clientId, request, rule,
                $"Refused for client '{clientId}' by deny rule '{rule.Id}'.");
    }

    /// <summary>Refused before any rule could decide.</summary>
    /// <param name="clientId">The client.</param>
    /// <param name="request">Exactly what was asked.</param>
    /// <param name="reason">
    /// <see cref="DecisionReason.EmptyRequest"/>, <see cref="DecisionReason.NoRuleForClient"/> or
    /// <see cref="DecisionReason.NotCoveredByOneRule"/>.
    /// </param>
    /// <returns>The decision.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The reason is one that names a rule.</exception>
    public static BrokerDecision Refused(string clientId, CredentialRequest request, DecisionReason reason) => reason switch
    {
        DecisionReason.EmptyRequest => new(DecisionOutcome.Deny, reason, clientId, request, null,
            $"Refused for client '{clientId}': the request names no repository or no permission, and an "
            + "empty request is never read as everything."),
        DecisionReason.NoRuleForClient => new(DecisionOutcome.Deny, reason, clientId, request, null,
            $"Refused: no rule covers client '{clientId}'."),
        DecisionReason.NotCoveredByOneRule => new(DecisionOutcome.Deny, reason, clientId, request, null,
            $"Refused for client '{clientId}': no single rule covers every repository and permission asked "
            + "for, and a request is never assembled from several rules."),
        _ => throw new ArgumentOutOfRangeException(nameof(reason), reason, "This reason is decided by a rule; use Allowed, ApprovalRequired or Denied."),
    };
}
