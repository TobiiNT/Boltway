using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using static Boltway.Broker.Rules.PermissionLevel;

namespace Boltway.Broker.Tests;

/// <summary>
/// The matcher: S-72 default deny, S-73 a subset of one rule and never wider, S-74 strictest wins
/// in any order, S-75 exact strings, S-83 a reason per cause. Decision record section 4.3.
/// </summary>
/// <remarks>
/// Every refusal here sits beside a control that sends the same path something it should accept, so
/// a matcher that refused everything fails as surely as one that allowed everything.
/// </remarks>
public sealed class RuleMatcherTests
{
    private static readonly RuleMatcher Matcher = new();

    private static BrokerDecision Decide(RuleSet rules, string client, CredentialRequest request) =>
        Matcher.Match(client, request, rules);

    // ---- S-72: default deny, per client ------------------------------------------------------

    [Fact]
    public void S72_an_empty_rule_set_refuses_and_says_no_rule_covers_the_client()
    {
        var decision = Decide(Rule.Set(), "client-a", Rule.Ask(["service-a"], ("contents", Read)));

        Assert.Equal(DecisionOutcome.Deny, decision.Outcome);
        Assert.Equal(DecisionReason.NoRuleForClient, decision.Reason);
        Assert.Equal("no_rule_for_client", decision.ReasonCode);
        Assert.Null(decision.RuleId);
        Assert.Contains("no rule covers client 'client-a'", decision.Description, StringComparison.Ordinal);
    }

    [Fact]
    public void S72_a_rule_for_another_client_does_not_cover_this_one()
    {
        var rules = Rule.Set(Rule.Allow("b-reads", "client-b", ["service-a"], ("contents", Read)));

        var decision = Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Read)));

        Assert.Equal(DecisionReason.NoRuleForClient, decision.Reason);
    }

    [Fact]
    public void S72_control_the_client_a_rule_names_is_allowed()
    {
        var rules = Rule.Set(Rule.Allow("b-reads", "client-b", ["service-a"], ("contents", Read)));

        var decision = Decide(rules, "client-b", Rule.Ask(["service-a"], ("contents", Read)));

        Assert.Equal(DecisionOutcome.Allow, decision.Outcome);
        Assert.Equal("b-reads", decision.RuleId);
    }

    // ---- S-73: a subset of one rule, never wider than asked -----------------------------------

    [Fact]
    public void S73_a_request_spanning_two_rules_is_refused()
    {
        // Each rule covers half. Together they would be an allowance nobody wrote.
        var rules = Rule.Set(
            Rule.Allow("a-only", "client-a", ["service-a"], ("contents", Write)),
            Rule.Allow("b-only", "client-a", ["service-b"], ("contents", Write)));

        var decision = Decide(rules, "client-a", Rule.Ask(["service-a", "service-b"], ("contents", Write)));

        Assert.Equal(DecisionOutcome.Deny, decision.Outcome);
        Assert.Equal(DecisionReason.NotCoveredByOneRule, decision.Reason);
        Assert.Null(decision.RuleId);
    }

    [Fact]
    public void S73_permissions_spanning_two_rules_are_refused_too()
    {
        var rules = Rule.Set(
            Rule.Allow("contents", "client-a", ["service-a"], ("contents", Write)),
            Rule.Allow("pulls", "client-a", ["service-a"], ("pull_requests", Write)));

        var decision = Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Write), ("pull_requests", Write)));

        Assert.Equal(DecisionReason.NotCoveredByOneRule, decision.Reason);
    }

    [Fact]
    public void S73_control_the_same_request_inside_one_rule_is_allowed()
    {
        var rules = Rule.Set(
            Rule.Allow("a-only", "client-a", ["service-a"], ("contents", Write)),
            Rule.Allow("both", "client-a", ["service-a", "service-b"], ("contents", Write)));

        var decision = Decide(rules, "client-a", Rule.Ask(["service-a", "service-b"], ("contents", Write)));

        Assert.Equal(DecisionOutcome.Allow, decision.Outcome);
        Assert.Equal("both", decision.RuleId);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public void S73_an_empty_request_is_refused_rather_than_read_as_everything(bool withRepositories, bool withPermissions)
    {
        var rules = Rule.Set(Rule.Allow("all", "client-a", ["service-a"], ("contents", Admin)));

        var request = new CredentialRequest(
            withRepositories ? ["service-a"] : [],
            withPermissions ? [KeyValuePair.Create("contents", Read)] : []);

        var decision = Decide(rules, "client-a", request);

        Assert.Equal(DecisionOutcome.Deny, decision.Outcome);
        Assert.Equal(DecisionReason.EmptyRequest, decision.Reason);
        Assert.Equal("empty_request", decision.ReasonCode);
    }

    [Fact]
    public void S73_a_wider_level_another_repository_or_another_permission_is_refused()
    {
        var rules = Rule.Set(Rule.Allow("writes", "client-a", ["service-a"], ("contents", Write)));

        Assert.Equal(DecisionReason.NotCoveredByOneRule, Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Admin))).Reason);
        Assert.Equal(DecisionReason.NotCoveredByOneRule, Decide(rules, "client-a", Rule.Ask(["service-a", "service-c"], ("contents", Read))).Reason);
        Assert.Equal(DecisionReason.NotCoveredByOneRule, Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Read), ("issues", Read))).Reason);
    }

    [Fact]
    public void S73_control_a_lower_level_is_covered_by_a_higher_one()
    {
        // The documented order: admin covers write covers read.
        var rules = Rule.Set(Rule.Allow("writes", "client-a", ["service-a"], ("contents", Write)));

        Assert.Equal(DecisionOutcome.Allow, Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Read))).Outcome);
        Assert.Equal(DecisionOutcome.Allow, Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Write))).Outcome);
    }

    [Fact]
    public void S73_the_decision_carries_exactly_the_requested_set_and_never_the_rules()
    {
        var rules = Rule.Set(Rule.Allow(
            "wide", "client-a", ["service-a", "service-b", "service-c"], ("contents", Admin), ("pull_requests", Write)));

        var request = Rule.Ask(["service-b"], ("contents", Read));

        var decision = Decide(rules, "client-a", request);

        Assert.Equal(DecisionOutcome.Allow, decision.Outcome);
        Assert.Equal(["service-b"], decision.Request.Repositories);
        Assert.Equal([KeyValuePair.Create("contents", Read)], decision.Request.Permissions);
        Assert.True(decision.Request.IsSameAs(request));
    }

    // ---- S-74: strictest wins, whatever the order ---------------------------------------------

    [Fact]
    public void S74_deny_beats_allow()
    {
        var rules = Rule.Set(
            Rule.Allow("allow", "client-a", ["service-a"], ("contents", Write)),
            Rule.Deny("deny", "client-a", ["service-a"], ("contents", Write)));

        var decision = Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Write)));

        Assert.Equal(DecisionOutcome.Deny, decision.Outcome);
        Assert.Equal(DecisionReason.DeniedByRule, decision.Reason);
        Assert.Equal("deny", decision.RuleId);
        Assert.Contains("deny rule 'deny'", decision.Description, StringComparison.Ordinal);
    }

    [Fact]
    public void S74_control_a_deny_on_writes_leaves_reads_alone()
    {
        // A deny at level write refuses write and admin, not read: a level in a deny is the lowest
        // level it refuses.
        var rules = Rule.Set(
            Rule.Allow("allow", "client-a", ["service-a"], ("contents", Write)),
            Rule.Deny("deny", "client-a", ["service-a"], ("contents", Write)));

        Assert.Equal(DecisionOutcome.Allow, Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Read))).Outcome);
    }

    [Fact]
    public void S74_a_deny_cannot_be_stepped_around_by_asking_for_more()
    {
        // The deny names service-a only. A request for service-a and service-b is not a subset of the
        // deny, and an allow covers all of it; testing the deny by "covers" would hand over service-a.
        var rules = Rule.Set(
            Rule.Allow("both", "client-a", ["service-a", "service-b"], ("contents", Write)),
            Rule.Deny("not-a", "client-a", ["service-a"], ("contents", Write)));

        var decision = Decide(rules, "client-a", Rule.Ask(["service-a", "service-b"], ("contents", Write)));

        Assert.Equal(DecisionReason.DeniedByRule, decision.Reason);
        Assert.Equal("not-a", decision.RuleId);
    }

    [Fact]
    public void S74_approve_beats_allow_and_cannot_be_stepped_around_either()
    {
        var rules = Rule.Set(
            Rule.Allow("both", "client-a", ["service-a", "service-b"], ("contents", Write)),
            Rule.Approve("a-needs-a-person", "client-a", ["service-a"], ("contents", Write)));

        var exact = Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Write)));
        var wider = Decide(rules, "client-a", Rule.Ask(["service-a", "service-b"], ("contents", Write)));

        Assert.Equal(DecisionOutcome.Approve, exact.Outcome);
        Assert.Equal(DecisionReason.ApprovalRequired, exact.Reason);
        Assert.Equal("a-needs-a-person", exact.RuleId);
        Assert.Equal(DecisionOutcome.Approve, wider.Outcome);
    }

    [Fact]
    public void S74_control_approve_does_not_reach_a_request_it_does_not_touch()
    {
        var rules = Rule.Set(
            Rule.Allow("both", "client-a", ["service-a", "service-b"], ("contents", Write)),
            Rule.Approve("a-needs-a-person", "client-a", ["service-a"], ("contents", Write)));

        var decision = Decide(rules, "client-a", Rule.Ask(["service-b"], ("contents", Write)));

        Assert.Equal(DecisionOutcome.Allow, decision.Outcome);
        Assert.Equal("both", decision.RuleId);
    }

    [Fact]
    public void S74_an_approve_rule_allows_nothing_below_its_level_by_itself()
    {
        // The owner's decision, 2026-12-05: only an allow rule covers. An approve on contents: write
        // used to count as covering contents: read on the same repository while not touching it, so
        // the read was minted with no approval and credited to the approve rule.
        var rules = Rule.Set(
            Rule.Approve("a-needs-a-person", "client-a", ["service-a"], ("contents", Write)));

        var decision = Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Read)));

        Assert.Equal(DecisionReason.NotCoveredByOneRule, decision.Reason);
        Assert.Null(decision.RuleId);
    }

    [Fact]
    public void S74_control_an_allow_beside_the_approve_rule_covers_the_lower_level()
    {
        var rules = Rule.Set(
            Rule.Allow("a-read", "client-a", ["service-a"], ("contents", Read)),
            Rule.Approve("a-needs-a-person", "client-a", ["service-a"], ("contents", Write)));

        var read = Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Read)));
        var write = Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Write)));

        Assert.Equal(DecisionOutcome.Allow, read.Outcome);
        Assert.Equal("a-read", read.RuleId);
        Assert.Equal(DecisionReason.ApprovalRequired, write.Reason);
        Assert.Equal("a-needs-a-person", write.RuleId);
    }

    [Fact]
    public void S74_deny_beats_approve()
    {
        var rules = Rule.Set(
            Rule.Approve("approve", "client-a", ["service-a"], ("contents", Write)),
            Rule.Deny("deny", "client-a", ["service-a"], ("contents", Read)));

        Assert.Equal(DecisionReason.DeniedByRule, Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Write))).Reason);
    }

    [Fact]
    public void S74_an_unless_is_a_deny()
    {
        var rules = Rule.Set(Rule.AllowUnless(
            "no-admin", "client-a", ["service-a", "service-b"], [("contents", Write), ("administration", Write)],
            unlessRepositories: null, unlessPermissions: [("administration", Read)]));

        var decision = Decide(rules, "client-a", Rule.Ask(["service-a"], ("administration", Read)));

        Assert.Equal(DecisionOutcome.Deny, decision.Outcome);
        Assert.Equal(DecisionReason.DeniedByUnless, decision.Reason);
        Assert.Equal("denied_by_unless", decision.ReasonCode);
        Assert.Equal("no-admin", decision.RuleId);
        Assert.Contains("unless of rule 'no-admin'", decision.Description, StringComparison.Ordinal);
    }

    [Fact]
    public void S74_control_a_request_the_unless_does_not_touch_is_allowed_by_the_same_rule()
    {
        var rules = Rule.Set(Rule.AllowUnless(
            "no-admin", "client-a", ["service-a", "service-b"], [("contents", Write), ("administration", Write)],
            unlessRepositories: null, unlessPermissions: [("administration", Read)]));

        var decision = Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Write)));

        Assert.Equal(DecisionOutcome.Allow, decision.Outcome);
        Assert.Equal("no-admin", decision.RuleId);
    }

    [Fact]
    public void S74_an_unless_with_both_members_needs_both_touched()
    {
        // "No writes to service-b": reads of service-b and writes to service-a pass.
        var rules = Rule.Set(Rule.AllowUnless(
            "no-b-writes", "client-a", ["service-a", "service-b"], [("contents", Write)],
            unlessRepositories: ["service-b"], unlessPermissions: [("contents", Write)]));

        Assert.Equal(DecisionReason.DeniedByUnless, Decide(rules, "client-a", Rule.Ask(["service-b"], ("contents", Write))).Reason);
        Assert.Equal(DecisionOutcome.Allow, Decide(rules, "client-a", Rule.Ask(["service-b"], ("contents", Read))).Outcome);
        Assert.Equal(DecisionOutcome.Allow, Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Write))).Outcome);
    }

    [Fact]
    public void S74_an_unless_is_a_separate_deny_that_reaches_other_rules()
    {
        // The unless sits on one rule and refuses a request another rule covers. Evaluated only as a
        // narrowing of its own rule, it would refuse nothing here.
        var rules = Rule.Set(
            Rule.AllowUnless(
                "contents", "client-a", ["service-a"], [("contents", Write)],
                unlessRepositories: null, unlessPermissions: [("administration", Read)]),
            Rule.Allow("admin", "client-a", ["service-a"], ("administration", Write)));

        Assert.Equal(DecisionReason.DeniedByUnless, Decide(rules, "client-a", Rule.Ask(["service-a"], ("administration", Write))).Reason);
    }

    [Fact]
    public void S74_every_permutation_of_a_fixed_rule_set_gives_the_same_decisions()
    {
        BrokerRule[] rules =
        [
            Rule.Allow("r1-allow", "client-a", ["service-a", "service-b"], ("contents", Write), ("pull_requests", Write)),
            Rule.Approve("r2-approve", "client-a", ["service-b"], ("pull_requests", Write)),
            Rule.Deny("r3-deny", "client-a", ["service-c"], ("contents", Read)),
            Rule.AllowUnless(
                "r4-unless", "client-a", ["service-a", "service-c"], [("contents", Admin), ("administration", Admin)],
                unlessRepositories: null, unlessPermissions: [("administration", Write)]),
            Rule.Allow("r5-other-client", "client-b", ["service-a"], ("contents", Read)),
            Rule.Approve("r6-approve-too", "client-a", ["service-b"], ("pull_requests", Admin)),
        ];

        CredentialRequest[] requests =
        [
            Rule.Ask(["service-a"], ("contents", Read)),
            Rule.Ask(["service-a"], ("contents", Admin)),
            Rule.Ask(["service-b"], ("pull_requests", Write)),
            Rule.Ask(["service-b"], ("pull_requests", Admin)),
            Rule.Ask(["service-a", "service-b"], ("contents", Write)),
            Rule.Ask(["service-c"], ("contents", Read)),
            Rule.Ask(["service-a", "service-c"], ("contents", Write)),
            Rule.Ask(["service-a"], ("administration", Read)),
            Rule.Ask(["service-a"], ("administration", Write)),
            Rule.Ask(["service-d"], ("contents", Read)),
        ];

        string[] clients = ["client-a", "client-b", "client-c"];

        string Fingerprint(BrokerRule[] order) => string.Join(
            "|",
            from client in clients
            from request in requests
            let decision = Decide(new RuleSet(order), client, request)
            select $"{decision.Outcome}/{decision.ReasonCode}/{decision.RuleId}");

        var expected = Fingerprint(rules);
        var permutations = 0;

        foreach (var order in Permutations(rules))
        {
            permutations++;
            Assert.Equal(expected, Fingerprint(order));
        }

        // The control on the walk itself: six rules have 720 orders, and a generator that produced
        // one would make the loop above prove nothing.
        Assert.Equal(720, permutations);

        // And on the fingerprint: a set whose every decision was the same would be order
        // independent trivially. This one exercises all four rule-decided reasons.
        Assert.Contains("Allow/allowed/", expected, StringComparison.Ordinal);
        Assert.Contains("Approve/approval_required/r2-approve", expected, StringComparison.Ordinal);
        Assert.Contains("Deny/denied_by_rule/r3-deny", expected, StringComparison.Ordinal);
        Assert.Contains("Deny/denied_by_unless/r4-unless", expected, StringComparison.Ordinal);
    }

    private static IEnumerable<BrokerRule[]> Permutations(BrokerRule[] items)
    {
        if (items.Length <= 1)
        {
            yield return items;
            yield break;
        }

        for (var i = 0; i < items.Length; i++)
        {
            var rest = items.Where((_, j) => j != i).ToArray();

            foreach (var tail in Permutations(rest))
            {
                yield return [items[i], .. tail];
            }
        }
    }

    // ---- S-75: exact strings ------------------------------------------------------------------

    [Theory]
    [InlineData("Service-a")]
    [InlineData("service-a ")]
    [InlineData(" service-a")]
    [InlineData("service-a2")]
    [InlineData("service-")]
    public void S75_a_repository_compares_exactly(string nearMiss)
    {
        var rules = Rule.Set(Rule.Allow("a", "client-a", ["service-a"], ("contents", Read)));

        Assert.Equal(DecisionReason.NotCoveredByOneRule, Decide(rules, "client-a", Rule.Ask([nearMiss], ("contents", Read))).Reason);
    }

    [Theory]
    [InlineData("Contents")]
    [InlineData("contents ")]
    [InlineData("content")]
    public void S75_a_permission_name_compares_exactly(string nearMiss)
    {
        var rules = Rule.Set(Rule.Allow("a", "client-a", ["service-a"], ("contents", Read)));

        Assert.Equal(DecisionReason.NotCoveredByOneRule, Decide(rules, "client-a", Rule.Ask(["service-a"], (nearMiss, Read))).Reason);
    }

    [Theory]
    [InlineData("Client-a")]
    [InlineData("client-a ")]
    [InlineData("client-")]
    public void S75_a_client_id_compares_exactly(string nearMiss)
    {
        var rules = Rule.Set(Rule.Allow("a", "client-a", ["service-a"], ("contents", Read)));

        Assert.Equal(DecisionReason.NoRuleForClient, Decide(rules, nearMiss, Rule.Ask(["service-a"], ("contents", Read))).Reason);
    }

    [Fact]
    public void S75_a_star_in_a_request_is_a_name_and_matches_nothing()
    {
        var rules = Rule.Set(Rule.Allow("a", "client-a", ["service-a"], ("contents", Read)));

        Assert.Equal(DecisionReason.NotCoveredByOneRule, Decide(rules, "client-a", Rule.Ask(["*"], ("contents", Read))).Reason);
    }

    [Fact]
    public void S75_control_the_exact_strings_match()
    {
        var rules = Rule.Set(Rule.Allow("a", "client-a", ["service-a"], ("contents", Read)));

        Assert.Equal(DecisionOutcome.Allow, Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Read))).Outcome);
    }

    [Theory]
    [InlineData("Read")]
    [InlineData("WRITE")]
    [InlineData("write ")]
    [InlineData("maintain")]
    [InlineData("")]
    public void S75_a_level_is_one_of_three_exact_names(string notALevel)
    {
        Assert.False(PermissionLevels.TryParse(notALevel, out _));
    }

    [Fact]
    public void S75_control_the_three_levels_parse_in_order()
    {
        Assert.True(PermissionLevels.TryParse("read", out var read));
        Assert.True(PermissionLevels.TryParse("write", out var write));
        Assert.True(PermissionLevels.TryParse("admin", out var admin));
        Assert.True(read < write && write < admin);
    }

    // ---- S-83: a reason per cause, each reachable ---------------------------------------------

    [Fact]
    public void S83_every_reason_is_reachable()
    {
        var rules = Rule.Set(
            Rule.Allow("allow", "client-a", ["service-a"], ("contents", Write)),
            Rule.Allow("allow-b", "client-a", ["service-b"], ("contents", Write)),
            Rule.Approve("approve", "client-a", ["service-b"], ("contents", Write)),
            Rule.Deny("deny", "client-a", ["service-c"], ("contents", Read)),
            Rule.AllowUnless(
                "unless", "client-a", ["service-d"], [("contents", Write)],
                unlessRepositories: null, unlessPermissions: [("contents", Write)]));

        var reached = new Dictionary<DecisionReason, BrokerDecision>
        {
            [DecisionReason.Allowed] = Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Read))),
            [DecisionReason.ApprovalRequired] = Decide(rules, "client-a", Rule.Ask(["service-b"], ("contents", Write))),
            [DecisionReason.EmptyRequest] = Decide(rules, "client-a", Rule.Ask([])),
            [DecisionReason.NoRuleForClient] = Decide(rules, "client-z", Rule.Ask(["service-a"], ("contents", Read))),
            [DecisionReason.NotCoveredByOneRule] = Decide(rules, "client-a", Rule.Ask(["service-a", "service-b"], ("contents", Read))),
            [DecisionReason.DeniedByRule] = Decide(rules, "client-a", Rule.Ask(["service-c"], ("contents", Read))),
            [DecisionReason.DeniedByUnless] = Decide(rules, "client-a", Rule.Ask(["service-d"], ("contents", Write))),
        };

        foreach (var (expected, decision) in reached)
        {
            Assert.Equal(expected, decision.Reason);
        }

        // Every value of the enum is in the table above. A reason added without a way to reach it
        // fails here, and so does one that two causes share.
        Assert.Equal(Enum.GetValues<DecisionReason>().Order(), reached.Keys.Order());
        Assert.Equal(reached.Count, reached.Values.Select(d => d.ReasonCode).Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void S83_a_refusal_by_a_rule_names_the_rule_and_one_without_says_so()
    {
        var rules = Rule.Set(Rule.Deny("deny-c", "client-a", ["service-c"], ("contents", Read)));

        var byRule = Decide(rules, "client-a", Rule.Ask(["service-c"], ("contents", Read)));
        var byNone = Decide(rules, "client-a", Rule.Ask(["service-a"], ("contents", Read)));

        Assert.Equal("deny-c", byRule.RuleId);
        Assert.Contains("'deny-c'", byRule.Description, StringComparison.Ordinal);
        Assert.Null(byNone.RuleId);
        Assert.Equal(DecisionReason.NotCoveredByOneRule, byNone.Reason);
        Assert.Contains("no single rule covers", byNone.Description, StringComparison.Ordinal);
    }
}
