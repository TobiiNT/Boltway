using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using Microsoft.Extensions.Logging;
using static Boltway.Broker.Rules.PermissionLevel;

namespace Boltway.Broker.Tests;

/// <summary>
/// S-79: every decision is one attributed log line. And S-73's last clause held against a replaced
/// matcher: a decision never carries more than was asked.
/// </summary>
public sealed class DecisionLogTests
{
    private static readonly RuleSet Rules = Rule.Set(
        Rule.Allow("allow-a", "client-a", ["service-a", "service-b"], ("contents", Write)),
        Rule.Approve("approve-b", "client-a", ["service-b"], ("contents", Write)),
        Rule.Deny("deny-c", "client-a", ["service-c"], ("contents", Read)));

    private static (CredentialRequestAuthorizer Authorizer, LogSink Logs) Build(IBrokerRuleMatcher? matcher = null)
    {
        var sink = new LogSink();
        var factory = LoggerFactory.Create(b => b.AddProvider(sink).SetMinimumLevel(LogLevel.Trace));

        return (new CredentialRequestAuthorizer(
            new LoadedRuleSource(Rules), matcher ?? new RuleMatcher(), factory.CreateLogger<CredentialRequestAuthorizer>()), sink);
    }

    [Theory]
    [InlineData("service-a", "write", "Allow", "allowed", "allow-a", "allow", "Information")]
    [InlineData("service-b", "write", "Approve", "approval_required", "approve-b", "approve", "Warning")]
    [InlineData("service-c", "read", "Deny", "denied_by_rule", "deny-c", "deny", "Warning")]
    public void S79_each_decision_is_one_line_naming_client_outcome_rule_and_request(
        string repository, string level, string outcome, string reasonCode, string ruleId, string effect, string logLevel)
    {
        var (authorizer, logs) = Build();
        Assert.True(PermissionLevels.TryParse(level, out var parsed));

        authorizer.Decide("client-a", Rule.Ask([repository], ("contents", parsed)));

        var line = Assert.Single(logs.Decisions);
        Assert.Single(logs.Events);
        Assert.Equal(Enum.Parse<LogLevel>(logLevel), line.Level);
        Assert.Equal("client-a", line.Property("ClientId"));
        Assert.Equal(outcome, line.Property("Outcome"));
        Assert.Equal(reasonCode, line.Property("ReasonCode"));
        Assert.Equal(ruleId, line.Property("RuleId"));
        Assert.Equal(effect, line.Property("RuleEffect"));
        Assert.Equal(repository, line.Property("Repositories"));
        Assert.Equal("contents:" + level, line.Property("Permissions"));
    }

    [Fact]
    public void S79_a_refusal_no_rule_decided_says_none_rather_than_omitting_the_field()
    {
        var (authorizer, logs) = Build();

        authorizer.Decide("client-z", Rule.Ask(["service-a", "service-b"], ("contents", Read), ("issues", Write)));

        var line = Assert.Single(logs.Decisions);
        Assert.Equal("no_rule_for_client", line.Property("ReasonCode"));
        Assert.Equal("(none)", line.Property("RuleId"));
        Assert.Equal("(none)", line.Property("RuleEffect"));
        Assert.Equal("service-a,service-b", line.Property("Repositories"));
        Assert.Equal("contents:read,issues:write", line.Property("Permissions"));
    }

    [Fact]
    public void S73_a_replaced_matcher_that_widens_the_request_is_refused()
    {
        var (authorizer, logs) = Build(new WideningMatcher());

        var thrown = Assert.Throws<InvalidOperationException>(
            () => authorizer.Decide("client-a", Rule.Ask(["service-a"], ("contents", Read))));

        Assert.Contains("S-73", thrown.Message, StringComparison.Ordinal);

        // Nothing was recorded as decided, because nothing was.
        Assert.Empty(logs.Decisions);
    }

    [Fact]
    public void S73_control_a_replaced_matcher_that_keeps_the_request_is_used()
    {
        var (authorizer, logs) = Build(new AlwaysDenyMatcher());

        var decision = authorizer.Decide("client-a", Rule.Ask(["service-a"], ("contents", Read)));

        Assert.Equal(DecisionReason.NoRuleForClient, decision.Reason);
        Assert.Single(logs.Decisions);
    }

    /// <summary>A matcher that answers for the rule's whole allowance instead of the request.</summary>
    private sealed class WideningMatcher : IBrokerRuleMatcher
    {
        public BrokerDecision Match(string clientId, CredentialRequest request, RuleSet rules)
        {
            var rule = rules.Rules[0];
            return BrokerDecision.Allowed(clientId, new CredentialRequest(rule.Repositories, rule.Permissions), rule);
        }
    }

    private sealed class AlwaysDenyMatcher : IBrokerRuleMatcher
    {
        public BrokerDecision Match(string clientId, CredentialRequest request, RuleSet rules) =>
            BrokerDecision.Refused(clientId, request, DecisionReason.NoRuleForClient);
    }
}
