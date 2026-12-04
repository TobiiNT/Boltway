using Boltway.Broker.Rules;

namespace Boltway.Broker.Tests;

/// <summary>
/// The rule file: S-76 fail closed, S-75 no <c>*</c>, and every problem reported together (S-83).
/// </summary>
/// <remarks>
/// Each malformed file is checked for two things: that the problem is named by where it is, and that
/// no rules came back. A loader that reported the problem and also returned the rules it could read
/// would pass the first half and start a broker missing whichever rule failed, which might have been
/// the deny.
/// </remarks>
public sealed class RuleFileLoaderTests
{
    private const string GoodRule = """
        {
          "id": "client-a-writes",
          "client_id": "client-a",
          "effect": "allow",
          "repositories": ["service-a", "service-b"],
          "permissions": { "contents": "write", "pull_requests": "write" },
          "unless": { "permissions": { "administration": "read" } }
        }
        """;

    private static RuleFileResult LoadText(string content)
    {
        using var file = new TempRuleFile(content);
        return RuleFileLoader.Load(file.Path);
    }

    private static string Problems(RuleFileResult result) => string.Join("\n", result.Problems);

    private static void AssertRefused(RuleFileResult result, params string[] mentions)
    {
        Assert.Null(result.Rules);
        Assert.NotEmpty(result.Problems);

        foreach (var mention in mentions)
        {
            Assert.Contains(mention, Problems(result), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void S76_control_a_well_formed_file_loads_every_value_as_written()
    {
        var result = LoadText($$"""
            // A comment, because the reason for a rule belongs beside it.
            { "rules": [ {{GoodRule}},
              { "id": "client-b-denied", "client_id": "client-b", "effect": "deny",
                "repositories": ["service-c"], "permissions": { "contents": "read" } },
              { "id": "client-a-approve", "client_id": "client-a", "effect": "approve",
                "repositories": ["service-c"], "permissions": { "contents": "admin" },
                "unless": { "repositories": ["service-c"], "permissions": { "contents": "admin" } },
                "approvers": ["approver-2", "approver-1"] } ] }
            """);

        Assert.Empty(result.Problems);
        var rules = Assert.IsType<RuleSet>(result.Rules).Rules;
        Assert.Equal(3, rules.Length);

        var first = rules[0];
        Assert.Equal("client-a-writes", first.Id);
        Assert.Equal("client-a", first.ClientId);
        Assert.Equal(RuleEffect.Allow, first.Effect);
        Assert.Equal(["service-a", "service-b"], first.Repositories);
        Assert.Equal(PermissionLevel.Write, first.Permissions["contents"]);
        Assert.Equal(PermissionLevel.Write, first.Permissions["pull_requests"]);
        Assert.NotNull(first.Unless);
        Assert.Null(first.Unless!.Repositories);
        Assert.Equal(PermissionLevel.Read, first.Unless.Permissions!["administration"]);

        Assert.Equal(RuleEffect.Deny, rules[1].Effect);
        Assert.Equal(RuleEffect.Approve, rules[2].Effect);
        Assert.Equal(PermissionLevel.Admin, rules[2].Permissions["contents"]);
        Assert.Equal(["service-c"], rules[2].Unless!.Repositories!);
        Assert.Equal(["approver-1", "approver-2"], rules[2].Approvers);
        Assert.Empty(first.Approvers);
    }

    [Fact]
    public void S72_control_an_empty_rules_array_loads_as_an_empty_set_that_refuses_everyone()
    {
        // Legitimate, and different from a file that failed: this one says "nobody", on purpose.
        var result = LoadText("""{ "rules": [] }""");

        Assert.Empty(result.Problems);
        Assert.Empty(Assert.IsType<RuleSet>(result.Rules).Rules);
    }

    [Fact]
    public void S76_a_missing_file_is_a_failure_not_an_empty_set()
    {
        var path = Path.Combine(Path.GetTempPath(), "broker-rules-absent-" + Guid.NewGuid().ToString("N") + ".json");

        var result = RuleFileLoader.Load(path);

        AssertRefused(result, path, "does not exist");
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("{ \"rules\": [ ")]
    [InlineData("not json")]
    [InlineData("{ \"rules\": [], }")]
    public void S76_an_unparseable_file_is_a_failure(string content)
    {
        AssertRefused(LoadText(content), "not valid JSON");
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("{ \"rules\": {} }")]
    [InlineData("{ \"rules\": null }")]
    public void S76_the_top_level_must_be_an_object_with_a_rules_array(string content)
    {
        AssertRefused(LoadText(content));
    }

    [Fact]
    public void S76_an_unknown_member_is_a_failure_at_every_level()
    {
        AssertRefused(LoadText($$"""{ "rules": [], "version": 2 }"""), "'version'");
        AssertRefused(LoadText($$"""{ "rules": [ { "id": "a", "client_id": "client-a", "effect": "allow", "repositories": ["service-a"], "permissions": { "contents": "read" }, "comment": "x" } ] }"""), "rules[0]", "'comment'");
        AssertRefused(LoadText($$"""{ "rules": [ { "id": "a", "client_id": "client-a", "effect": "allow", "repositories": ["service-a"], "permissions": { "contents": "read" }, "unless": { "repository": ["service-a"] } } ] }"""), "rules[0].unless", "'repository'");
    }

    [Theory]
    [InlineData("id")]
    [InlineData("client_id")]
    [InlineData("effect")]
    [InlineData("repositories")]
    [InlineData("permissions")]
    public void S76_every_required_member_is_required(string member)
    {
        var rule = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["id"] = "\"a\"",
            ["client_id"] = "\"client-a\"",
            ["effect"] = "\"allow\"",
            ["repositories"] = "[\"service-a\"]",
            ["permissions"] = "{ \"contents\": \"read\" }",
        };

        rule.Remove(member);

        var json = "{ \"rules\": [ { " + string.Join(", ", rule.Select(p => $"\"{p.Key}\": {p.Value}")) + " } ] }";

        AssertRefused(LoadText(json), "rules[0]", $"'{member}'");
    }

    [Theory]
    [InlineData("\"permit\"")]
    [InlineData("\"Allow\"")]
    [InlineData("\"allow \"")]
    [InlineData("1")]
    public void S76_an_unknown_effect_is_a_failure(string effect)
    {
        AssertRefused(LoadText($$"""{ "rules": [ { "id": "a", "client_id": "client-a", "effect": {{effect}}, "repositories": ["service-a"], "permissions": { "contents": "read" } } ] }"""), "rules[0].effect");
    }

    [Theory]
    [InlineData("\"maintain\"")]
    [InlineData("\"Write\"")]
    [InlineData("\"read \"")]
    [InlineData("true")]
    public void S76_an_unknown_level_is_a_failure(string level)
    {
        AssertRefused(LoadText($$"""{ "rules": [ { "id": "a", "client_id": "client-a", "effect": "allow", "repositories": ["service-a"], "permissions": { "contents": {{level}} } } ] }"""), "rules[0].permissions.contents");
    }

    [Theory]
    [InlineData("\"id\": \"a*\"", "rules[0].id")]
    [InlineData("\"client_id\": \"*\"", "rules[0].client_id")]
    [InlineData("\"repositories\": [\"service-*\"]", "rules[0].repositories[0]")]
    [InlineData("\"permissions\": { \"*\": \"read\" }", "rules[0].permissions")]
    public void S75_a_star_anywhere_is_refused_rather_than_compared_literally(string member, string where)
    {
        var members = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["id"] = "\"id\": \"a\"",
            ["client_id"] = "\"client_id\": \"client-a\"",
            ["effect"] = "\"effect\": \"allow\"",
            ["repositories"] = "\"repositories\": [\"service-a\"]",
            ["permissions"] = "\"permissions\": { \"contents\": \"read\" }",
        };

        members[member[1..member.IndexOf('"', 1)]] = member;

        var result = LoadText("{ \"rules\": [ { " + string.Join(", ", members.Values) + " } ] }");

        AssertRefused(result, where, "'*'");
    }

    [Fact]
    public void S75_a_star_in_an_unless_is_refused_too()
    {
        AssertRefused(
            LoadText($$"""{ "rules": [ { "id": "a", "client_id": "client-a", "effect": "allow", "repositories": ["service-a"], "permissions": { "contents": "read" }, "unless": { "repositories": ["*"] } } ] }"""),
            "rules[0].unless.repositories[0]", "'*'");
    }

    [Theory]
    [InlineData("\"repositories\": []", "rules[0].repositories")]
    [InlineData("\"permissions\": {}", "rules[0].permissions")]
    public void S76_an_empty_set_is_a_failure(string member, string where)
    {
        var members = new List<string>
        {
            "\"id\": \"a\"", "\"client_id\": \"client-a\"", "\"effect\": \"allow\"",
            member.StartsWith("\"repositories\"", StringComparison.Ordinal) ? member : "\"repositories\": [\"service-a\"]",
            member.StartsWith("\"permissions\"", StringComparison.Ordinal) ? member : "\"permissions\": { \"contents\": \"read\" }",
        };

        AssertRefused(LoadText("{ \"rules\": [ { " + string.Join(", ", members) + " } ] }"), where, "empty");
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{ \"repositories\": [] }")]
    [InlineData("{ \"permissions\": {} }")]
    public void S76_an_empty_unless_is_a_failure(string unless)
    {
        AssertRefused(
            LoadText($$"""{ "rules": [ { "id": "a", "client_id": "client-a", "effect": "allow", "repositories": ["service-a"], "permissions": { "contents": "read" }, "unless": {{unless}} } ] }"""),
            "rules[0].unless");
    }

    [Theory]
    [InlineData("\"\"")]
    [InlineData("\" client-a\"")]
    [InlineData("\"client-a\\t\"")]
    public void S75_an_empty_or_padded_value_is_refused_because_nothing_is_trimmed(string clientId)
    {
        AssertRefused(
            LoadText($$"""{ "rules": [ { "id": "a", "client_id": {{clientId}}, "effect": "allow", "repositories": ["service-a"], "permissions": { "contents": "read" } } ] }"""),
            "rules[0].client_id");
    }

    [Fact]
    public void S76_a_duplicate_rule_id_is_a_failure()
    {
        AssertRefused(
            LoadText($$"""{ "rules": [ {{GoodRule}}, {{GoodRule}} ] }"""),
            "rules[1].id", "duplicate");
    }

    [Fact]
    public void S76_a_member_named_twice_is_a_failure_rather_than_last_one_wins()
    {
        // Last-one-wins is what most JSON readers do, and here it would mean the effect a reviewer
        // read on the first line is not the effect that runs.
        AssertRefused(
            LoadText($$"""{ "rules": [ { "id": "a", "client_id": "client-a", "effect": "deny", "effect": "allow", "repositories": ["service-a"], "permissions": { "contents": "read" } } ] }"""),
            "rules[0]", "'effect'", "twice");

        AssertRefused(
            LoadText($$"""{ "rules": [ { "id": "a", "client_id": "client-a", "effect": "allow", "repositories": ["service-a"], "permissions": { "contents": "read", "contents": "admin" } } ] }"""),
            "rules[0].permissions", "'contents'", "twice");
    }

    [Fact]
    public void S76_a_repository_listed_twice_is_a_failure()
    {
        AssertRefused(
            LoadText($$"""{ "rules": [ { "id": "a", "client_id": "client-a", "effect": "allow", "repositories": ["service-a", "service-a"], "permissions": { "contents": "read" } } ] }"""),
            "rules[0].repositories[1]", "twice");
    }

    [Fact]
    public void S76_an_unless_on_a_deny_is_a_failure()
    {
        // "deny X unless Y" reads as an exception that allows, which no rule here can express.
        AssertRefused(
            LoadText($$"""{ "rules": [ { "id": "a", "client_id": "client-a", "effect": "deny", "repositories": ["service-a"], "permissions": { "contents": "read" }, "unless": { "permissions": { "contents": "admin" } } } ] }"""),
            "rules[0].unless", "deny");
    }

    [Fact]
    public void S83_every_problem_in_a_file_is_reported_together()
    {
        var result = LoadText("""
            { "rules": [
              { "id": "a", "client_id": "client-a", "effect": "permit", "repositories": ["service-*"], "permissions": { "contents": "maintain" } },
              { "id": "a", "client_id": "client-b", "effect": "allow", "repositories": [], "permissions": {}, "extra": 1 }
            ] }
            """);

        AssertRefused(
            result,
            "rules[0].effect",
            "rules[0].repositories[0]",
            "rules[0].permissions.contents",
            "rules[1].id",
            "rules[1].repositories",
            "rules[1].permissions",
            "'extra'");

        Assert.True(result.Problems.Count >= 7, Problems(result));
    }

    [Fact]
    public void S77_a_problem_never_repeats_a_value_from_the_file()
    {
        // A secret pasted into the wrong file, or into the wrong member, is not copied into the
        // startup log by the message that complains about it.
        const string Marker = "pasted-secret-7f3c9e1a";

        var result = LoadText($$"""
            { "rules": [ { "id": "a", "client_id": "client-a", "effect": "{{Marker}}", "repositories": ["service-a"],
              "permissions": { "contents": "{{Marker}}" }, "private_key": "{{Marker}}" } ] }
            """);

        AssertRefused(result, "rules[0].effect");
        Assert.DoesNotContain(Marker, Problems(result), StringComparison.Ordinal);

        var unparseable = LoadText("{ \"rules\": [ " + Marker + " ] }");

        AssertRefused(unparseable, "not valid JSON");
        Assert.DoesNotContain(Marker, Problems(unparseable), StringComparison.Ordinal);
    }

    // ---- S-80: who approves ----------------------------------------------------------------------

    private static string ApproveRule(string approvers) => $$"""
        { "rules": [ { "id": "client-a-admin", "client_id": "client-a", "effect": "approve",
          "repositories": ["service-a"], "permissions": { "administration": "write" }{{approvers}} } ] }
        """;

    [Theory]
    [InlineData("", "missing 'approvers'")]
    [InlineData(""", "approvers": []""", "is empty")]
    [InlineData(""", "approvers": ["approver-1", "approver-1"]""", "twice")]
    [InlineData(""", "approvers": {"approver": 1}""", "not an array")]
    [InlineData(""", "approvers": [""]""", "rules[0].approvers[0]")]
    [InlineData(""", "approvers": [7]""", "rules[0].approvers[0]")]
    public void S80_an_approve_rule_names_its_approvers_or_the_file_is_refused(string approvers, string mention)
    {
        AssertRefused(LoadText(ApproveRule(approvers)), mention);
    }

    [Fact]
    public void S80_control_an_approve_rule_with_approvers_loads()
    {
        var result = LoadText(ApproveRule(""", "approvers": ["approver-1"]"""));

        Assert.Empty(result.Problems);
        Assert.Equal(["approver-1"], Assert.Single(result.Rules!.Rules).Approvers);
    }

    [Theory]
    [InlineData("allow")]
    [InlineData("deny")]
    public void S80_approvers_on_a_rule_that_asks_nobody_is_refused(string effect)
    {
        var result = LoadText($$"""
            { "rules": [ { "id": "client-a-x", "client_id": "client-a", "effect": "{{effect}}",
              "repositories": ["service-a"], "permissions": { "contents": "read" }, "approvers": ["approver-1"] } ] }
            """);

        AssertRefused(result, "rules[0].approvers", "not approve");
    }
}
