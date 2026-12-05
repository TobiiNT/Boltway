using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.Tests;

/// <summary>
/// S-84: the MCP endpoint is a second door to the same broker. Behind the same gate as the route
/// (S-71), <c>github_token</c> decides and mints through the same path with the same refusals (S-73,
/// S-83), <c>list_rules</c> shows the calling client its own rules and nobody else's, nothing is
/// advertised that is not built (N-06), and the token leaves in the tool's result and nowhere else
/// (S-77).
/// </summary>
public sealed class BrokerMcpTests : IAsyncLifetime
{
    /// <summary>
    /// The mint suite's rules, plus a rule for another client that <c>list_rules</c> must not show and
    /// an <c>unless</c> it must.
    /// </summary>
    private const string Rules = """
        { "rules": [
          { "id": "client-a-works", "client_id": "client-a", "effect": "allow",
            "repositories": ["service-a", "service-b"],
            "permissions": { "contents": "write", "pull_requests": "write" },
            "unless": { "repositories": ["service-b"], "permissions": { "contents": "write" } } },
          { "id": "client-a-not-c", "client_id": "client-a", "effect": "deny",
            "repositories": ["service-c"], "permissions": { "contents": "read" } },
          { "id": "client-a-admin-needs-a-person", "client_id": "client-a", "effect": "approve",
            "repositories": ["service-a"], "permissions": { "administration": "read" },
            "approvers": ["approver-1"] },
          { "id": "client-b-reads-d", "client_id": "client-b", "effect": "allow",
            "repositories": ["service-d"], "permissions": { "contents": "read" } }
        ] }
        """;

    private const string AskOne = """{"repositories":["service-a"],"permissions":{"contents":"read"}}""";

    private FakeGitHub _gitHub = null!;
    private BrokerHostFixture _broker = null!;

    public async Task InitializeAsync()
    {
        _gitHub = await FakeGitHub.StartAsync();
        _broker = await BrokerHostFixture.StartAsync(Rules, gitHub: _gitHub, approvals: true);
    }

    public async Task DisposeAsync()
    {
        await _broker.DisposeAsync();
        await _gitHub.DisposeAsync();
    }

    private static bool IsError(JsonElement message) =>
        message.GetProperty("result").TryGetProperty("isError", out var isError) && isError.GetBoolean();

    private static string Text(JsonElement message) =>
        string.Concat(message.GetProperty("result").GetProperty("content").EnumerateArray()
            .Select(c => c.GetProperty("text").GetString()));

    private static JsonElement Structured(JsonElement message)
    {
        Assert.False(IsError(message), IsError(message) ? Text(message) : null);
        return message.GetProperty("result").GetProperty("structuredContent");
    }

    private IReadOnlyList<CapturedLog> MintLines =>
        [.. _broker.Logs.Events.Where(e => e.EventId.Id == 301 && e.EventId.Name == "BrokerMint")];

    // ---- S-71: the same gate as the route -------------------------------------------------------

    [Fact]
    public async Task S71_the_mcp_endpoint_without_a_token_is_401_with_the_challenge()
    {
        using var response = await _broker.McpAsync("tools/list", "{}", token: null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);

        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Contains("resource_metadata=\"https://broker.example.com/.well-known/oauth-protected-resource\"", challenge.Parameter, StringComparison.Ordinal);
        Assert.Empty(_gitHub.Requests);
    }

    [Fact]
    public async Task S71_a_token_for_another_resource_is_401_at_the_mcp_endpoint()
    {
        using var response = await _broker.McpAsync(
            "tools/call",
            $$"""{"name":"github_token","arguments":{{AskOne}}}""",
            BrokerHostFixture.Token(audience: BrokerHostFixture.OtherResource));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(_gitHub.Requests);
    }

    [Fact]
    public async Task S71_control_a_token_for_the_broker_reaches_the_tools()
    {
        using var response = await _broker.McpAsync("tools/list", "{}", BrokerHostFixture.Token());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // ---- N-06: the listing is what is built -----------------------------------------------------

    [Fact]
    public async Task N06_control_with_approvals_off_there_is_no_approval_status()
    {
        // A broker that cannot hold a request has no approval id a client could hold, and a tool that
        // answered for one would be a capability with nothing behind it.
        await using var broker = await BrokerHostFixture.StartAsync();

        using var response = await broker.McpAsync("tools/list", "{}", BrokerHostFixture.Token());
        var listing = BrokerHostFixture.ParseMcp(await response.Content.ReadAsStringAsync());

        Assert.Equal(
            ["github_token", "list_rules"],
            listing.GetProperty("result").GetProperty("tools").EnumerateArray()
                .Select(t => t.GetProperty("name").GetString()).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task N06_with_approvals_on_the_listing_is_github_token_list_rules_and_approval_status()
    {
        using var response = await _broker.McpAsync("tools/list", "{}", BrokerHostFixture.Token());
        var listing = BrokerHostFixture.ParseMcp(await response.Content.ReadAsStringAsync());

        var tools = listing.GetProperty("result").GetProperty("tools").EnumerateArray().ToList();

        Assert.Equal(
            ["approval_status", "github_token", "list_rules"],
            tools.Select(t => t.GetProperty("name").GetString()).Order(StringComparer.Ordinal));

        var status = tools.Single(t => t.GetProperty("name").GetString() == "approval_status");
        Assert.Equal(
            ["approval_id"],
            status.GetProperty("inputSchema").GetProperty("properties").EnumerateObject().Select(p => p.Name));

        var mint = tools.Single(t => t.GetProperty("name").GetString() == "github_token");
        var schema = mint.GetProperty("inputSchema");
        Assert.Equal(
            ["permissions", "repositories"],
            schema.GetProperty("properties").EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal(
            ["permissions", "repositories"],
            schema.GetProperty("required").EnumerateArray().Select(p => p.GetString()).Order(StringComparer.Ordinal));

        var listRules = tools.Single(t => t.GetProperty("name").GetString() == "list_rules");
        Assert.True(listRules.GetProperty("annotations").GetProperty("readOnlyHint").GetBoolean());
        Assert.False(mint.GetProperty("annotations").GetProperty("readOnlyHint").GetBoolean());
    }

    // ---- S-84: one path, two doors -------------------------------------------------------------

    [Fact]
    public async Task S84_github_token_mints_exactly_the_request_and_answers_the_routes_body()
    {
        var result = Structured(await _broker.CallToolAsync("github_token", AskOne));

        Assert.Equal(FakeGitHub.TokenMarker, result.GetProperty("token").GetString());
        Assert.Equal(FakeGitHub.ExpiresAt, result.GetProperty("expires_at").GetString());
        Assert.Equal("""["service-a"]""", result.GetProperty("repositories").GetRawText());
        Assert.Equal("""{"contents":"read"}""", result.GetProperty("permissions").GetRawText());
        Assert.Equal(4, result.EnumerateObject().Count());

        // GitHub was asked for the request and not the rule's allowance, with the App's JWT.
        var sent = Assert.Single(_gitHub.Requests);
        Assert.Equal(AskOne, sent.Body);
        Assert.NotNull(FakeGitHub.Verify(sent.Jwt, BrokerHostFixture.AppKey));

        // The same attributed lines the route writes, from the same code.
        var decision = Assert.Single(_broker.Logs.Decisions);
        Assert.Equal("client-a", decision.Property("ClientId"));
        Assert.Equal("client-a-works", decision.Property("RuleId"));

        var mint = Assert.Single(MintLines);
        Assert.Equal("minted", mint.Property("MintOutcome"));
        Assert.Equal("client-a", mint.Property("ClientId"));
    }

    [Fact]
    public async Task S84_control_the_route_and_the_tool_send_GitHub_the_same_body_for_the_same_request()
    {
        const string AskBoth = """{"repositories":["service-b","service-a"],"permissions":{"pull_requests":"write","contents":"read"}}""";

        using var viaRoute = await _broker.MintAsync(AskBoth);
        Assert.Equal(HttpStatusCode.OK, viaRoute.StatusCode);

        Structured(await _broker.CallToolAsync("github_token", AskBoth));

        var bodies = _gitHub.Requests.Select(r => r.Body).ToList();
        Assert.Equal(2, bodies.Count);
        Assert.Equal(bodies[0], bodies[1]);
        Assert.Equal(
            """{"repositories":["service-a","service-b"],"permissions":{"contents":"read","pull_requests":"write"}}""",
            bodies[1]);
    }

    [Theory]
    [InlineData("""{"repositories":["service-c"],"permissions":{"contents":"read"}}""", "denied_by_rule", "client-a-not-c")]
    [InlineData("""{"repositories":["service-b"],"permissions":{"contents":"write"}}""", "denied_by_unless", "client-a-works")]
    [InlineData("""{"repositories":["service-a"],"permissions":{"administration":"read"}}""", "approval_required", "client-a-admin-needs-a-person")]
    [InlineData("""{"repositories":["service-z"],"permissions":{"contents":"read"}}""", "not_covered_by_one_rule", null)]
    [InlineData("""{"repositories":[],"permissions":{"contents":"read"}}""", "empty_request", null)]
    public async Task S83_a_refusal_through_the_tool_names_its_code_and_rule_and_asks_GitHub_nothing(
        string arguments, string code, string? ruleId)
    {
        var answer = await _broker.CallToolAsync("github_token", arguments);

        Assert.True(IsError(answer));
        var text = Text(answer);
        Assert.Contains($"ToolError [{code}]: ", text, StringComparison.Ordinal);

        if (ruleId is not null)
        {
            Assert.Contains($"rule_id: {ruleId}.", text, StringComparison.Ordinal);
        }
        else
        {
            Assert.DoesNotContain("rule_id", text, StringComparison.Ordinal);
        }

        Assert.False(answer.GetProperty("result").TryGetProperty("structuredContent", out _));
        Assert.Empty(_gitHub.Requests);
        Assert.Empty(MintLines);
    }

    [Fact]
    public async Task S83_the_tools_refusal_is_the_routes_sentence()
    {
        const string Denied = """{"repositories":["service-c"],"permissions":{"contents":"read"}}""";

        using var viaRoute = await _broker.MintAsync(Denied);
        var routeBody = JsonDocument.Parse(await viaRoute.Content.ReadAsStringAsync()).RootElement;

        var text = Text(await _broker.CallToolAsync("github_token", Denied));

        Assert.Contains(routeBody.GetProperty("error_description").GetString()!, text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task S71_the_tool_decides_for_the_tokens_client_id()
    {
        // client-b has a rule for service-d and none for service-a: the same arguments as the mint
        // above are refused as client-b's, so the decision was made on the claim.
        var answer = await _broker.CallToolAsync("github_token", AskOne, clientId: "client-b");

        Assert.True(IsError(answer));
        Assert.Contains("ToolError [not_covered_by_one_rule]: ", Text(answer), StringComparison.Ordinal);
        Assert.Equal("client-b", Assert.Single(_broker.Logs.Decisions).Property("ClientId"));
        Assert.Empty(_gitHub.Requests);
    }

    [Theory]
    [InlineData("""{"repositories":["service-a"],"permissions":{"contents":"Read"}}""", "permissions.contents is not read, write or admin.")]
    [InlineData("""{"repositories":["service-a"],"permissions":{"contents":"read"},"all":true}""", "argument other than")]
    public async Task An_argument_the_route_would_refuse_is_invalid_request_through_the_tool(string arguments, string says)
    {
        var answer = await _broker.CallToolAsync("github_token", arguments);

        Assert.True(IsError(answer));
        Assert.Contains("ToolError [invalid_request]: ", Text(answer), StringComparison.Ordinal);
        Assert.Contains(says, Text(answer), StringComparison.Ordinal);
        Assert.Empty(_gitHub.Requests);
        Assert.Empty(_broker.Logs.Decisions);
    }

    [Fact]
    public async Task S78_a_mint_failure_through_the_tool_names_its_code_and_never_GitHubs_body()
    {
        const string Echo = "upstream-body-marker-0b7e5c2d9a14";
        _gitHub.Respond = _ => (422, $$"""{"message":"{{Echo}}","token":"{{FakeGitHub.TokenMarker}}"}""");

        var answer = await _broker.CallToolAsync("github_token", AskOne);

        Assert.True(IsError(answer));
        var text = Text(answer);
        Assert.Contains("ToolError [upstream_refused]: ", text, StringComparison.Ordinal);
        Assert.Contains("rule_id: client-a-works.", text, StringComparison.Ordinal);
        Assert.DoesNotContain(Echo, text, StringComparison.Ordinal);
        Assert.DoesNotContain(FakeGitHub.TokenMarker, text, StringComparison.Ordinal);
    }

    // ---- list_rules ------------------------------------------------------------------------------

    [Fact]
    public async Task List_rules_shows_the_calling_clients_rules_by_id_and_nobody_elses()
    {
        var result = Structured(await _broker.CallToolAsync("list_rules", "{}"));

        Assert.Equal("client-a", result.GetProperty("client_id").GetString());

        var rules = result.GetProperty("rules").EnumerateArray().ToList();
        Assert.Equal(
            ["client-a-admin-needs-a-person", "client-a-not-c", "client-a-works"],
            rules.Select(r => r.GetProperty("id").GetString()));

        var works = rules[2];
        Assert.Equal("allow", works.GetProperty("effect").GetString());
        Assert.Equal("""["service-a","service-b"]""", works.GetProperty("repositories").GetRawText());
        Assert.Equal("""{"contents":"write","pull_requests":"write"}""", works.GetProperty("permissions").GetRawText());
        Assert.Equal(
            """{"repositories":["service-b"],"permissions":{"contents":"write"}}""",
            works.GetProperty("unless").GetRawText());

        Assert.Equal("approve", rules[0].GetProperty("effect").GetString());
        Assert.Equal(JsonValueKind.Null, rules[0].GetProperty("unless").ValueKind);
        Assert.Equal("deny", rules[1].GetProperty("effect").GetString());

        Assert.DoesNotContain("client-b", result.GetRawText(), StringComparison.Ordinal);
        Assert.DoesNotContain("service-d", result.GetRawText(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task List_rules_control_another_client_sees_its_own()
    {
        var result = Structured(await _broker.CallToolAsync("list_rules", "{}", clientId: "client-b"));

        Assert.Equal("client-b", result.GetProperty("client_id").GetString());
        Assert.Equal("client-b-reads-d", Assert.Single(result.GetProperty("rules").EnumerateArray()).GetProperty("id").GetString());
    }

    [Fact]
    public async Task List_rules_for_a_client_no_rule_names_is_an_empty_list_for_that_client()
    {
        var result = Structured(await _broker.CallToolAsync("list_rules", "{}", clientId: "client-z"));

        Assert.Equal("client-z", result.GetProperty("client_id").GetString());
        Assert.Empty(result.GetProperty("rules").EnumerateArray());
    }

    // ---- S-77: the token leaves in the result and nowhere else ----------------------------------

    [Fact]
    public async Task S77_no_log_line_at_any_level_carries_the_minted_token_or_the_callers_token()
    {
        var callerToken = BrokerHostFixture.Token();

        using var response = await _broker.McpAsync(
            "tools/call", $$"""{"name":"github_token","arguments":{{AskOne}}}""", callerToken);
        var body = await response.Content.ReadAsStringAsync();

        // The control: the token was minted and is in the one response that carries it, so its absence
        // below is the logging's doing rather than a mint that never happened.
        Assert.Contains(FakeGitHub.TokenMarker, body, StringComparison.Ordinal);

        Assert.NotEmpty(_broker.Logs.Events);
        Assert.Contains(_broker.Logs.Events, e => e.Level == LogLevel.Trace || e.Level == LogLevel.Debug);

        // The SDK still logs; what it may not do is log below Debug, where it writes messages whole.
        Assert.Contains(_broker.Logs.Events, e => e.Category.StartsWith("ModelContextProtocol", StringComparison.Ordinal));
        Assert.DoesNotContain(_broker.Logs.Events, e =>
            e.Category.StartsWith("ModelContextProtocol", StringComparison.Ordinal) && e.Level == LogLevel.Trace);

        foreach (var line in _broker.Logs.Events)
        {
            var everything = line.Everything();
            Assert.DoesNotContain(FakeGitHub.TokenMarker, everything, StringComparison.Ordinal);
            Assert.DoesNotContain(callerToken.Split('.')[2], everything, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task S77_configuration_asking_for_the_SDKs_trace_lines_does_not_get_them()
    {
        // The two rules a single AddFilter would lose to: one naming the provider, one naming a longer
        // category. Registered before the host, as a deployment's configuration is.
        await using var gitHub = await FakeGitHub.StartAsync();
        await using var broker = await BrokerHostFixture.StartAsync(
            Rules,
            before: services => services.AddLogging(logging => logging
                .AddFilter<LogSink>(category: null, LogLevel.Trace)
                .AddFilter("ModelContextProtocol.Server.McpServer", LogLevel.Trace)),
            gitHub: gitHub,
            approvals: true);

        using var response = await broker.McpAsync(
            "tools/call", $$"""{"name":"github_token","arguments":{{AskOne}}}""", BrokerHostFixture.Token());

        Assert.Contains(FakeGitHub.TokenMarker, await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // The control that the rules took effect at all: the host's own categories still log at Trace.
        Assert.Contains(broker.Logs.Events, e => e.Level == LogLevel.Trace);
        Assert.DoesNotContain(broker.Logs.Events, e => e.Everything().Contains(FakeGitHub.TokenMarker, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task S77_the_cap_never_makes_the_SDK_log_more_than_the_configuration_asked_for(bool namingTheProvider)
    {
        // A deployment that logs Warning and up, by the minimum level or by a rule naming the provider.
        // The cap exists to keep the SDK out of Trace; raising it from Warning to Debug would be the
        // cap turning into a floor, and a deployment seeing lines it did not ask for.
        await using var gitHub = await FakeGitHub.StartAsync();
        await using var broker = await BrokerHostFixture.StartAsync(
            Rules,
            before: services => services.AddLogging(logging =>
            {
                if (namingTheProvider)
                {
                    logging.AddFilter<LogSink>(category: null, LogLevel.Warning);
                }
                else
                {
                    logging.SetMinimumLevel(LogLevel.Warning);
                }
            }),
            gitHub: gitHub,
            approvals: true);

        using var response = await broker.McpAsync(
            "tools/call", $$"""{"name":"github_token","arguments":{{AskOne}}}""", BrokerHostFixture.Token());

        // The control: the call went through the SDK, so its silence below is the filter's doing.
        Assert.Contains(FakeGitHub.TokenMarker, await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.DoesNotContain(broker.Logs.Events, e =>
            e.Category.StartsWith("ModelContextProtocol", StringComparison.Ordinal) && e.Level < LogLevel.Warning);
    }
}
