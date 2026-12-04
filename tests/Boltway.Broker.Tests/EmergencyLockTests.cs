using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boltway.Broker.Configuration;
using Boltway.Broker.Host;
using Boltway.Broker.Secrets;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.Tests;

/// <summary>
/// S-82: the emergency lock. With <c>EMERGENCY_LOCK=true</c> every call the broker answers, the route
/// and every MCP tool, is refused as <c>broker_locked</c> with one sentence, and GitHub is asked
/// nothing; <c>/health</c> still answers and says it is locked. Each case has its unlocked control,
/// and the setting itself is held to S-83: a value that is neither <c>true</c> nor <c>false</c> is a
/// failed start, reported with every other problem.
/// </summary>
public sealed class EmergencyLockTests : IAsyncLifetime
{
    /// <summary>An allow rule the request below is inside, so a refusal is the lock's and nothing else's.</summary>
    private const string Rules = """
        { "rules": [ { "id": "client-a-reads", "client_id": "client-a", "effect": "allow",
          "repositories": ["service-a"], "permissions": { "contents": "read" } } ] }
        """;

    private const string AskOne = """{"repositories":["service-a"],"permissions":{"contents":"read"}}""";

    private static readonly Dictionary<string, string?> Locked = new(StringComparer.Ordinal) { ["EMERGENCY_LOCK"] = "true" };

    private FakeGitHub _gitHub = null!;

    public async Task InitializeAsync() => _gitHub = await FakeGitHub.StartAsync();

    public async Task DisposeAsync() => await _gitHub.DisposeAsync();

    /// <summary>
    /// With approvals on, so the approval pages, the collection route and <c>approval_status</c>
    /// (S-80, S-81) are mapped and listed, and the sweeps below reach them.
    /// </summary>
    private Task<BrokerHostFixture> StartAsync(bool locked) =>
        BrokerHostFixture.StartAsync(Rules, gitHub: _gitHub, settings: locked ? Locked : null, approvals: true);

    private static async Task<JsonObject> Json(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync())!.AsObject();

    private static bool IsError(JsonElement message) =>
        message.GetProperty("result").TryGetProperty("isError", out var isError) && isError.GetBoolean();

    private static string Text(JsonElement message) =>
        string.Concat(message.GetProperty("result").GetProperty("content").EnumerateArray()
            .Select(c => c.GetProperty("text").GetString()));

    private static IReadOnlyList<CapturedLog> LockLines(BrokerHostFixture broker) =>
        [.. broker.Logs.Events.Where(e => e.EventId.Id == 302 && e.EventId.Name == "BrokerLocked")];

    private static IReadOnlyList<CapturedLog> MintLines(BrokerHostFixture broker) =>
        [.. broker.Logs.Events.Where(e => e.EventId.Id == 301 && e.EventId.Name == "BrokerMint")];

    // ---- The route ------------------------------------------------------------------------------

    [Fact]
    public async Task S82_locked_the_route_answers_423_broker_locked_and_GitHub_is_asked_nothing()
    {
        await using var broker = await StartAsync(locked: true);

        using var response = await broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.Locked, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());

        var body = await Json(response);
        Assert.Equal("broker_locked", (string?)body["error"]);
        Assert.Contains("emergency lock", (string?)body["error_description"], StringComparison.Ordinal);
        Assert.False(body.ContainsKey("rule_id"), "No rule decided: the lock answered before any rule was read.");

        // Nothing minted, nothing decided: the lock stands in front of the rules as well as GitHub.
        Assert.Empty(_gitHub.Requests);
        Assert.Empty(MintLines(broker));
        Assert.Empty(broker.Logs.Decisions);
    }

    [Fact]
    public async Task S82_control_unlocked_the_same_request_mints()
    {
        await using var broker = await StartAsync(locked: false);

        using var response = await broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(AskOne, Assert.Single(_gitHub.Requests).Body);
        Assert.Empty(LockLines(broker));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("""{"repositories":["service-a"],"permissions":{"contents":"read"},"extra":1}""")]
    [InlineData("""{"repositories":[],"permissions":{}}""")]
    public async Task S82_locked_the_route_answers_423_whatever_the_body(string body)
    {
        await using var broker = await StartAsync(locked: true);

        using var response = await broker.MintAsync(body);

        // Not 400 and not 403: a locked broker reads no request, so it has no opinion of one.
        Assert.Equal(HttpStatusCode.Locked, response.StatusCode);
        Assert.Equal("broker_locked", (string?)(await Json(response))["error"]);
        Assert.Empty(_gitHub.Requests);
    }

    [Fact]
    public async Task S82_locked_the_token_check_still_comes_first()
    {
        await using var broker = await StartAsync(locked: true);

        using var noToken = await broker.SendAsync(HttpMethod.Post, "/v1/github/token");
        using var otherResource = await broker.MintAsync(AskOne, BrokerHostFixture.Token(audience: BrokerHostFixture.OtherResource));

        // A caller nobody authenticated learns no more from a locked broker than from an open one.
        Assert.Equal(HttpStatusCode.Unauthorized, noToken.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, otherResource.StatusCode);
        Assert.Empty(LockLines(broker));
    }

    [Fact]
    public async Task S82_locked_every_route_but_health_metadata_and_mcp_answers_423()
    {
        await using var broker = await StartAsync(locked: true);

        // Every route the host maps, read off the routing table rather than listed here, so a route
        // added later is in this test the day it is mapped and fails it unless the
        // lock covers it. /mcp is the next test's: its refusal is a tool error, not a status.
        var routes = broker.Services.GetRequiredService<EndpointDataSource>().Endpoints
            .OfType<RouteEndpoint>()
            .Select(e => (Pattern: e.RoutePattern.RawText ?? string.Empty, Methods: e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods ?? []))
            .Where(r => r.Pattern is not "/health" and not "{*path}"
                && !r.Pattern.StartsWith("/.well-known/", StringComparison.Ordinal)
                // The MCP endpoint and what the SDK maps under it, and nothing that merely starts
                // with the same letters: a later /mcp-approvals outside the lock must land here.
                && r.Pattern is not "/mcp"
                && !r.Pattern.StartsWith("/mcp/", StringComparison.Ordinal))
            .SelectMany(r => r.Methods.Select(m => (Method: m, Path: Concrete(r.Pattern))))
            .ToList();

        Assert.Contains(("POST", "/v1/github/token"), routes);
        Assert.Contains(("POST", "/v1/approvals/x/token"), routes);
        Assert.Contains(("GET", "/approve/x"), routes);
        Assert.Contains(("POST", "/approve/x"), routes);
        Assert.Contains(("GET", "/sign-in/callback"), routes);
        Assert.Contains(("POST", "/passkeys/add"), routes);

        foreach (var (method, path) in routes)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), path)
            {
                Content = new StringContent(AskOne, Encoding.UTF8, "application/json"),
            };

            request.Headers.Authorization = new("Bearer", BrokerHostFixture.Token());

            using var response = await broker.Client.SendAsync(request);

            Assert.True(response.StatusCode == HttpStatusCode.Locked, $"{method} {path} answered {(int)response.StatusCode} with the lock on.");
            Assert.Equal("broker_locked", (string?)(await Json(response))["error"]);
        }

        Assert.Empty(_gitHub.Requests);

        static string Concrete(string pattern) =>
            System.Text.RegularExpressions.Regex.Replace(pattern.StartsWith('/') ? pattern : "/" + pattern, @"\{[^}]+\}", "x");
    }

    // ---- The MCP tools --------------------------------------------------------------------------

    [Fact]
    public async Task S82_locked_github_token_is_a_tool_error_broker_locked_and_GitHub_is_asked_nothing()
    {
        await using var broker = await StartAsync(locked: true);

        var answer = await broker.CallToolAsync("github_token", AskOne);

        Assert.True(IsError(answer));
        Assert.StartsWith("ToolError [broker_locked]: ", Text(answer), StringComparison.Ordinal);
        Assert.Contains("emergency lock", Text(answer), StringComparison.Ordinal);
        Assert.Empty(_gitHub.Requests);
        Assert.Empty(MintLines(broker));
        Assert.Empty(broker.Logs.Decisions);
    }

    [Fact]
    public async Task S82_locked_list_rules_is_a_tool_error_broker_locked()
    {
        await using var broker = await StartAsync(locked: true);

        var answer = await broker.CallToolAsync("list_rules", "{}");

        Assert.True(IsError(answer));
        Assert.StartsWith("ToolError [broker_locked]: ", Text(answer), StringComparison.Ordinal);
        Assert.DoesNotContain("client-a-reads", Text(answer), StringComparison.Ordinal);
    }

    [Fact]
    public async Task S82_control_unlocked_both_tools_answer()
    {
        await using var broker = await StartAsync(locked: false);

        var minted = await broker.CallToolAsync("github_token", AskOne);
        var listed = await broker.CallToolAsync("list_rules", "{}");

        Assert.False(IsError(minted), Text(minted));
        Assert.False(IsError(listed), Text(listed));
        Assert.Single(_gitHub.Requests);
    }

    [Fact]
    public async Task S82_locked_every_listed_tool_is_refused()
    {
        await using var broker = await StartAsync(locked: true);

        // The listing still answers, so a client learns why its calls fail rather than that the
        // server vanished. Every tool on it is refused, read off the listing so a tool added later
        // is covered the day it is listed.
        using var response = await broker.McpAsync("tools/list", "{}", BrokerHostFixture.Token());
        var listing = BrokerHostFixture.ParseMcp(await response.Content.ReadAsStringAsync());
        var tools = listing.GetProperty("result").GetProperty("tools").EnumerateArray()
            .Select(t => t.GetProperty("name").GetString()!)
            .ToList();

        Assert.Contains("github_token", tools);
        Assert.Contains("list_rules", tools);
        Assert.Contains("approval_status", tools);

        foreach (var tool in tools)
        {
            var answer = await broker.CallToolAsync(tool, tool switch
            {
                "github_token" => AskOne,
                "approval_status" => """{"approval_id":"AAAAAAAAAAAAAAAAAAAAAA"}""",
                _ => "{}",
            });

            Assert.True(IsError(answer), $"{tool} answered with the lock on.");
            Assert.StartsWith("ToolError [broker_locked]: ", Text(answer), StringComparison.Ordinal);
        }

        Assert.Empty(_gitHub.Requests);
    }

    [Fact]
    public async Task S82_the_route_and_the_tool_give_the_same_sentence()
    {
        await using var broker = await StartAsync(locked: true);

        using var response = await broker.MintAsync(AskOne);
        var answer = await broker.CallToolAsync("github_token", AskOne);

        Assert.Equal("ToolError [broker_locked]: " + (string?)(await Json(response))["error_description"], Text(answer));
    }

    // ---- The log --------------------------------------------------------------------------------

    [Fact]
    public async Task S82_each_locked_call_is_one_line_naming_the_client_and_the_call()
    {
        await using var broker = await StartAsync(locked: true);

        using var response = await broker.MintAsync(AskOne);
        _ = await broker.CallToolAsync("list_rules", "{}", clientId: "client-b");

        var lines = LockLines(broker);
        Assert.Equal(2, lines.Count);
        Assert.All(lines, l => Assert.Equal(LogLevel.Warning, l.Level));

        Assert.Equal("client-a", lines[0].Property("ClientId"));
        Assert.Equal("POST /v1/github/token", lines[0].Property("Call"));
        Assert.Equal("client-b", lines[1].Property("ClientId"));
        Assert.Equal("tool list_rules", lines[1].Property("Call"));
    }

    [Fact]
    public async Task S82_a_tool_name_that_could_forge_a_log_line_is_not_written_into_the_lock_line()
    {
        await using var broker = await StartAsync(locked: true);

        // A final line break, which `$` would have let through and `\z` does not.
        using var response = await broker.McpAsync(
            "tools/call", """{"name":"list_rules\nBroker decision Deny","arguments":{}}""", BrokerHostFixture.Token());
        using var trailing = await broker.McpAsync(
            "tools/call", """{"name":"list_rules\n","arguments":{}}""", BrokerHostFixture.Token());

        Assert.Equal(2, LockLines(broker).Count);
        Assert.All(LockLines(broker), l => Assert.DoesNotContain('\n', l.Message));
        Assert.All(LockLines(broker), l => Assert.Equal("tool (not a tool name)", l.Property("Call")));
    }

    // ---- /health --------------------------------------------------------------------------------

    [Fact]
    public async Task S82_locked_health_still_answers_and_says_locked()
    {
        await using var broker = await StartAsync(locked: true);

        using var response = await broker.SendAsync(HttpMethod.Get, "/health");

        // 200, because the process is doing what its operator asked; a probe that restarts an
        // unhealthy container would otherwise restart it into the same lock.
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("""{"status":"locked"}""", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task S82_control_unlocked_health_says_ok()
    {
        await using var broker = await StartAsync(locked: false);

        using var response = await broker.SendAsync(HttpMethod.Get, "/health");

        Assert.Equal("""{"status":"ok"}""", await response.Content.ReadAsStringAsync());
    }

    // ---- The setting ----------------------------------------------------------------------------

    [Theory]
    [InlineData("false")]
    [InlineData("")]
    [InlineData(null)]
    public async Task S82_control_false_empty_or_unset_is_unlocked(string? value)
    {
        await using var broker = await BrokerHostFixture.StartAsync(
            Rules, gitHub: _gitHub, settings: new Dictionary<string, string?>(StringComparer.Ordinal) { ["EMERGENCY_LOCK"] = value });

        using var response = await broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("yes")]
    [InlineData("1")]
    [InlineData("on")]
    [InlineData("locked")]
    public void S83_an_EMERGENCY_LOCK_that_is_not_true_or_false_is_a_failed_start_with_every_other_problem(string value)
    {
        // Refused rather than read as either answer: an operator who typed "yes" meant to lock, and a
        // broker that started open on it would be the one outcome they did not ask for. Reported with
        // the rest of the list (RESOURCE is missing here too), as every setting is.
        using var rules = new TempRuleFile(Rules);
        var settings = BrokerHostFixture.Settings(rules.Path);
        settings["EMERGENCY_LOCK"] = value;
        settings.Remove("RESOURCE");

        var services = new ServiceCollection();
        services.AddSingleton<ISecretSource>(new FixedSecretSource((BrokerHostFixture.KeySecretId, BrokerHostFixture.AppKeyPem)));

        var thrown = Assert.Throws<BrokerConfigurationException>(() =>
            BrokerHost.AddServices(services, new ConfigurationBuilder().AddInMemoryCollection(settings).Build()));

        Assert.Equal(["EMERGENCY_LOCK", "RESOURCE"], thrown.Problems.Select(p => p.Setting).Order(StringComparer.Ordinal));
        Assert.Contains("EMERGENCY_LOCK", thrown.Message, StringComparison.Ordinal);
    }
}
