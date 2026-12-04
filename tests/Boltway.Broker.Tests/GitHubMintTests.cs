using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boltway.Broker.Secrets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.Tests;

/// <summary>
/// <c>POST /v1/github/token</c> against a fake GitHub over real TLS: the request sent upstream
/// (S-73), the App's JWT, every refusal (S-72, S-83), the upstream failing closed and answering wider
/// (S-78), the mint line (S-79), and who the client is (S-71).
/// </summary>
public sealed class GitHubMintTests : IAsyncLifetime
{
    /// <summary>
    /// Rules for one client: an allow wider than any request below, so a body that carried the rule's
    /// allowance instead of the request would show; a deny; and an approve.
    /// </summary>
    private const string Rules = """
        { "rules": [
          { "id": "client-a-works", "client_id": "client-a", "effect": "allow",
            "repositories": ["service-a", "service-b"],
            "permissions": { "contents": "write", "pull_requests": "write" } },
          { "id": "client-a-not-c", "client_id": "client-a", "effect": "deny",
            "repositories": ["service-c"], "permissions": { "contents": "read" } },
          { "id": "client-a-admin-needs-a-person", "client_id": "client-a", "effect": "approve",
            "repositories": ["service-a"], "permissions": { "administration": "read" },
            "approvers": ["approver-1"] }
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

    private static async Task<JsonObject> Json(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync())!.AsObject();

    private IReadOnlyList<CapturedLog> MintLines =>
        [.. _broker.Logs.Events.Where(e => e.EventId.Id == 301 && e.EventId.Name == "BrokerMint")];

    // ---- S-73: the upstream request carries exactly the request --------------------------------

    [Fact]
    public async Task S73_the_body_sent_to_GitHub_is_exactly_the_request_and_not_the_rules_allowance()
    {
        using var response = await _broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var sent = Assert.Single(_gitHub.Requests);
        Assert.Equal(AskOne, sent.Body);
    }

    [Fact]
    public async Task S73_control_a_request_for_more_sends_more()
    {
        // The rule allows both repositories at write; asking for both sends both, so the narrow body
        // above was the request's doing rather than a fixed one.
        const string AskBoth = """{"repositories":["service-b","service-a"],"permissions":{"pull_requests":"write","contents":"read"}}""";

        using var response = await _broker.MintAsync(AskBoth);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(
            """{"repositories":["service-a","service-b"],"permissions":{"contents":"read","pull_requests":"write"}}""",
            Assert.Single(_gitHub.Requests).Body);
    }

    [Fact]
    public async Task S78_the_request_goes_to_the_installations_path_with_GitHubs_headers()
    {
        using var response = await _broker.MintAsync(AskOne);

        var sent = Assert.Single(_gitHub.Requests);
        Assert.Equal("POST", sent.Method);
        Assert.Equal($"/app/installations/{BrokerHostFixture.InstallationId}/access_tokens", sent.Path);
        Assert.Equal("application/vnd.github+json", sent.Headers["Accept"]);
        Assert.Equal("2022-11-28", sent.Headers["X-GitHub-Api-Version"]);
        Assert.Equal("Boltway.Broker", sent.Headers["User-Agent"]);
        Assert.StartsWith("application/json", sent.Headers["Content-Type"], StringComparison.Ordinal);
    }

    // ---- The App's JWT ---------------------------------------------------------------------------

    [Fact]
    public async Task The_JWT_is_RS256_signed_by_the_Apps_key_with_its_id_as_issuer_and_a_backdated_iat()
    {
        var before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        using var response = await _broker.MintAsync(AskOne);
        var after = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        var jwt = Assert.Single(_gitHub.Requests).Jwt;
        var verified = FakeGitHub.Verify(jwt, BrokerHostFixture.AppKey);

        Assert.True(verified.HasValue, "The JWT does not verify with the App key's public half.");
        var (header, payload) = verified.Value;

        Assert.Equal("RS256", header.GetProperty("alg").GetString());
        Assert.Equal("JWT", header.GetProperty("typ").GetString());
        Assert.Equal(BrokerHostFixture.AppId, payload.GetProperty("iss").GetString());

        // Sixty seconds back and five minutes forward, from whenever in the request "now" was.
        var iat = payload.GetProperty("iat").GetInt64();
        var exp = payload.GetProperty("exp").GetInt64();
        Assert.InRange(iat, before - 60, after - 60);
        Assert.InRange(exp, before + 300, after + 300);

        // Three claims and no more: nothing else about this host rides along.
        Assert.Equal(["exp", "iat", "iss"], payload.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task The_JWT_control_another_key_does_not_verify_it()
    {
        using var response = await _broker.MintAsync(AskOne);
        using var stranger = System.Security.Cryptography.RSA.Create(2048);

        Assert.Null(FakeGitHub.Verify(Assert.Single(_gitHub.Requests).Jwt, stranger));
    }

    // ---- The reply ------------------------------------------------------------------------------

    [Fact]
    public async Task An_allowed_request_answers_the_token_its_expiry_and_what_it_covers_and_is_not_cached()
    {
        using var response = await _broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);

        var body = await Json(response);
        Assert.Equal(FakeGitHub.TokenMarker, body["token"]!.GetValue<string>());
        Assert.Equal(FakeGitHub.ExpiresAt, body["expires_at"]!.GetValue<string>());
        Assert.Equal("""["service-a"]""", body["repositories"]!.ToJsonString());
        Assert.Equal("""{"contents":"read"}""", body["permissions"]!.ToJsonString());
        Assert.Equal(4, body.Count);
    }

    // ---- S-71: the client is the token's client_id ----------------------------------------------

    [Fact]
    public async Task S71_the_client_is_the_tokens_client_id()
    {
        // The same request, from a client no rule names: refused as that client, so the decision was
        // made on the claim and not on anything else in the token.
        using var response = await _broker.MintAsync(AskOne, BrokerHostFixture.Token(clientId: "client-b"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("no_rule_for_client", (await Json(response))["error"]!.GetValue<string>());
        Assert.Empty(_gitHub.Requests);

        var decision = Assert.Single(_broker.Logs.Decisions);
        Assert.Equal("client-b", decision.Property("ClientId"));
    }

    // ---- S-72, S-73, S-74, S-83: every refusal, and GitHub never asked ---------------------------

    [Theory]
    [InlineData("""{"repositories":["service-z"],"permissions":{"contents":"read"}}""", "not_covered_by_one_rule", null)]
    [InlineData("""{"repositories":["service-a"],"permissions":{"contents":"admin"}}""", "not_covered_by_one_rule", null)]
    [InlineData("""{"repositories":["service-c"],"permissions":{"contents":"read"}}""", "denied_by_rule", "client-a-not-c")]
    [InlineData("""{"repositories":[],"permissions":{"contents":"read"}}""", "empty_request", null)]
    [InlineData("""{"repositories":["service-a"],"permissions":{}}""", "empty_request", null)]
    public async Task S83_a_refused_request_answers_403_with_its_reason_and_rule_and_asks_GitHub_nothing(
        string json, string reason, string? ruleId)
    {
        using var response = await _broker.MintAsync(json);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);

        var body = await Json(response);
        Assert.Equal(reason, body["error"]!.GetValue<string>());
        Assert.False(string.IsNullOrEmpty(body["error_description"]!.GetValue<string>()));
        Assert.Equal(ruleId, body["rule_id"]?.GetValue<string>());
        Assert.DoesNotContain("token", body.Select(p => p.Key));

        Assert.Empty(_gitHub.Requests);
        Assert.Empty(MintLines);
    }

    [Fact]
    public async Task S80_an_approve_rule_holds_the_request_as_202_with_an_approval_id_and_nothing_is_minted()
    {
        using var response = await _broker.MintAsync("""{"repositories":["service-a"],"permissions":{"administration":"read"}}""");

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());

        var body = await Json(response);
        var id = body["approval_id"]!.GetValue<string>();
        Assert.Equal(22, id.Length);
        Assert.Equal("pending", body["status"]!.GetValue<string>());
        Assert.Equal(BrokerHostFixture.Resource + "/approve/" + id, body["approval_url"]!.GetValue<string>());
        Assert.Equal("client-a-admin-needs-a-person", body["rule_id"]!.GetValue<string>());
        Assert.NotNull(body["expires_at"]);
        Assert.Null(body["token"]);

        Assert.Empty(_gitHub.Requests);
        Assert.Empty(MintLines);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("""{"repositories":["service-a"]}""")]
    [InlineData("""{"permissions":{"contents":"read"}}""")]
    [InlineData("""{"repositories":"service-a","permissions":{"contents":"read"}}""")]
    [InlineData("""{"repositories":[1],"permissions":{"contents":"read"}}""")]
    [InlineData("""{"repositories":["service-a"],"permissions":{"contents":"Read"}}""")]
    [InlineData("""{"repositories":["service-a"],"permissions":{"contents":"read","contents":"write"}}""")]
    [InlineData("""{"repositories":["service-a"],"repositories":["service-b"],"permissions":{"contents":"read"}}""")]
    [InlineData("""{"repositories":["service-a"],"permissions":{"contents":"read"},"all":true}""")]
    public async Task A_body_that_is_not_a_request_is_400_and_asks_GitHub_nothing(string json)
    {
        using var response = await _broker.MintAsync(json);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", (await Json(response))["error"]!.GetValue<string>());
        Assert.Empty(_gitHub.Requests);
        Assert.Empty(_broker.Logs.Decisions);
    }

    [Fact]
    public async Task A_body_over_the_cap_is_413()
    {
        var huge = """{"repositories":[""" + string.Join(",", Enumerable.Repeat("\"service-a\"", 8000)) + """],"permissions":{"contents":"read"}}""";

        using var response = await _broker.MintAsync(huge);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Empty(_gitHub.Requests);
    }

    // ---- S-78: the upstream fails closed -------------------------------------------------------

    [Theory]
    [InlineData(422, "upstream_refused")]
    [InlineData(401, "upstream_refused")]
    [InlineData(200, "upstream_refused")]
    [InlineData(500, "upstream_refused")]
    public async Task S78_a_status_other_than_201_is_502_naming_the_status_and_never_the_body(int status, string reason)
    {
        const string Echo = "upstream-body-marker-5e1d03a9c7f4";
        _gitHub.Respond = _ => (status, $$"""{"message":"{{Echo}}","token":"{{FakeGitHub.TokenMarker}}"}""");

        using var response = await _broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);

        var text = await response.Content.ReadAsStringAsync();
        var body = JsonNode.Parse(text)!.AsObject();
        Assert.Equal(reason, body["error"]!.GetValue<string>());
        Assert.Contains(status.ToString(System.Globalization.CultureInfo.InvariantCulture), body["error_description"]!.GetValue<string>(), StringComparison.Ordinal);

        var everything = text + string.Join("\n", _broker.Logs.Events.Select(e => e.Everything()));
        Assert.DoesNotContain(Echo, everything, StringComparison.Ordinal);
        Assert.DoesNotContain(FakeGitHub.TokenMarker, everything, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("not json at all")]
    [InlineData("[]")]
    [InlineData("""{"expires_at":"2026-12-04T13:00:00Z","permissions":{},"repositories":[]}""")]
    [InlineData("""{"token":"","expires_at":"2026-12-04T13:00:00Z","permissions":{},"repositories":[]}""")]
    [InlineData("""{"token":"ghs_x","expires_at":"tomorrow","permissions":{},"repositories":[]}""")]
    public async Task S78_a_201_that_is_not_the_documented_shape_is_502(string answer)
    {
        _gitHub.Respond = _ => (201, answer);

        using var response = await _broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal("upstream_malformed", (await Json(response))["error"]!.GetValue<string>());
    }

    [Fact]
    public async Task S78_a_redirect_is_502_and_not_followed()
    {
        _gitHub.Respond = _ => (307, "{}");

        using var response = await _broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal("upstream_redirected", (await Json(response))["error"]!.GetValue<string>());
        Assert.Single(_gitHub.Requests);
    }

    [Fact]
    public async Task S78_an_answer_over_the_cap_is_502()
    {
        _gitHub.Respond = FakeGitHub.Altered(a => a["padding"] = new string('x', 2 * 1024 * 1024));

        using var response = await _broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal("upstream_too_large", (await Json(response))["error"]!.GetValue<string>());
    }

    // ---- S-73: an answer wider than the request is not handed out --------------------------------

    public static TheoryData<string, Action<JsonObject>> Widenings => new()
    {
        { "another repository", a => a["repositories"]!.AsArray().Add(new JsonObject { ["name"] = "service-b" }) },
        { "a higher level", a => a["permissions"]!["contents"] = "write" },
        { "another permission", a => a["permissions"]!["metadata"] = "read" },
        { "every repository", a => a["repository_selection"] = "all" },
        { "no repository list", a => a.Remove("repositories") },
        { "no permission list", a => a.Remove("permissions") },
        { "a level it cannot read", a => a["permissions"]!["contents"] = "maintain" },
        { "a repository without a name", a => a["repositories"]!.AsArray().Add(new JsonObject { ["id"] = 9 }) },
        { "a name in another case", a => a["repositories"]![0]!["name"] = "Service-A" },
    };

    [Theory]
    [MemberData(nameof(Widenings))]
    public async Task S73_an_answer_wider_than_the_request_is_refused_and_the_token_never_leaves(string how, Action<JsonObject> widen)
    {
        _gitHub.Respond = FakeGitHub.Altered(widen);

        using var response = await _broker.MintAsync(AskOne);

        Assert.True(response.StatusCode == HttpStatusCode.BadGateway, how);

        var text = await response.Content.ReadAsStringAsync();
        Assert.Equal("upstream_wider_than_requested", JsonNode.Parse(text)!["error"]!.GetValue<string>());

        var everything = text + string.Join("\n", _broker.Logs.Events.Select(e => e.Everything()));
        Assert.DoesNotContain(FakeGitHub.TokenMarker, everything, StringComparison.Ordinal);
    }

    [Fact]
    public async Task S73_control_a_narrower_answer_is_handed_out_as_GitHub_described_it()
    {
        const string AskTwo = """{"repositories":["service-a"],"permissions":{"contents":"write","pull_requests":"write"}}""";
        _gitHub.Respond = FakeGitHub.Altered(a =>
        {
            a["permissions"] = new JsonObject { ["contents"] = "read" };
        });

        using var response = await _broker.MintAsync(AskTwo);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("""{"contents":"read"}""", (await Json(response))["permissions"]!.ToJsonString());
    }

    // ---- The App's key -------------------------------------------------------------------------

    [Fact]
    public async Task S76_a_key_the_source_cannot_read_is_500_and_GitHub_is_not_asked()
    {
        await using var broker = await BrokerHostFixture.StartAsync(
            Rules,
            before: s => s.AddSingleton<ISecretSource>(new FixedSecretSource()),
            gitHub: _gitHub,
            approvals: true);

        using var response = await broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("secret_unavailable", (await Json(response))["error"]!.GetValue<string>());
        Assert.Empty(_gitHub.Requests);

        // The operator's lead, the source's own message naming the id, is in the log.
        var line = Assert.Single(broker.Logs.Events, e => e.EventId.Id == 301);
        Assert.Contains(BrokerHostFixture.KeySecretId, line.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task S76_a_secret_that_is_not_an_RSA_key_is_500_and_its_content_is_not_repeated()
    {
        const string NotAKey = "not-a-key-marker-71c3e08d5a2f";

        await using var broker = await BrokerHostFixture.StartAsync(
            Rules,
            before: s => s.AddSingleton<ISecretSource>(new FixedSecretSource((BrokerHostFixture.KeySecretId, NotAKey))),
            gitHub: _gitHub,
            approvals: true);

        using var response = await broker.MintAsync(AskOne);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);

        var text = await response.Content.ReadAsStringAsync();
        Assert.Equal("signing_key_invalid", JsonNode.Parse(text)!["error"]!.GetValue<string>());
        Assert.DoesNotContain(NotAKey, text + string.Join("\n", broker.Logs.Events.Select(e => e.Everything())), StringComparison.Ordinal);
        Assert.Empty(_gitHub.Requests);
    }

    // ---- S-79: one mint line per attempt, never the token ----------------------------------------

    [Fact]
    public async Task S79_a_mint_is_logged_with_client_rule_request_and_outcome()
    {
        using var response = await _broker.MintAsync(AskOne);

        var line = Assert.Single(MintLines);
        Assert.Equal(LogLevel.Information, line.Level);
        Assert.Equal("minted", line.Property("MintOutcome"));
        Assert.Equal("client-a", line.Property("ClientId"));
        Assert.Equal("client-a-works", line.Property("RuleId"));
        Assert.Equal("service-a", line.Property("Repositories"));
        Assert.Equal("contents:read", line.Property("Permissions"));
        Assert.DoesNotContain(FakeGitHub.TokenMarker, line.Everything(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task S79_a_failed_mint_is_logged_with_its_outcome()
    {
        _gitHub.Respond = _ => (422, "{}");

        using var response = await _broker.MintAsync(AskOne);

        var line = Assert.Single(MintLines);
        Assert.Equal(LogLevel.Error, line.Level);
        Assert.Equal("upstream_refused", line.Property("MintOutcome"));
        Assert.Equal("client-a-works", line.Property("RuleId"));
        Assert.Contains("422", line.Message, StringComparison.Ordinal);
    }
}
