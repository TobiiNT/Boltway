using System.ComponentModel;
using System.Globalization;
using System.Text.Json.Serialization;
using Boltway.Broker.Approvals;
using Boltway.Broker.GitHub;
using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using Boltway.Mcp;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Boltway.Broker.Mcp;

/// <summary>
/// The broker's MCP tools: <c>github_token</c>, the same request as <c>POST /v1/github/token</c>
/// through the same <see cref="GitHubTokenIssuer"/>, and <c>list_rules</c>, the calling client's
/// rules. S-84.
/// </summary>
/// <remarks>
/// <para>
/// <b>Behind the same gate as the route.</b> The endpoint is mapped with <c>RequireBearer</c> under a
/// host whose every path but two already needs a valid token, so a call reaches these methods only
/// with an access token for the broker's own resource from its one authorization server (S-71). The
/// client is read from that token by <see cref="GitHubTokenIssuer.ClientIdOf"/>, the one place the
/// route reads it too.
/// </para>
/// <para>
/// <b><c>approval_status</c> is listed only where approvals are configured (N-06)</b>, from
/// <see cref="ApprovalTools"/>: on a broker that cannot hold a request there is no approval id a client
/// could hold, and a tool that answered "unknown" for every id would advertise a capability with
/// nothing behind it. A request an <c>approve</c> rule holds is a tool error from <c>github_token</c>
/// with the code <c>approval_required</c> and the approval id in its text: the result's shape stays the
/// route's <c>200</c>, and the model is told plainly that it has no token yet.
/// </para>
/// <para>
/// <b>A refusal is a tool error carrying the route's code and sentence</b>, through
/// <see cref="ConnectorToolException"/>: that is the one exception type whose message the SDK puts on
/// the wire, so the model reads which rule refused rather than "an error occurred". The HTTP status has
/// no place on this wire; the code says the same thing.
/// </para>
/// </remarks>
/// <param name="services">The request's services.</param>
[McpServerToolType]
internal sealed class BrokerTools(IServiceProvider services)
{
    /// <summary>The protocol name of the mint tool.</summary>
    internal const string GitHubToken = "github_token";

    /// <summary>The protocol name of the rule listing.</summary>
    internal const string ListRules = "list_rules";

    /// <summary>Mint a GitHub installation token for exactly this request, if a rule allows it.</summary>
    /// <param name="repositories">The repositories asked for.</param>
    /// <param name="permissions">Permission name to level.</param>
    /// <param name="context">The call, read for its argument names.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The token, its expiry, and exactly what it covers.</returns>
    [McpServerTool(Name = GitHubToken, ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true, UseStructuredContent = true)]
    [Description("Get a short-lived GitHub App installation token narrowed to exactly the repositories and "
        + "permissions asked for, if one rule the broker's operator wrote for this client allows all of them. "
        + "Ask for the least you need: the token covers what you ask for, never the rule's whole allowance. "
        + "Returns the token, when it expires, and the repositories and permissions it covers. Use the token "
        + "as a bearer for GitHub's API or as the password for git over HTTPS, and do not write it anywhere. "
        + "A refusal names its reason code and, where a rule decided, the rule's id: no_rule_for_client, "
        + "not_covered_by_one_rule, empty_request, denied_by_rule, denied_by_unless, approval_required (the rule "
        + "needs a person's approval: the error carries an approval_id; a named person signs it with a passkey "
        + "on the broker's page, and approval_status then returns the token, once), approval_not_available "
        + "(the rule needs a person's approval and this broker has approvals off), invalid_request, or a "
        + "failure reaching GitHub, or broker_locked (the operator has locked the broker; nothing is answered "
        + "until they unlock it, so retrying does not help). Call list_rules to see what this client may ask for.")]
    public async Task<GitHubTokenView> GitHubTokenAsync(
        [Description("Repository names, without the owner: [\"service-a\"]. Exact strings; no wildcard.")] string[] repositories,
        [Description("Permission name to level, each level exactly read, write or admin: {\"contents\": \"read\", "
            + "\"pull_requests\": \"write\"}. Names are GitHub's App permission names.")] Dictionary<string, string> permissions,
        RequestContext<CallToolRequestParams> context,
        CancellationToken cancellationToken = default)
    {
        var clientId = Client();

        // Refused rather than ignored, as on the route: an argument this broker does not read is one
        // the caller believed would narrow something.
        if (context.Params?.Arguments?.Keys.FirstOrDefault(k => k is not "repositories" and not "permissions") is { } extra)
        {
            throw Refuse(BrokerRefusal.InvalidRequest(
                $"The call has an argument other than 'repositories' and 'permissions': '{extra}'."));
        }

        if (GitHubTokenIssuer.TryRead(
            repositories ?? [],
            [.. (permissions ?? []).Select(p => KeyValuePair.Create(p.Key, (string?)p.Value))],
            out var request) is { } invalid)
        {
            throw Refuse(invalid);
        }

        var outcome = await services.GetRequiredService<GitHubTokenIssuer>()
            .IssueAsync(clientId, request!, cancellationToken).ConfigureAwait(false);

        if (outcome.Refusal is { } refusal)
        {
            throw Refuse(refusal);
        }

        if (outcome.Held is { } held)
        {
            throw ApprovalTools.Required(services, held);
        }

        return View(outcome.Minted!);
    }

    /// <summary>A minted token as the tools return it: the route's <c>200</c> body.</summary>
    internal static GitHubTokenView View(MintedInstallationToken minted) =>
        new(
            minted.Token,
            minted.ExpiresAt.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
            [.. minted.Repositories],
            minted.Permissions.ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal));

    /// <summary>The rules that name the calling client.</summary>
    /// <returns>The client and its rules, by id.</returns>
    [McpServerTool(Name = ListRules, ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("List the broker's rules that name the calling client, which is the client_id in this "
        + "connection's access token. Each rule has an id, an effect (allow: github_token answers; approve: "
        + "a person the rule names must approve each request with a passkey before approval_status returns its "
        + "token; deny: refused), the repositories and the highest level per permission it names, and an optional "
        + "'unless' that refuses part of it. A github_token request is answered only when one allow rule "
        + "covers all of it and no deny, unless or approve rule touches it. An empty list means no rule "
        + "names this client and every request from it is refused. Holds no secret and no token.")]
    public RuleListView ListClientRules()
    {
        var clientId = Client();
        var rules = services.GetRequiredService<IBrokerRuleSource>().Rules.Rules;

        return new RuleListView(
            clientId,
            [.. rules
                .Where(r => string.Equals(r.ClientId, clientId, StringComparison.Ordinal))
                .OrderBy(r => r.Id, StringComparer.Ordinal)
                .Select(RuleView.Of)]);
    }

    private string Client() =>
        GitHubTokenIssuer.ClientIdOf(services.GetRequiredService<IHttpContextAccessor>().HttpContext)
        ?? throw Refuse(BrokerRefusal.NoClientId);

    /// <summary>
    /// The route's refusal, as a tool error: its code, its sentence, and the rule that decided. The
    /// emergency lock's filter refuses through here too.
    /// </summary>
    internal static ConnectorToolException Refuse(BrokerRefusal refusal)
    {
        var reason = refusal.Description;

        if (refusal.RuleId is not null)
        {
            reason += $" rule_id: {refusal.RuleId}.";
        }

        if (refusal.RetryAfterSeconds is { } seconds)
        {
            reason += $" Retry after {seconds.ToString(CultureInfo.InvariantCulture)} seconds.";
        }

        return new ConnectorToolException(reason, refusal.Code);
    }
}

/// <summary>A minted token, as <c>github_token</c> returns it: the route's <c>200</c> body, field for field.</summary>
/// <param name="Token">The installation token.</param>
/// <param name="ExpiresAt">When it expires, UTC, as GitHub said.</param>
/// <param name="Repositories">The repositories it covers, as GitHub described it.</param>
/// <param name="Permissions">Permission name to level, as GitHub described it.</param>
internal sealed record GitHubTokenView(
    [property: JsonPropertyName("token")] string Token,
    [property: JsonPropertyName("expires_at")] string ExpiresAt,
    [property: JsonPropertyName("repositories")] IReadOnlyList<string> Repositories,
    [property: JsonPropertyName("permissions")] IReadOnlyDictionary<string, string> Permissions)
{
    /// <summary>
    /// Everything but the token. A record's generated <c>ToString</c> prints every property, and
    /// <c>MintedInstallationToken</c> has none for the same reason: nothing that formats an object it
    /// was handed may find the value (S-77).
    /// </summary>
    public override string ToString() =>
        $"GitHubTokenView {{ Token = [redacted], ExpiresAt = {ExpiresAt}, Repositories = [{string.Join(", ", Repositories)}] }}";
}

/// <summary>The calling client's rules.</summary>
/// <param name="ClientId">The client they were selected for: the token's <c>client_id</c>.</param>
/// <param name="Rules">Its rules, ordered by id.</param>
internal sealed record RuleListView(
    [property: JsonPropertyName("client_id")] string ClientId,
    [property: JsonPropertyName("rules")] IReadOnlyList<RuleView> Rules);

/// <summary>One rule, as the rule file says it.</summary>
/// <param name="Id">The rule's id.</param>
/// <param name="Effect"><c>allow</c>, <c>approve</c> or <c>deny</c>.</param>
/// <param name="Repositories">The repositories it names.</param>
/// <param name="Permissions">Permission name to the level it names.</param>
/// <param name="Unless">Its <c>unless</c>, or <see langword="null"/>.</param>
internal sealed record RuleView(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("effect")] string Effect,
    [property: JsonPropertyName("repositories")] IReadOnlyList<string> Repositories,
    [property: JsonPropertyName("permissions")] IReadOnlyDictionary<string, string> Permissions,
    [property: JsonPropertyName("unless")] UnlessView? Unless)
{
    internal static RuleView Of(BrokerRule rule) => new(
        rule.Id,
        RuleEffects.Name(rule.Effect),
        [.. rule.Repositories],
        Levels(rule.Permissions),
        rule.Unless is { } unless
            ? new UnlessView(unless.Repositories is { } r ? [.. r] : null, unless.Permissions is { } p ? Levels(p) : null)
            : null);

    private static Dictionary<string, string> Levels(IEnumerable<KeyValuePair<string, PermissionLevel>> permissions) =>
        permissions.ToDictionary(p => p.Key, p => PermissionLevels.Name(p.Value), StringComparer.Ordinal);
}

/// <summary>A rule's <c>unless</c>. A <see langword="null"/> member means what the rule file's omission means.</summary>
/// <param name="Repositories">The repositories it is about, or <see langword="null"/> for the rule's own.</param>
/// <param name="Permissions">The permissions it is about and the lowest level it refuses, or <see langword="null"/> for any.</param>
internal sealed record UnlessView(
    [property: JsonPropertyName("repositories")] IReadOnlyList<string>? Repositories,
    [property: JsonPropertyName("permissions")] IReadOnlyDictionary<string, string>? Permissions);
