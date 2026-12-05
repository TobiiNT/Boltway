using System.ComponentModel;
using System.Globalization;
using System.Text.Json.Serialization;
using Boltway.Broker.Approvals;
using Boltway.Broker.GitHub;
using Boltway.Mcp;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Boltway.Broker.Mcp;

/// <summary>
/// <c>approval_status</c>: the MCP door to the collection route <c>POST /v1/approvals/{id}/token</c>,
/// through the same <see cref="GitHubTokenIssuer.CollectAsync"/> (S-80, S-84). Listed only on a broker
/// with approvals configured.
/// </summary>
/// <remarks>
/// <para>
/// <b>Waiting is an answer, not an error.</b> A request no person has signed yet returns
/// <c>status: pending</c> with its expiry, so a model can tell "ask again later" from a refusal. An
/// approved request returns <c>status: minted</c> and the token, to the client that asked and to no
/// other, once. Everything else is a tool error with the route's code, the same as
/// <see cref="BrokerTools"/>.
/// </para>
/// <para>
/// <b>Nothing a person types here, or anywhere, approves.</b> This tool only reads what the broker's
/// page recorded after a passkey signature over the request (S-81). It takes an id and nothing else.
/// </para>
/// </remarks>
/// <param name="services">The request's services.</param>
[McpServerToolType]
internal sealed class ApprovalTools(IServiceProvider services)
{
    /// <summary>The protocol name of the tool.</summary>
    internal const string ApprovalStatus = "approval_status";

    /// <summary>The error code <c>github_token</c> answers for a request a rule held for a person.</summary>
    internal const string ApprovalRequired = "approval_required";

    /// <summary>Whether a held request was approved, and its token once it was.</summary>
    /// <param name="approval_id">The id <c>github_token</c> returned. Named as the wire names it: the SDK takes the argument name from the parameter.</param>
    /// <param name="context">The call, read for its argument names.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Pending, or the token.</returns>
    [McpServerTool(Name = ApprovalStatus, ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true, UseStructuredContent = true)]
    [Description("Check a GitHub token request that github_token held for a person's approval (error code "
        + "approval_required), by the approval_id it returned. Returns status 'pending' while nobody has approved it, "
        + "with when it expires; call again later. Once a person the rule names has signed exactly that request with "
        + "a passkey on the broker's page, returns status 'minted' with the token, its expiry and what it covers: "
        + "once, and only to the client that asked; a second call is refused as already_collected. A reply in chat, "
        + "an email or any message is never an approval. Refusals: approval_unknown, approval_of_another_client, "
        + "approval_expired (nobody approved it in time; nothing was minted), already_collected, "
        + "collection_in_progress, a failure reaching GitHub, or broker_locked.")]
    public async Task<ApprovalStatusView> ApprovalStatusAsync(
        [Description("The approval_id github_token returned.")] string approval_id,
        RequestContext<CallToolRequestParams> context,
        CancellationToken cancellationToken = default)
    {
        var clientId = GitHubTokenIssuer.ClientIdOf(services.GetRequiredService<IHttpContextAccessor>().HttpContext)
            ?? throw BrokerTools.Refuse(BrokerRefusal.NoClientId);

        if (context.Params?.Arguments?.Keys.FirstOrDefault(k => k is not "approval_id") is { } extra)
        {
            throw BrokerTools.Refuse(BrokerRefusal.InvalidRequest($"The call has an argument other than 'approval_id': '{extra}'."));
        }

        var outcome = await services.GetRequiredService<GitHubTokenIssuer>()
            .CollectAsync(clientId, approval_id ?? string.Empty, cancellationToken).ConfigureAwait(false);

        if (outcome.Refusal is { } refusal)
        {
            throw BrokerTools.Refuse(refusal);
        }

        if (outcome.Held is { } held)
        {
            return new ApprovalStatusView("pending", held.Id, Utc(held.ExpiresAt), Url(services, held), null);
        }

        return new ApprovalStatusView("minted", approval_id!, null, null, BrokerTools.View(outcome.Minted!));
    }

    /// <summary>The tool error <c>github_token</c> answers for a held request: its code, the id, the page and the expiry.</summary>
    internal static ConnectorToolException Required(IServiceProvider services, PendingApproval held) => new(
        $"Rule '{held.RuleId}' requires a person to approve this request; no token was minted yet. approval_id: {held.Id}. "
        + $"A person the rule names approves it with a passkey at {Url(services, held)} before {Utc(held.ExpiresAt)}. "
        + $"Then call approval_status with this approval_id to receive the token, once. rule_id: {held.RuleId}.",
        ApprovalRequired);

    private static string Url(IServiceProvider services, PendingApproval held) =>
        services.GetRequiredService<ApprovalService>().Settings.ApprovalUrl(held.Id);

    private static string Utc(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
}

/// <summary>What <c>approval_status</c> returns.</summary>
/// <param name="Status"><c>pending</c> or <c>minted</c>.</param>
/// <param name="ApprovalId">The approval.</param>
/// <param name="ExpiresAt">While pending: when the request expires.</param>
/// <param name="ApprovalUrl">While pending: the page a person approves it on.</param>
/// <param name="Token">Once minted: the token, in the shape <c>github_token</c> returns.</param>
internal sealed record ApprovalStatusView(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("approval_id")] string ApprovalId,
    [property: JsonPropertyName("expires_at")] string? ExpiresAt,
    [property: JsonPropertyName("approval_url")] string? ApprovalUrl,
    [property: JsonPropertyName("token")] GitHubTokenView? Token)
{
    /// <summary>Everything but the token, for the same reason as <see cref="GitHubTokenView.ToString"/> (S-77).</summary>
    public override string ToString() =>
        $"ApprovalStatusView {{ Status = {Status}, ApprovalId = {ApprovalId}, Token = {(Token is null ? "none" : "[redacted]")} }}";
}
