using System.Globalization;
using System.Text.Json;
using Boltway.Broker.Approvals;
using Boltway.Broker.Matching;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.Broker.GitHub;

/// <summary>
/// <c>POST /v1/github/token</c>: the HTTP door to <see cref="GitHubTokenIssuer"/>. Decision record
/// section 1; S-71, S-73, S-77, S-79, S-83, S-84.
/// </summary>
/// <remarks>
/// <para>The request, and the reply when a token was minted:</para>
/// <code>
/// {"repositories": ["service-a"], "permissions": {"contents": "read"}}
///
/// 200 {"token": "...", "expires_at": "2026-12-04T13:00:00Z",
///      "repositories": ["service-a"], "permissions": {"contents": "read"}}
/// </code>
/// <para>
/// Every refusal is <c>{"error": code, "error_description": sentence, "rule_id": id}</c>, the rule
/// id only where a rule decided, with the status <see cref="BrokerRefusal.Status"/> carries:
/// <c>400 invalid_request</c> for a body that is not that shape; <c>403</c> with the matcher's code
/// (<c>no_rule_for_client</c>, <c>not_covered_by_one_rule</c>, <c>empty_request</c>,
/// <c>denied_by_rule</c>, <c>denied_by_unless</c>); for a request a rule marks <c>approve</c>,
/// <c>202 {"approval_id", "status": "pending", "approval_url", "expires_at", "rule_id"}</c>, collected
/// at <c>POST /v1/approvals/{id}/token</c> once a person signed it (S-80), or <c>403
/// approval_not_available</c> on a broker with approvals not configured; <c>500</c> when the App's key could not be read or used; <c>502</c> when
/// GitHub failed or answered wider than asked; <c>503</c> when this instance's own outbound budget is
/// spent. While the emergency lock is on, <c>423 broker_locked</c> answers instead of all of these,
/// before this class runs (<c>BrokerLock.Gate</c>, S-82).
/// </para>
/// <para>
/// <b>What is here is the wire and nothing else.</b> Who the client is, the decision, the mint, the
/// failure codes and the mint line are <see cref="GitHubTokenIssuer"/>'s, shared with the MCP tool
/// <c>github_token</c> so the two doors cannot come to disagree (S-84). This class reads the body and
/// writes the outcome, with <c>Cache-Control: no-store</c> on every reply.
/// </para>
/// </remarks>
internal static class GitHubTokenEndpoint
{
    /// <summary>The route.</summary>
    internal const string Path = "/v1/github/token";

    /// <summary>The largest request body read. A request is two short lists; this is many times one.</summary>
    internal const int MaxRequestBytes = 64 * 1024;

    internal static async Task HandleAsync(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";

        var clientId = GitHubTokenIssuer.ClientIdOf(context);

        if (clientId is null)
        {
            await RefuseAsync(context, BrokerRefusal.NoClientId);
            return;
        }

        var (request, refusal) = await ReadAsync(context);

        if (request is null)
        {
            await RefuseAsync(context, refusal!);
            return;
        }

        var outcome = await context.RequestServices.GetRequiredService<GitHubTokenIssuer>()
            .IssueAsync(clientId, request, context.RequestAborted);

        await WriteAsync(context, outcome);
    }

    /// <summary>
    /// Write an outcome: the token, the <c>202</c> of a request held for a person, or the refusal. The
    /// collection route writes through here too, so a token collected after an approval has exactly
    /// the shape of one minted at once.
    /// </summary>
    internal static async Task WriteAsync(HttpContext context, GitHubTokenOutcome outcome)
    {
        if (outcome.Refusal is { } refused)
        {
            if (refused.RetryAfterSeconds is { } seconds)
            {
                context.Response.Headers.RetryAfter = seconds.ToString(CultureInfo.InvariantCulture);
            }

            await RefuseAsync(context, refused);
            return;
        }

        if (outcome.Held is { } held)
        {
            await ApprovalEndpoints.WriteHeldAsync(context, held);
            return;
        }

        var minted = outcome.Minted!;

        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = "application/json";

        await using var writer = new Utf8JsonWriter(context.Response.Body);
        writer.WriteStartObject();
        writer.WriteString("token", minted.Token);
        writer.WriteString("expires_at", minted.ExpiresAt.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture));
        writer.WriteStartArray("repositories");

        foreach (var repository in minted.Repositories)
        {
            writer.WriteStringValue(repository);
        }

        writer.WriteEndArray();
        writer.WriteStartObject("permissions");

        foreach (var (name, level) in minted.Permissions)
        {
            writer.WriteString(name, level);
        }

        writer.WriteEndObject();
        writer.WriteEndObject();
        await writer.FlushAsync(context.RequestAborted);
    }

    /// <summary>Read the body as a request, or say what is wrong with it by path, never by value.</summary>
    private static async Task<(CredentialRequest? Request, BrokerRefusal? Refusal)> ReadAsync(HttpContext context)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[8 * 1024];

        while (true)
        {
            var read = await context.Request.Body.ReadAsync(chunk, context.RequestAborted);

            if (read == 0)
            {
                break;
            }

            if (buffer.Length + read > MaxRequestBytes)
            {
                return (null, new BrokerRefusal(
                    StatusCodes.Status413PayloadTooLarge, "request_too_large", $"The request body is over {MaxRequestBytes} bytes."));
            }

            buffer.Write(chunk, 0, read);
        }

        JsonDocument document;

        try
        {
            document = JsonDocument.Parse(buffer.ToArray(), new JsonDocumentOptions { MaxDepth = 4 });
        }
        catch (JsonException)
        {
            return Bad("The request body is not JSON.");
        }

        using (document)
        {
            var root = document.RootElement;

            if (root.ValueKind is not JsonValueKind.Object)
            {
                return Bad("The request body is not a JSON object.");
            }

            JsonElement? repositories = null;
            JsonElement? permissions = null;

            foreach (var member in root.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "repositories" when repositories is null:
                        repositories = member.Value;
                        break;
                    case "permissions" when permissions is null:
                        permissions = member.Value;
                        break;
                    case "repositories" or "permissions":
                        return Bad($"'{member.Name}' is named twice.");
                    default:
                        // Refused rather than ignored, as in the rule file: a member this broker does
                        // not read is a member the client believed would narrow something.
                        return Bad("The request has a member other than 'repositories' and 'permissions'.");
                }
            }

            if (repositories is not { ValueKind: JsonValueKind.Array } repositoryArray)
            {
                return Bad("'repositories' must be an array of repository names.");
            }

            if (permissions is not { ValueKind: JsonValueKind.Object } permissionObject)
            {
                return Bad("'permissions' must be an object of permission name to read, write or admin.");
            }

            // The JSON shape is this door's; what the values must be is the issuer's, shared with the
            // MCP tool (S-84). The shapes differ at the edges: the SDK reads `permissions` into a
            // dictionary, so a name given twice is the last one there and refused here, and a missing
            // object is an empty request there and invalid_request here. Either way a request can only
            // come out narrower or refused, never wider.
            string?[] names = [.. repositoryArray.EnumerateArray().Select(i => i.ValueKind is JsonValueKind.String ? i.GetString() : null)];
            KeyValuePair<string, string?>[] levels = [.. permissionObject.EnumerateObject().Select(p =>
                KeyValuePair.Create(p.Name, p.Value.ValueKind is JsonValueKind.String ? p.Value.GetString() : null))];

            var refusal = GitHubTokenIssuer.TryRead(names, levels, out var request);
            return (request, refusal);
        }

        static (CredentialRequest?, BrokerRefusal?) Bad(string problem) => (null, BrokerRefusal.InvalidRequest(problem));
    }

    /// <summary>Write a refusal in the route's shape. The emergency lock writes its refusal here too, so the two cannot differ.</summary>
    internal static async Task RefuseAsync(HttpContext context, BrokerRefusal refusal)
    {
        context.Response.StatusCode = refusal.Status;
        context.Response.ContentType = "application/json";

        await using var writer = new Utf8JsonWriter(context.Response.Body);
        writer.WriteStartObject();
        writer.WriteString("error", refusal.Code);
        writer.WriteString("error_description", refusal.Description);

        if (refusal.RuleId is not null)
        {
            writer.WriteString("rule_id", refusal.RuleId);
        }

        writer.WriteEndObject();
        await writer.FlushAsync(context.RequestAborted);
    }
}
