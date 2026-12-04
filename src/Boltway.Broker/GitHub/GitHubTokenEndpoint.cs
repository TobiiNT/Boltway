using System.Globalization;
using System.Text.Json;
using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using Boltway.ResourceServer.Bearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.GitHub;

/// <summary>
/// <c>POST /v1/github/token</c>: decide a request for the calling client, and mint exactly it when a
/// rule allows it. Decision record section 1; S-71, S-73, S-77, S-79, S-83.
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
/// id only where a rule decided. <c>400 invalid_request</c> for a body that is not that shape;
/// <c>403</c> with the matcher's code (<c>no_rule_for_client</c>, <c>not_covered_by_one_rule</c>,
/// <c>empty_request</c>, <c>denied_by_rule</c>, <c>denied_by_unless</c>); <c>403
/// approval_not_available</c> for a request a rule marks <c>approve</c>; <c>500</c> when the App's key
/// could not be read or used; <c>502</c> when GitHub failed or answered wider than asked; <c>503</c>
/// when this instance's own outbound budget is spent.
/// </para>
/// <para>
/// <b>Who the client is: the token's <c>client_id</c> claim, and no other.</b> That is the claim this
/// server's issuer writes on every access token, <c>JwtTokenMinter.MintAccessToken</c> in
/// <c>Boltway.OAuth.Tokens</c> (RFC 9068 section 2.2), and the claim this server's own admin and MCP
/// surfaces read. No fallback to <c>azp</c> or <c>sub</c>: a token without <c>client_id</c> is not one
/// this server issued for a client, and guessing which other claim names the client is how two parts
/// of one deployment come to disagree about who asked (S-71).
/// </para>
/// <para>
/// <b>An <c>approve</c> rule is refused, not answered <c>202</c>.</b> Approval (S-80) is not built, so
/// an approval id would name something nobody can act on: a promise with nothing behind it (N-06). The
/// refusal has its own code, so a client can tell "a person must sign this, and this broker cannot
/// ask one" from "no rule allows this".
/// </para>
/// <para>
/// <b>The token leaves in the body of the <c>200</c> and nowhere else (S-77).</b> Every reply carries
/// <c>Cache-Control: no-store</c>. The mint line in the log names the client, the rule, the requested
/// set, the outcome and GitHub's status, never the token, the JWT or GitHub's body.
/// </para>
/// </remarks>
internal static partial class GitHubTokenEndpoint
{
    /// <summary>The route.</summary>
    internal const string Path = "/v1/github/token";

    /// <summary>The largest request body read. A request is two short lists; this is many times one.</summary>
    internal const int MaxRequestBytes = 64 * 1024;

    /// <summary>The claim the client is read from. See the remarks.</summary>
    internal const string ClientIdClaim = "client_id";

    internal static async Task HandleAsync(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";

        var clientId = context.GetBearerToken()?.Principal.FindFirst(ClientIdClaim)?.Value;

        if (string.IsNullOrEmpty(clientId))
        {
            // Unreachable with a token this server issued, which always carries client_id. Refused
            // by name rather than assumed away: the bearer gate is replaceable.
            await RefuseAsync(context, StatusCodes.Status403Forbidden, "no_client_id",
                "The access token carries no client_id claim, so no rule can be matched to it.");
            return;
        }

        var (request, problem, status) = await ReadAsync(context);

        if (request is null)
        {
            await RefuseAsync(context, status, status == StatusCodes.Status413PayloadTooLarge ? "request_too_large" : "invalid_request", problem!);
            return;
        }

        var services = context.RequestServices;
        var decision = services.GetRequiredService<CredentialRequestAuthorizer>().Decide(clientId, request);

        switch (decision.Outcome)
        {
            case DecisionOutcome.Deny:
                await RefuseAsync(context, StatusCodes.Status403Forbidden, decision.ReasonCode, decision.Description, decision.RuleId);
                return;

            case DecisionOutcome.Approve:
                await RefuseAsync(
                    context,
                    StatusCodes.Status403Forbidden,
                    ApprovalNotAvailable,
                    $"Rule '{decision.RuleId}' requires a person to approve this request, and approval is not built in "
                    + "this version of the broker, so nothing was minted.",
                    decision.RuleId);
                return;
        }

        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(GitHubTokenEndpoint).FullName!);

        MintedInstallationToken minted;

        try
        {
            minted = await services.GetRequiredService<GitHubInstallationTokenMinter>().MintAsync(request, context.RequestAborted);
        }
        catch (MintFailedException e)
        {
            LogMint(logger, LogLevel.Error, Code(e.Failure), clientId, decision.RuleId, request, e.Message);

            var (failureStatus, description) = Reply(e);

            if (e.Failure is MintFailure.UpstreamRateLimited)
            {
                context.Response.Headers.RetryAfter = "30";
            }

            await RefuseAsync(context, failureStatus, Code(e.Failure), description, decision.RuleId);
            return;
        }

        LogMint(logger, LogLevel.Information, "minted", clientId, decision.RuleId, request, null, minted.ExpiresAt);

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

    /// <summary>The wire code for an <c>approve</c> decision while approval is not built.</summary>
    internal const string ApprovalNotAvailable = "approval_not_available";

    /// <summary>The wire code of a mint failure.</summary>
    internal static string Code(MintFailure failure) => failure switch
    {
        MintFailure.SecretUnavailable => "secret_unavailable",
        MintFailure.SigningKeyInvalid => "signing_key_invalid",
        MintFailure.UpstreamRefused => "upstream_refused",
        MintFailure.UpstreamRedirected => "upstream_redirected",
        MintFailure.UpstreamTooLarge => "upstream_too_large",
        MintFailure.UpstreamTimeout => "upstream_timeout",
        MintFailure.UpstreamUnreachable => "upstream_unreachable",
        MintFailure.UpstreamRateLimited => "upstream_rate_limited",
        MintFailure.UpstreamMalformed => "upstream_malformed",
        MintFailure.UpstreamWiderThanRequested => "upstream_wider_than_requested",
        _ => throw new ArgumentOutOfRangeException(nameof(failure), failure, "Not a mint failure."),
    };

    /// <summary>
    /// The status and the client's sentence. The operator's detail goes to the log; it reaches the
    /// client only where it says nothing about this host (a secret's id and directory, an address)
    /// that a client has no business learning.
    /// </summary>
    private static (int Status, string Description) Reply(MintFailedException e) => e.Failure switch
    {
        MintFailure.SecretUnavailable or MintFailure.SigningKeyInvalid => (StatusCodes.Status500InternalServerError,
            "The broker could not sign a request to GitHub with its App key, so nothing was minted. Its log names the cause."),
        MintFailure.UpstreamUnreachable => (StatusCodes.Status502BadGateway,
            "GitHub could not be reached, so nothing was minted. The broker's log names the cause."),
        MintFailure.UpstreamRateLimited => (StatusCodes.Status503ServiceUnavailable,
            "This broker instance has spent its outbound budget for GitHub. Try again later."),
        _ => (StatusCodes.Status502BadGateway, e.Message),
    };

    /// <summary>Read the body as a request, or say what is wrong with it by path, never by value.</summary>
    private static async Task<(CredentialRequest? Request, string? Problem, int Status)> ReadAsync(HttpContext context)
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
                return (null, $"The request body is over {MaxRequestBytes} bytes.", StatusCodes.Status413PayloadTooLarge);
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

            var names = new List<string>();
            var index = 0;

            foreach (var item in repositoryArray.EnumerateArray())
            {
                if (item.ValueKind is not JsonValueKind.String)
                {
                    return Bad($"repositories[{index}] is not a string.");
                }

                names.Add(item.GetString()!);
                index++;
            }

            var levels = new List<KeyValuePair<string, PermissionLevel>>();

            foreach (var property in permissionObject.EnumerateObject())
            {
                if (property.Value.ValueKind is not JsonValueKind.String
                    || !PermissionLevels.TryParse(property.Value.GetString(), out var level))
                {
                    return Bad($"permissions.{property.Name} is not read, write or admin.");
                }

                if (levels.Exists(l => string.Equals(l.Key, property.Name, StringComparison.Ordinal)))
                {
                    return Bad($"permissions.{property.Name} is named twice.");
                }

                levels.Add(new(property.Name, level));
            }

            // An empty list in either half is well-formed and reaches the matcher, which refuses it
            // by name (empty_request): never read as "everything" (S-73).
            return (new CredentialRequest(names, levels), null, StatusCodes.Status200OK);
        }

        static (CredentialRequest?, string?, int) Bad(string problem) => (null, problem, StatusCodes.Status400BadRequest);
    }

    private static async Task RefuseAsync(HttpContext context, int status, string code, string description, string? ruleId = null)
    {
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/json";

        await using var writer = new Utf8JsonWriter(context.Response.Body);
        writer.WriteStartObject();
        writer.WriteString("error", code);
        writer.WriteString("error_description", description);

        if (ruleId is not null)
        {
            writer.WriteString("rule_id", ruleId);
        }

        writer.WriteEndObject();
        await writer.FlushAsync(context.RequestAborted);
    }

    private static void LogMint(
        ILogger logger,
        LogLevel level,
        string outcome,
        string clientId,
        string? ruleId,
        CredentialRequest request,
        string? detail,
        DateTimeOffset? expiresAt = null)
    {
        if (logger.IsEnabled(level))
        {
            var repositories = request.RepositoriesForLog();
            var permissions = request.PermissionsForLog();
            var text = detail ?? "Expires " + expiresAt?.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture) + ".";

            Log.Mint(logger, level, outcome, clientId, ruleId ?? "-", repositories, permissions, text);
        }
    }

    /// <summary>The mint line: one per attempt a rule allowed, never carrying a credential (S-77, S-79).</summary>
    private static partial class Log
    {
        [LoggerMessage(
            EventId = 301,
            EventName = "BrokerMint",
            Message = "Broker mint {MintOutcome} for client {ClientId} by rule {RuleId}; requested repositories "
                + "{Repositories}, permissions {Permissions}. {Detail}")]
        internal static partial void Mint(
            ILogger logger,
            LogLevel level,
            string mintOutcome,
            string clientId,
            string ruleId,
            string repositories,
            string permissions,
            string detail);
    }
}
