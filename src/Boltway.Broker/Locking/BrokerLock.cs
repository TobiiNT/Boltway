using System.Text.RegularExpressions;
using Boltway.Broker.Configuration;
using Boltway.Broker.GitHub;
using Boltway.Broker.Mcp;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Boltway.Broker.Locking;

/// <summary>
/// The emergency lock (S-82): while <see cref="BrokerOptions.EmergencyLock"/> is on, every call is
/// refused as <c>broker_locked</c>, and each refusal is one log line naming the client and the call.
/// </summary>
/// <remarks>
/// <para>
/// <b>Two gates, one answer.</b> <see cref="Gate"/> is a convention on the group of routes
/// <c>MapBoltwayBroker</c> maps behind a token, and <see cref="Filter"/> is a call-tool filter on the
/// MCP server. Both run after the bearer gate, so a caller with no valid token still gets the
/// <c>401</c> it would get from an open broker, and both run before the call reads its arguments, so
/// a locked broker answers a malformed request the same as a good one: it has no opinion of either.
/// The route writes the refusal with <c>423</c>; a tool cannot, because the transport has sent its
/// status line before a tool filter runs, so the tool carries the code the way every other refusal
/// there does (S-84).
/// </para>
/// <para>
/// <b>At the doors rather than in <see cref="GitHubTokenIssuer"/></b>, although that is the one path
/// that mints. <c>list_rules</c> does not go through it, and neither do the approval pages and
/// <c>approval_status</c> (S-80, S-81); a lock in the issuer alone would leave them answering. A gate on
/// the group and a filter on every tool cover what is added later without anyone remembering to.
/// </para>
/// </remarks>
internal sealed partial class BrokerLock
{
    /// <summary>The wire code.</summary>
    internal const string Code = "broker_locked";

    /// <summary>
    /// The refusal. The same sentence for every call and every client, because the reason is the same:
    /// it says nothing about a rule, a request or the operator's reason, none of which the lock reads.
    /// </summary>
    internal static BrokerRefusal Refusal { get; } = new(
        StatusCodes.Status423Locked,
        Code,
        "The broker's emergency lock is on, so it runs no credential request and no tool and mints nothing until its operator turns the lock off.");

    private readonly ILogger<BrokerLock> _logger;

    public BrokerLock(bool locked, ILogger<BrokerLock> logger)
    {
        IsLocked = locked;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>Whether the lock is on.</summary>
    internal bool IsLocked { get; }

    /// <summary>The refusal and its log line while the lock is on; <see langword="null"/> otherwise.</summary>
    /// <param name="call">What was called: a route pattern or a tool name, never anything the caller wrote freely.</param>
    /// <param name="clientId">The token's <c>client_id</c>, or <see langword="null"/> when it carries none.</param>
    internal BrokerRefusal? Refuse(string call, string? clientId)
    {
        if (!IsLocked)
        {
            return null;
        }

        Log.Locked(_logger, call, clientId ?? "(none)");
        return Refusal;
    }

    /// <summary>
    /// The route convention: wraps an endpoint's handler so that, while the lock is on, it answers the
    /// refusal instead, with <c>Cache-Control: no-store</c> as every answer of the route has.
    /// </summary>
    /// <param name="builder">The endpoint being built.</param>
    internal static void Gate(EndpointBuilder builder)
    {
        var next = builder.RequestDelegate
            ?? throw new InvalidOperationException($"Endpoint '{builder.DisplayName}' has no handler for the emergency lock to wrap.");

        builder.RequestDelegate = async context =>
        {
            var refusal = context.RequestServices.GetRequiredService<BrokerLock>()
                .Refuse(CallOf(context), GitHubTokenIssuer.ClientIdOf(context));

            if (refusal is null)
            {
                await next(context);
                return;
            }

            context.Response.Headers.CacheControl = "no-store";
            await GitHubTokenEndpoint.RefuseAsync(context, refusal);
        };
    }

    /// <summary>
    /// The matched route's methods and pattern, read off the endpoint rather than the request: they
    /// were fixed when the route was mapped, so the log line carries nothing a caller typed. Read at
    /// request time rather than in <see cref="Gate"/>, because a group's conventions run before the
    /// route's own, which is where its method is added, so it may not be on the builder yet there.
    /// </summary>
    private static string CallOf(HttpContext context) => context.GetEndpoint() is RouteEndpoint route
        ? string.Join(',', route.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods ?? []) + " " + route.RoutePattern.RawText
        : "(unrouted)";

    /// <summary>The call-tool filter: every tool, those listed now and any added later, is refused while the lock is on.</summary>
    /// <param name="next">The rest of the pipeline.</param>
    /// <returns>The pipeline with the lock in front.</returns>
    internal static McpRequestHandler<CallToolRequestParams, CallToolResult> Filter(
        McpRequestHandler<CallToolRequestParams, CallToolResult> next) => async (context, cancellationToken) =>
        {
            var services = context.Services
                ?? throw new InvalidOperationException("No service provider on this MCP request, so the emergency lock cannot be read.");

            var refusal = services.GetRequiredService<BrokerLock>().Refuse(
                "tool " + ToolName(context.Params?.Name),
                GitHubTokenIssuer.ClientIdOf(services.GetRequiredService<IHttpContextAccessor>().HttpContext));

            if (refusal is not null)
            {
                // Returned rather than thrown. Thrown from a tool, the SDK puts the exception's message
                // on the wire as it is; thrown from a filter, it prefixes "An error occurred invoking"
                // (measured 2026-12-04, ModelContextProtocol 2.2.0), and the code would no longer start
                // the text the way every other refusal of these tools does.
                return new CallToolResult
                {
                    IsError = true,
                    Content = [new TextContentBlock { Text = BrokerTools.Refuse(refusal).Message }],
                };
            }

            return await next(context, cancellationToken).ConfigureAwait(false);
        };

    /// <summary>
    /// The tool's name for the log line, when it is one a tool could have: the MCP specification's
    /// characters and length. Anything else is what a caller typed into a call that matches nothing,
    /// and a line break in it would forge a second log line.
    /// </summary>
    private static string ToolName(string? name) =>
        name is not null && ToolNameShape().IsMatch(name) ? name : "(not a tool name)";

    // \A and \z rather than ^ and $: $ also matches before a final line break, the one character
    // this exists to keep out.
    [GeneratedRegex(@"\A[A-Za-z0-9_.-]{1,128}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ToolNameShape();

    /// <summary>The lock's line: one per refused call, so an operator sees who is still calling a locked broker.</summary>
    private static partial class Log
    {
        [LoggerMessage(
            EventId = 302,
            EventName = "BrokerLocked",
            Level = LogLevel.Warning,
            Message = "Broker locked: refused {Call} for client {ClientId}; the emergency lock is on (broker_locked).")]
        internal static partial void Locked(ILogger logger, string call, string clientId);
    }
}
