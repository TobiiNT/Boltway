using System.Collections.Immutable;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.Approvals;

/// <summary>What an approver is told when a request waits for them.</summary>
/// <param name="ApprovalId">The approval id.</param>
/// <param name="ApprovalUrl">The page the approver signs on.</param>
/// <param name="ClientId">The client that asked.</param>
/// <param name="RuleId">The rule that held it.</param>
/// <param name="Approvers">Who may approve it, by subject.</param>
/// <param name="Repositories">The repositories asked for.</param>
/// <param name="Permissions">Permission name to level, as asked.</param>
/// <param name="ExpiresAt">When it stops being approvable.</param>
public sealed record ApprovalNotice(
    string ApprovalId,
    string ApprovalUrl,
    string ClientId,
    string RuleId,
    ImmutableSortedSet<string> Approvers,
    ImmutableSortedSet<string> Repositories,
    ImmutableSortedDictionary<string, string> Permissions,
    DateTimeOffset ExpiresAt);

/// <summary>
/// Tells an approver that a request waits (S-80). Replaceable, registered with <c>TryAdd</c>; the
/// default writes one log line.
/// </summary>
/// <remarks>
/// <para>
/// <b>A notification is not evidence of anything, and this seam has no way back in (S-81).</b> Its one
/// method returns nothing a caller could read as an answer: no result, no callback, no id. A
/// deployment that sends a ticket, a chat message or a mail through it gets a way to tell a person,
/// and no way for that person, or for a process answering as them, to approve by replying. The only
/// approval is a passkey signature on the broker's own page. <c>ApprovalTests</c> holds the shape.
/// </para>
/// <para>
/// <b>Best effort.</b> A notifier that throws is logged and the request is still held and answered
/// <c>202</c>: the approval id and the page's address are in that answer, and a client that relays
/// them is a second way the person hears of it.
/// </para>
/// </remarks>
public interface IApprovalNotifier
{
    /// <summary>Tell the approvers. Nothing is read back.</summary>
    Task NotifyAsync(ApprovalNotice notice, CancellationToken cancellationToken);
}

/// <summary>The default notifier: one log line naming the approval, its page, its client and its rule.</summary>
public sealed partial class LoggingApprovalNotifier : IApprovalNotifier
{
    private readonly ILogger<LoggingApprovalNotifier> _logger;

    /// <summary>Create the notifier.</summary>
    /// <param name="logger">Where the line goes.</param>
    public LoggingApprovalNotifier(ILogger<LoggingApprovalNotifier> logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public Task NotifyAsync(ApprovalNotice notice, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(notice);

        var approvers = string.Join(",", notice.Approvers);
        Log.Waiting(_logger, notice.ApprovalId, notice.ClientId, notice.RuleId, approvers, notice.ApprovalUrl);
        return Task.CompletedTask;
    }

    private static partial class Log
    {
        [LoggerMessage(
            EventId = 305,
            EventName = "BrokerApprovalWaiting",
            Level = LogLevel.Information,
            Message = "Approval {ApprovalId} for client {ClientId} by rule {RuleId} waits for one of {Approvers} at {ApprovalUrl}.")]
        internal static partial void Waiting(ILogger logger, string approvalId, string clientId, string ruleId, string approvers, string approvalUrl);
    }
}
