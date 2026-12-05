using System.Globalization;
using Boltway.Broker.Approvals;
using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using Boltway.ResourceServer.Bearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.GitHub;

/// <summary>
/// A refusal, as the broker means it: a status, a stable code, one sentence, and the rule that decided
/// where one did. Each door writes it in its own shape and changes none of it (S-83, S-84).
/// </summary>
/// <param name="Status">The HTTP status the route answers. The MCP tool carries the code instead.</param>
/// <param name="Code">The stable wire code.</param>
/// <param name="Description">One sentence naming the boundary. Safe to log and to return (S-77).</param>
/// <param name="RuleId">The rule that decided, or <see langword="null"/> when none could.</param>
/// <param name="RetryAfterSeconds">When to try again, for the one refusal that has an answer to that.</param>
internal sealed record BrokerRefusal(int Status, string Code, string Description, string? RuleId = null, int? RetryAfterSeconds = null)
{
    /// <summary>A token with no <c>client_id</c> claim. See <see cref="GitHubTokenIssuer.ClientIdOf"/>.</summary>
    internal static BrokerRefusal NoClientId { get; } = new(
        StatusCodes.Status403Forbidden,
        "no_client_id",
        "The access token carries no client_id claim, so no rule can be matched to it.");

    /// <summary>A request that is not the shape the broker reads, said by path and never by value.</summary>
    internal static BrokerRefusal InvalidRequest(string problem) =>
        new(StatusCodes.Status400BadRequest, "invalid_request", problem);
}

/// <summary>What one request came to: a token, a request held for a person, or a refusal. Exactly one is set.</summary>
internal sealed class GitHubTokenOutcome
{
    private GitHubTokenOutcome(MintedInstallationToken? minted, PendingApproval? held, BrokerRefusal? refusal)
    {
        Minted = minted;
        Held = held;
        Refusal = refusal;
    }

    /// <summary>The token, when one was minted.</summary>
    internal MintedInstallationToken? Minted { get; }

    /// <summary>The request a rule held for a person, when it waits (S-80).</summary>
    internal PendingApproval? Held { get; }

    /// <summary>The refusal, when nothing was minted.</summary>
    internal BrokerRefusal? Refusal { get; }

    internal static GitHubTokenOutcome Of(MintedInstallationToken minted) => new(minted, null, null);

    internal static GitHubTokenOutcome Of(PendingApproval held) => new(null, held, null);

    internal static GitHubTokenOutcome Of(BrokerRefusal refusal) => new(null, null, refusal);
}

/// <summary>
/// The one path from a validated client and a request to a GitHub installation token or a named
/// refusal. <c>POST /v1/github/token</c> and the MCP tool <c>github_token</c> both call it (S-84).
/// </summary>
/// <remarks>
/// <para>
/// <b>Why it is one type rather than two handlers that agree.</b> The decision, the refusal for an
/// <c>approve</c> rule, the mint, the mapping of each mint failure to a code and the mint line in the
/// log are the parts of the broker a reviewer has to trust, and two copies of them would agree for
/// about a month. Each door keeps only what is about its wire: reading its arguments, and writing the
/// outcome in its own shape.
/// </para>
/// <para>
/// <b>An <c>approve</c> rule holds the request</b> (S-80): with approvals configured it is stored and
/// answered with an approval id, and minted here, exactly as stored, when the client that asked
/// collects it after a person signed it (<see cref="CollectAsync"/>). Without approvals configured it
/// is refused as <c>approval_not_available</c>: an approval id would name something nobody can act on
/// (N-06). A rule file with an <c>approve</c> rule does not start without approvals, so that refusal
/// is reached only through a replaced rule source.
/// </para>
/// <para>
/// <b>The token leaves in the outcome and nowhere else (S-77).</b> The mint line names the client, the
/// rule, the requested set, the outcome and GitHub's status, never the token, the JWT or GitHub's body.
/// </para>
/// </remarks>
internal sealed partial class GitHubTokenIssuer
{
    /// <summary>The claim the client is read from. See <see cref="ClientIdOf"/>.</summary>
    internal const string ClientIdClaim = "client_id";

    /// <summary>The wire code for an <c>approve</c> decision on a broker with approvals not configured.</summary>
    internal const string ApprovalNotAvailable = "approval_not_available";

    private readonly CredentialRequestAuthorizer _authorizer;
    private readonly GitHubInstallationTokenMinter _minter;
    private readonly ILogger<GitHubTokenIssuer> _logger;
    private readonly ApprovalService? _approvals;

    public GitHubTokenIssuer(
        CredentialRequestAuthorizer authorizer,
        GitHubInstallationTokenMinter minter,
        ILogger<GitHubTokenIssuer> logger,
        ApprovalService? approvals = null)
    {
        _authorizer = authorizer ?? throw new ArgumentNullException(nameof(authorizer));
        _minter = minter ?? throw new ArgumentNullException(nameof(minter));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _approvals = approvals;
    }

    /// <summary>
    /// Who the client is: the validated token's <c>client_id</c> claim, and no other. Both doors read
    /// it here.
    /// </summary>
    /// <remarks>
    /// That is the claim this server's issuer writes on every access token,
    /// <c>JwtTokenMinter.MintAccessToken</c> in <c>Boltway.OAuth.Tokens</c> (RFC 9068 section 2.2), and
    /// the claim this server's own admin and MCP surfaces read. No fallback to <c>azp</c> or
    /// <c>sub</c>: a token without <c>client_id</c> is not one this server issued for a client, and
    /// guessing which other claim names the client is how two parts of one deployment come to disagree
    /// about who asked (S-71). <see langword="null"/> is answered with
    /// <see cref="BrokerRefusal.NoClientId"/>; unreachable with a token this server issued, and refused
    /// by name rather than assumed away because the bearer gate is replaceable.
    /// </remarks>
    /// <param name="context">The request.</param>
    /// <returns>The client id, or <see langword="null"/> when the token carries none.</returns>
    internal static string? ClientIdOf(HttpContext? context)
    {
        var clientId = context?.GetBearerToken()?.Principal.FindFirst(ClientIdClaim)?.Value;
        return string.IsNullOrEmpty(clientId) ? null : clientId;
    }

    /// <summary>
    /// Build a request from what a door read, checking what both doors must check alike: every
    /// repository a string, every level exactly <c>read</c>, <c>write</c> or <c>admin</c>, no
    /// permission named twice. An empty half is well-formed here and refused by the matcher by name
    /// (<c>empty_request</c>), never read as "everything" (S-73).
    /// </summary>
    /// <param name="repositories">The repository names, <see langword="null"/> where an entry was not a string.</param>
    /// <param name="permissions">Permission name to level name, <see langword="null"/> where a level was not a string.</param>
    /// <param name="request">The request, when it is one.</param>
    /// <returns><see langword="null"/>, or the refusal naming what is wrong by path and never by value.</returns>
    internal static BrokerRefusal? TryRead(
        IReadOnlyList<string?> repositories,
        IReadOnlyList<KeyValuePair<string, string?>> permissions,
        out CredentialRequest? request)
    {
        request = null;

        for (var i = 0; i < repositories.Count; i++)
        {
            if (repositories[i] is null)
            {
                return BrokerRefusal.InvalidRequest($"repositories[{i}] is not a string.");
            }
        }

        var levels = new List<KeyValuePair<string, PermissionLevel>>();

        foreach (var (name, value) in permissions)
        {
            if (!PermissionLevels.TryParse(value, out var level))
            {
                return BrokerRefusal.InvalidRequest($"permissions.{name} is not read, write or admin.");
            }

            if (levels.Exists(l => string.Equals(l.Key, name, StringComparison.Ordinal)))
            {
                return BrokerRefusal.InvalidRequest($"permissions.{name} is named twice.");
            }

            levels.Add(new(name, level));
        }

        request = new CredentialRequest(repositories!, levels);
        return null;
    }

    /// <summary>Decide a request for a client, and mint exactly it when a rule allows it.</summary>
    /// <param name="clientId">The validated token's <c>client_id</c>, from <see cref="ClientIdOf"/>.</param>
    /// <param name="request">Exactly what was asked.</param>
    /// <param name="cancellationToken">The request's cancellation.</param>
    /// <returns>The token, or the refusal naming its boundary.</returns>
    internal async Task<GitHubTokenOutcome> IssueAsync(string clientId, CredentialRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(request);

        var decision = _authorizer.Decide(clientId, request);

        switch (decision.Outcome)
        {
            case DecisionOutcome.Deny:
                return GitHubTokenOutcome.Of(new BrokerRefusal(
                    StatusCodes.Status403Forbidden, decision.ReasonCode, decision.Description, decision.RuleId));

            case DecisionOutcome.Approve when _approvals is null:
                return GitHubTokenOutcome.Of(new BrokerRefusal(
                    StatusCodes.Status403Forbidden,
                    ApprovalNotAvailable,
                    $"Rule '{decision.RuleId}' requires a person to approve this request, and approvals are not configured "
                    + "on this broker, so nothing was minted.",
                    decision.RuleId));

            case DecisionOutcome.Approve:
                var (held, refusal) = await _approvals.HoldAsync(decision, cancellationToken).ConfigureAwait(false);
                return held is not null ? GitHubTokenOutcome.Of(held) : GitHubTokenOutcome.Of(refusal!);
        }

        return await MintAsync(clientId, decision.RuleId, request, approvalId: null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Collect an approved request: mint exactly what was stored, once, for the client that asked
    /// (S-80). A request still waiting answers its approval; anything else is a refusal naming why.
    /// </summary>
    /// <param name="clientId">The validated token's <c>client_id</c>.</param>
    /// <param name="approvalId">The approval id the client was given.</param>
    /// <param name="cancellationToken">The request's cancellation.</param>
    /// <returns>The token, the request still waiting, or the refusal.</returns>
    /// <remarks>
    /// <para>
    /// Minted here rather than when the person signed, so a request nobody collects is never minted at
    /// all, and the token exists only in the one response that carries it (S-77). A mint that fails
    /// leaves the request approved, and the client may try again until it expires.
    /// </para>
    /// <para>
    /// <b>"Fails" includes a mint that never returns.</b> The claim is released in a <c>finally</c>, so a
    /// client that hangs up mid-mint, or a secret source or signer that throws something other than a
    /// mint failure, leaves the request approved too. Released only after a mint, the claim outlived
    /// any of those: every retry was <c>409 collection_in_progress</c> until the request expired, and
    /// the person had to approve again. Only a token in hand makes the request collected.
    /// </para>
    /// <para>
    /// <b>What is minted is the request as it was held</b>: its rule and approvers were read when it was
    /// held, and the rule source is not asked again here, so a rule changed after that, or a replaced
    /// <see cref="IBrokerRuleSource"/> answering differently, does not reach a held request. It expires
    /// within its lifetime.
    /// </para>
    /// </remarks>
    internal async Task<GitHubTokenOutcome> CollectAsync(string clientId, string approvalId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(approvalId);

        if (_approvals is null)
        {
            return GitHubTokenOutcome.Of(new BrokerRefusal(
                StatusCodes.Status404NotFound, "approval_unknown", "Approvals are not configured on this broker, so no approval has this id."));
        }

        var (claimed, waiting, refusal) = await _approvals.ClaimAsync(clientId, approvalId, cancellationToken).ConfigureAwait(false);

        if (waiting is not null)
        {
            return GitHubTokenOutcome.Of(waiting);
        }

        if (claimed is null)
        {
            return GitHubTokenOutcome.Of(refusal!);
        }

        var minted = false;

        try
        {
            var outcome = await MintAsync(clientId, claimed.RuleId, claimed.Request, claimed.Id, cancellationToken).ConfigureAwait(false);
            minted = outcome.Minted is not null;
            return outcome;
        }
        finally
        {
            // Without the request's token, which is already cancelled when a hang-up is why this runs.
            await _approvals.FinishAsync(claimed, minted).ConfigureAwait(false);
        }
    }

    /// <summary>Mint exactly <paramref name="request"/>, and write the mint line.</summary>
    private async Task<GitHubTokenOutcome> MintAsync(
        string clientId, string? ruleId, CredentialRequest request, string? approvalId, CancellationToken cancellationToken)
    {
        MintedInstallationToken minted;

        try
        {
            minted = await _minter.MintAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (MintFailedException e)
        {
            LogMint(LogLevel.Error, Code(e.Failure), clientId, ruleId, approvalId, request, e.Message);

            var (status, description) = Reply(e);

            return GitHubTokenOutcome.Of(new BrokerRefusal(
                status,
                Code(e.Failure),
                description,
                ruleId,
                e.Failure is MintFailure.UpstreamRateLimited ? 30 : null));
        }

        LogMint(LogLevel.Information, "minted", clientId, ruleId, approvalId, request, null, minted.ExpiresAt);

        return GitHubTokenOutcome.Of(minted);
    }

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

    private void LogMint(
        LogLevel level,
        string outcome,
        string clientId,
        string? ruleId,
        string? approvalId,
        CredentialRequest request,
        string? detail,
        DateTimeOffset? expiresAt = null)
    {
        if (_logger.IsEnabled(level))
        {
            var repositories = request.RepositoriesForLog();
            var permissions = request.PermissionsForLog();
            var text = detail ?? "Expires " + expiresAt?.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture) + ".";

            Log.Mint(_logger, level, outcome, clientId, ruleId ?? "-", approvalId ?? "-", repositories, permissions, text);
        }
    }

    /// <summary>The mint line: one per attempt a rule allowed, never carrying a credential (S-77, S-79).</summary>
    private static partial class Log
    {
        [LoggerMessage(
            EventId = 301,
            EventName = "BrokerMint",
            Message = "Broker mint {MintOutcome} for client {ClientId} by rule {RuleId}, approval {ApprovalId}; requested "
                + "repositories {Repositories}, permissions {Permissions}. {Detail}")]
        internal static partial void Mint(
            ILogger logger,
            LogLevel level,
            string mintOutcome,
            string clientId,
            string ruleId,
            string approvalId,
            string repositories,
            string permissions,
            string detail);
    }
}
