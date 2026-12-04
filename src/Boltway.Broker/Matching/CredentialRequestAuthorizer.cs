using Boltway.Broker.Rules;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.Matching;

/// <summary>Where the broker's rules come from. Replaceable, registered with <c>TryAdd</c>.</summary>
/// <remarks>
/// The default holds the set <see cref="RuleFileLoader"/> read at startup. A replacement registered
/// before <c>AddBoltwayBroker</c> wins, and then no rule file is required or read. A replacement must
/// keep S-76: a source that cannot produce its rules throws, and never answers an empty set in their
/// place.
/// </remarks>
public interface IBrokerRuleSource
{
    /// <summary>The rules in force.</summary>
    RuleSet Rules { get; }
}

/// <summary>The default rule source: one set, loaded once at startup and never reread.</summary>
/// <remarks>
/// Not reread because a rule changes through the deployment's own review of its configuration
/// (decision record section 4.2), and a restart is the step that review ends in. A file watched for
/// changes would let whoever can write the file change the rules between two reviews.
/// </remarks>
/// <param name="rules">The loaded rules.</param>
public sealed class LoadedRuleSource(RuleSet rules) : IBrokerRuleSource
{
    /// <inheritdoc />
    public RuleSet Rules { get; } = rules ?? throw new ArgumentNullException(nameof(rules));
}

/// <summary>
/// Decides a request and writes the one attributed log line for it (S-79).
/// </summary>
/// <remarks>
/// <para>
/// <b>Not a seam, on purpose.</b> The matcher and the rule source are replaceable; this is the part
/// that must hold whatever replaces them. The log line is written here rather than in
/// <see cref="RuleMatcher"/>, so a deployment that replaces the matcher still gets one line per
/// decision naming the client, the outcome, the rule and the request, and cannot lose it by
/// forgetting.
/// </para>
/// <para>
/// The line carries the requested set and never anything else of the request's context: no token,
/// no header, no credential (S-77). The requested set is what the client sent, and naming it is the
/// point of the line.
/// </para>
/// </remarks>
public sealed partial class CredentialRequestAuthorizer
{
    private readonly IBrokerRuleSource _source;
    private readonly IBrokerRuleMatcher _matcher;
    private readonly ILogger<CredentialRequestAuthorizer> _logger;

    /// <summary>Create the authorizer.</summary>
    /// <param name="source">Where the rules come from.</param>
    /// <param name="matcher">What decides.</param>
    /// <param name="logger">Where the decision line goes.</param>
    public CredentialRequestAuthorizer(
        IBrokerRuleSource source,
        IBrokerRuleMatcher matcher,
        ILogger<CredentialRequestAuthorizer> logger)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        _matcher = matcher ?? throw new ArgumentNullException(nameof(matcher));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>Decide a request for a client, and log the decision once.</summary>
    /// <param name="clientId">The validated token's <c>client_id</c>.</param>
    /// <param name="request">What it asks for.</param>
    /// <returns>The decision.</returns>
    /// <exception cref="InvalidOperationException">
    /// The matcher returned a decision for another client or another request. That is a defect in a
    /// replaced matcher, and minting from it would hand over something nobody asked for.
    /// </exception>
    public BrokerDecision Decide(string clientId, CredentialRequest request)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(request);

        var decision = _matcher.Match(clientId, request, _source.Rules);

        // The default matcher cannot fail these; a replacement can, and the cost of trusting it is a
        // credential for a client or a set nobody asked for. Refused loudly rather than corrected,
        // because a matcher that got this wrong may have got the decision wrong too.
        if (!string.Equals(decision.ClientId, clientId, StringComparison.Ordinal) || !decision.Request.IsSameAs(request))
        {
            throw new InvalidOperationException(
                $"{_matcher.GetType().FullName} returned a decision for a different client or request than "
                + "the one asked. A decision carries exactly what was asked (S-73).");
        }

        // Information for a credential handed out, Warning for everything that was not: a refusal or
        // a request held for a person is the line an operator is looking for after something went
        // wrong, and the level is the cheapest filter they have.
        var level = decision.Outcome is DecisionOutcome.Allow ? LogLevel.Information : LogLevel.Warning;

        if (_logger.IsEnabled(level))
        {
            var repositories = request.RepositoriesForLog();
            var permissions = request.PermissionsForLog();

            Log.Decision(
                _logger,
                level,
                decision.ClientId,
                decision.Outcome,
                decision.ReasonCode,
                decision.RuleId ?? "(none)",
                decision.RuleEffect is { } effect ? RuleEffects.Name(effect) : "(none)",
                repositories,
                permissions);
        }

        return decision;
    }

    /// <summary>
    /// The decision line. Source-generated so its property names are fixed by the template rather than
    /// by whoever writes the next call, which is what a query over these lines depends on.
    /// </summary>
    private static partial class Log
    {
        [LoggerMessage(
            EventId = 300,
            EventName = "BrokerDecision",
            Message = "Broker decision {Outcome} ({ReasonCode}) for client {ClientId} by rule {RuleId} "
                + "({RuleEffect}); requested repositories {Repositories}, permissions {Permissions}.")]
        internal static partial void Decision(
            ILogger logger,
            LogLevel level,
            string clientId,
            DecisionOutcome outcome,
            string reasonCode,
            string ruleId,
            string ruleEffect,
            string repositories,
            string permissions);
    }
}
