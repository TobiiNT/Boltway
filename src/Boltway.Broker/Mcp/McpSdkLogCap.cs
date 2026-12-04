using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Boltway.Broker.Mcp;

/// <summary>
/// Keeps the MCP SDK's log categories out of <see cref="LogLevel.Trace"/>, whatever the deployment's
/// logging configuration asks for, and changes nothing else about them (S-77).
/// </summary>
/// <remarks>
/// <para>
/// <b>Why.</b> At <see cref="LogLevel.Trace"/> the SDK logs every JSON-RPC message it sends and
/// receives, whole (<c>LogSendingMessageSensitive</c>, <c>LogTransportSendingMessageSensitive</c> and
/// their siblings in <c>ModelContextProtocol.Core</c> 2.2.0, gated on nothing but the level). The
/// message <c>github_token</c> sends is the minted token. Measured 2026-12-04:
/// <c>BrokerMcpTests.S77_no_log_line_at_any_level_carries_the_minted_token_or_the_callers_token</c>
/// found the token in a <c>ModelContextProtocol.Server.McpServer</c> trace line before this existed.
/// Whoever turns on trace logging to debug a connection would otherwise collect every token the
/// broker hands out.
/// </para>
/// <para>
/// <b>Why a post-configuration rather than one filter rule.</b> Logging picks one rule per provider and
/// category, preferring a rule naming the provider over one that does not, and a longer category over
/// a shorter one. A single <c>AddFilter("ModelContextProtocol", Debug)</c> loses to a configuration
/// line such as <c>Logging:Console:LogLevel:Default = Trace</c> (it names a provider) or
/// <c>Logging:LogLevel:ModelContextProtocol.Server = Trace</c> (a longer category). So this runs after
/// every other configuration of the options: it raises any rule already under the SDK's prefix to at
/// least Debug, and adds a rule for the prefix for every provider any rule names and for none, each at
/// the level that provider already applied to the prefix, raised to Debug only when it was under it.
/// It is a cap and never a floor: a deployment logging Warning and up keeps seeing the SDK at Warning
/// and up, which a rule at Debug would have undone, since a rule for the prefix is more specific than
/// one for no category (measured 2026-12-04 by
/// <c>S77_the_cap_never_makes_the_SDK_log_more_than_the_configuration_asked_for</c>, red against the
/// first version of this class). What it cannot reach is a logging
/// provider that ignores <see cref="LoggerFilterOptions"/> altogether; none of the framework's does.
/// </para>
/// <para>
/// Debug and above stay as the SDK writes them: what is logged there is the shape of a request and
/// the refusals the tools raise, which carry a code and a sentence written to be safe to return.
/// </para>
/// </remarks>
internal sealed class McpSdkLogCap() : LogCategoryCap(Prefix, LogLevel.Debug)
{
    /// <summary>The prefix every category of the SDK's starts with.</summary>
    internal const string Prefix = "ModelContextProtocol";
}

/// <summary>
/// Keeps ASP.NET Core's request lines (<c>Request starting</c>, <c>Request finished</c>) out of the
/// log, whatever the deployment's logging configuration asks for, on a broker with approvals on (S-77).
/// </summary>
/// <remarks>
/// <para>
/// <b>Why.</b> Those lines carry the request's query string, and the authorization server returns an
/// approver to <c>/sign-in/callback?code=...&amp;state=...</c>: the authorization code and the state,
/// in a log line at Information, the level a deployment logs at by default. Measured 2026-12-04:
/// <c>ApprovalTests.S77_no_token_challenge_signature_cookie_or_code_reaches_a_log_line</c> found the
/// code in a <c>Microsoft.AspNetCore.Hosting.Diagnostics</c> line before this existed. The code is
/// single-use and bound to a PKCE verifier that never leaves the process, so it is worth little by
/// the time anyone reads the log; it is still a credential, and the rule is that none reaches a log.
/// </para>
/// <para>
/// <b>What it costs.</b> The broker writes no per-request access line at Information. Every decision,
/// mint, approval, sign-in and lock refusal still has its own line (events 300 to 306, and 309), which name
/// what an access line would and nothing a caller supplied. The authorization server offers
/// <c>query</c> as its only response mode, so moving the code into a POST body is not available.
/// </para>
/// </remarks>
internal sealed class HostingRequestLogCap() : LogCategoryCap(Prefix, LogLevel.Warning)
{
    /// <summary>The framework's request-line category.</summary>
    internal const string Prefix = "Microsoft.AspNetCore.Hosting.Diagnostics";
}

/// <summary>
/// The mechanism both caps share: every rule for a category prefix raised to at least a floor, and a
/// rule added for each provider at what it already applied, raised only when under the floor.
/// <see cref="McpSdkLogCap"/> carries the reasoning.
/// </summary>
/// <param name="category">The category prefix.</param>
/// <param name="floor">The lowest level the prefix may log at.</param>
internal abstract class LogCategoryCap(string category, LogLevel floor) : IPostConfigureOptions<LoggerFilterOptions>
{
    /// <summary>The prefix capped.</summary>
    internal string Category { get; } = category;

    /// <summary>The lowest level it may log at in this host.</summary>
    internal LogLevel Floor { get; } = floor;

    /// <inheritdoc />
    public void PostConfigure(string? name, LoggerFilterOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var rules = options.Rules;

        // What each provider would have done with the SDK's prefix before this ran, read before any
        // rule is changed or added.
        var providers = rules.Select(r => r.ProviderName).Append(null).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var inherited = providers.Select(p => (Provider: p, Rule: Applying(rules, p, Category))).ToList();

        for (var i = 0; i < rules.Count; i++)
        {
            var rule = rules[i];

            if (rule.CategoryName is { } category
                && category.StartsWith(Category, StringComparison.OrdinalIgnoreCase)
                && (rule.LogLevel is null || rule.LogLevel < Floor))
            {
                rules[i] = new LoggerFilterRule(rule.ProviderName, category, Floor, rule.Filter);
            }
        }

        // One rule per provider for the prefix, at what that provider already logged it at, raised to
        // the floor only when it was under it. A rule for the prefix is more specific than any rule a
        // deployment wrote for no category, so it decides from here on: carrying the inherited level
        // and filter is what keeps it a cap rather than a floor, which would show a deployment that
        // logs Warning and up the SDK's Debug lines.
        foreach (var (provider, rule) in inherited)
        {
            if (rule is not null
                && string.Equals(rule.CategoryName, Category, StringComparison.OrdinalIgnoreCase)
                && string.Equals(rule.ProviderName, provider, StringComparison.OrdinalIgnoreCase))
            {
                // Already a rule of exactly this provider and prefix, raised by the loop above.
                continue;
            }

            var level = rule is null ? options.MinLevel : rule.LogLevel ?? LogLevel.Trace;
            rules.Add(new LoggerFilterRule(provider, Category, level < Floor ? Floor : level, rule?.Filter));
        }
    }

    /// <summary>
    /// The rule logging would apply to <paramref name="target"/> for <paramref name="provider"/>: one naming
    /// that provider before one naming none, then the longest category that is a prefix of it, the last
    /// of equals. A category with a <c>*</c> is read as the part before it, which can only make the
    /// inherited rule a broader one, and so the inherited level the same or lower; never lower than the
    /// floor.
    /// </summary>
    private static LoggerFilterRule? Applying(IList<LoggerFilterRule> rules, string? provider, string target)
    {
        LoggerFilterRule? best = null;
        var bestScore = (-1, -1);

        foreach (var rule in rules)
        {
            var providerScore = rule.ProviderName is null ? 0
                : provider is not null && string.Equals(rule.ProviderName, provider, StringComparison.OrdinalIgnoreCase) ? 1
                : -1;
            if (providerScore < 0)
            {
                continue;
            }

            var category = rule.CategoryName;
            var star = category?.IndexOf('*', StringComparison.Ordinal) ?? -1;
            if (star >= 0)
            {
                category = category![..star];
            }

            if (category is not null && !target.StartsWith(category, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var score = (providerScore, category?.Length ?? 0);
            if (score.CompareTo(bestScore) >= 0)
            {
                best = rule;
                bestScore = score;
            }
        }

        return best;
    }
}
