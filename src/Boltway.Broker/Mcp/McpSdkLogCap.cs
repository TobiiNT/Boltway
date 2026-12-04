using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Boltway.Broker.Mcp;

/// <summary>
/// Keeps the MCP SDK's log categories at <see cref="LogLevel.Debug"/> and above, whatever the
/// deployment's logging configuration asks for (S-77).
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
/// every other configuration of the options: it adds the cap for every provider any rule names, and
/// raises any rule already under the SDK's prefix to at least Debug. What it cannot reach is a logging
/// provider that ignores <see cref="LoggerFilterOptions"/> altogether; none of the framework's does.
/// </para>
/// <para>
/// Debug and above stay as the SDK writes them: what is logged there is the shape of a request and
/// the refusals the tools raise, which carry a code and a sentence written to be safe to return.
/// </para>
/// </remarks>
internal sealed class McpSdkLogCap : IPostConfigureOptions<LoggerFilterOptions>
{
    /// <summary>The prefix every category of the SDK's starts with.</summary>
    internal const string Category = "ModelContextProtocol";

    /// <summary>The lowest level the SDK may log at in this host.</summary>
    internal const LogLevel Floor = LogLevel.Debug;

    /// <inheritdoc />
    public void PostConfigure(string? name, LoggerFilterOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var rules = options.Rules;

        for (var i = 0; i < rules.Count; i++)
        {
            var rule = rules[i];

            if (rule.CategoryName is { } category
                && category.StartsWith(Category, StringComparison.Ordinal)
                && (rule.LogLevel is null || rule.LogLevel < Floor))
            {
                rules[i] = new LoggerFilterRule(rule.ProviderName, category, Floor, rule.Filter);
            }
        }

        foreach (var provider in rules.Select(r => r.ProviderName).Distinct(StringComparer.Ordinal).ToList())
        {
            rules.Add(new LoggerFilterRule(provider, Category, Floor, filter: null));
        }

        // The rule for no provider in particular, which the loop adds only when some rule already has
        // none: with no rules at all, it is the one that applies.
        if (!rules.Any(r => r.ProviderName is null && string.Equals(r.CategoryName, Category, StringComparison.Ordinal)))
        {
            rules.Add(new LoggerFilterRule(null, Category, Floor, filter: null));
        }
    }
}
