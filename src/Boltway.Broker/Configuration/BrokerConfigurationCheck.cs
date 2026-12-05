using Boltway.Broker.Approvals;
using Boltway.Broker.GitHub;
using Boltway.Broker.Rules;
using Boltway.Broker.Secrets;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.Broker.Configuration;

/// <summary>
/// Every startup check on a broker's configuration and its required seams, collected rather than
/// thrown one at a time (S-76, S-83).
/// </summary>
/// <remarks>
/// <para>
/// <b>The issuer and resource checks repeat what <c>ProtectedResource.TryCreate</c> does</b>, and
/// that is deliberate: that type is internal to <c>Boltway.ResourceServer</c> and is built by a
/// singleton factory on first resolution, so its failure arrives alone and late. Made here, the two
/// failures join the rule file's in one list before anything is registered.
/// </para>
/// <para>
/// <b>This is the one type in the broker that calls <c>ResourceIdentifier.TryRegister</c>, and it
/// is named in <c>Only_a_resource_registry_mints_a_resource_identifier</c>'s allow-list for that.</b>
/// The argument is the resource server's own: a service naming the resource it <i>is</i>, from its
/// own configuration, is the opposite direction from an authorization server choosing which
/// audience a token it signs will carry. The identifier is discarded after the check, and the
/// broker holds no signing key to put it in a token with (S-71, held by
/// <c>BrokerRuleTests.The_broker_mints_no_token_of_this_servers_kind</c>).
/// </para>
/// </remarks>
internal static class BrokerConfigurationCheck
{
    /// <summary>Check the options and the seams, and read the rule file unless a rule source was registered.</summary>
    /// <param name="options">The configured options.</param>
    /// <param name="readRuleFile">Whether the rule file is the rule source.</param>
    /// <param name="secretSourceRegistered">Whether an <see cref="ISecretSource"/> was registered before the call.</param>
    /// <param name="rules">The loaded rules, when <paramref name="readRuleFile"/> and nothing is wrong.</param>
    /// <param name="gitHub">The checked GitHub App settings, when they have no problem.</param>
    /// <param name="approval">The checked approval settings, when approvals are configured and have no problem.</param>
    /// <returns>Every problem. Empty when the configuration is usable.</returns>
    internal static List<BrokerConfigurationProblem> Run(
        BrokerOptions options,
        bool readRuleFile,
        bool secretSourceRegistered,
        out RuleSet? rules,
        out GitHubAppSettings? gitHub,
        out ApprovalSettings? approval)
    {
        rules = null;
        approval = null;
        var problems = new List<BrokerConfigurationProblem>();

        if (!secretSourceRegistered)
        {
            // First in the list and independent of everything after it, so it is reported whatever
            // else is wrong: an operator who fixes the settings should not discover this on the next
            // start. ISecretSource's remarks say why there is no default to fall back on.
            problems.Add(new(
                nameof(ISecretSource),
                "no secret source is registered, and the broker has no default. Register an ISecretSource "
                + "before AddBoltwayBroker."));
        }

        if (!IssuerString.TryCreate(options.AuthorizationServer, out _, out var issuerError))
        {
            problems.Add(new(nameof(BrokerOptions.AuthorizationServer), issuerError ?? "not a usable issuer."));
        }

        if (!ResourceIdentifier.TryRegister(options.Resource, out var resource, out var resourceError))
        {
            problems.Add(new(nameof(BrokerOptions.Resource), resourceError ?? "not a usable resource identifier."));
        }
        else if (resource!.Canonical.Contains('?', StringComparison.Ordinal))
        {
            // ProtectedResource refuses this too, for its reason: the metadata document is routed by
            // path, so a query cannot tell two resources apart.
            problems.Add(new(
                nameof(BrokerOptions.Resource),
                "has a query component, which the protected-resource metadata cannot be routed by."));
        }

        problems.AddRange(options.GitHub.Check(out gitHub)
            .Select(p => new BrokerConfigurationProblem(nameof(BrokerOptions.GitHub) + "." + p.Member, p.Problem)));

        if (options.Approval.IsConfigured)
        {
            problems.AddRange(options.Approval.Check(options.AuthorizationServer, out approval)
                .Select(p => new BrokerConfigurationProblem(nameof(BrokerOptions.Approval) + "." + p.Member, p.Problem)));
        }

        if (!readRuleFile)
        {
            return problems;
        }

        if (string.IsNullOrEmpty(options.RuleFile))
        {
            problems.Add(new(
                nameof(BrokerOptions.RuleFile),
                "missing. Without rules the broker refuses everything, and a broker started that way is a "
                + "configuration mistake rather than a policy."));
            return problems;
        }

        var loaded = RuleFileLoader.Load(options.RuleFile);
        problems.AddRange(loaded.Problems.Select(p => new BrokerConfigurationProblem(nameof(BrokerOptions.RuleFile), p)));

        // An approve rule on a broker that cannot ask anybody would hold requests nobody can approve,
        // and answer every one of them as though somebody could (S-83).
        if (!options.Approval.IsConfigured && loaded.Rules?.Rules.FirstOrDefault(r => r.Effect is RuleEffect.Approve) is { } held)
        {
            problems.Add(new(
                nameof(BrokerOptions.RuleFile),
                $"rule '{held.Id}' is an approve rule, and approvals are not configured (Approval.PublicOrigin and "
                + "Approval.SignInClientId), so nobody could approve what it holds."));
        }

        if (problems.Count == 0)
        {
            rules = loaded.Rules;
        }

        return problems;
    }
}
