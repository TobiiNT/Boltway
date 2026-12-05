using Boltway.Broker.Approvals;
using Boltway.Broker.GitHub;

namespace Boltway.Broker.Configuration;

/// <summary>What a broker needs to start: whose tokens it accepts, what it is called, and its rules.</summary>
public sealed class BrokerOptions
{
    /// <summary>
    /// The issuer identifier of the one authorization server whose access tokens the broker accepts
    /// (S-71). The expected <c>iss</c>, and the one entry in the broker's protected-resource metadata.
    /// </summary>
    public string? AuthorizationServer { get; set; }

    /// <summary>
    /// The broker's own resource identifier: the <c>aud</c> a token must carry to be accepted here,
    /// compared in full. An <c>https</c> URL, path included, with no query.
    /// </summary>
    /// <remarks>
    /// A token the same authorization server issued for any other resource is refused (S-71). That
    /// is what keeps a token a client holds for some other service from also opening the broker.
    /// </remarks>
    public string? Resource { get; set; }

    /// <summary>
    /// The path of the rule file. Required unless an <c>IBrokerRuleSource</c> is registered before
    /// <c>AddBoltwayBroker</c>. See <c>RuleFileLoader</c> for its shape.
    /// </summary>
    public string? RuleFile { get; set; }

    /// <summary>
    /// The emergency lock (S-82). <see langword="true"/> makes the broker refuse every call, the
    /// credential route and every MCP tool alike, as <c>423 broker_locked</c> with one sentence, until
    /// it is <see langword="false"/> again; <c>/health</c> still answers, as <c>{"status":"locked"}</c>.
    /// <see langword="false"/> unless set.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Read once, at startup, like the rule file.</b> Turning it on or off is a restart with the new
    /// value, the same step a rule change ends in (decision record section 4.2), so whoever can change
    /// the broker's rules can lock it, and nobody else can. An endpoint that switched it would be a
    /// way to unlock the broker held by whoever reaches that endpoint.
    /// </para>
    /// <para>
    /// <b>What it stops is what the broker answers, not what it already handed out.</b> A token minted
    /// before the lock lives at GitHub until it expires (an hour, GitHub's documentation, not
    /// measured); the lock does not revoke it.
    /// </para>
    /// <para>
    /// <b>Where it is checked, and why there.</b> At the two doors, before either reads a request:
    /// every route <c>MapBoltwayBroker</c> maps behind a token is in one group whose convention
    /// answers the lock, and every MCP tool call passes one filter that does. A pending approval
    /// (S-80) is something a client asks about and an approver answers through one of those doors, so
    /// the lock covers the approval pages, the collection route and <c>approval_status</c> with no code
    /// of its own: their routes are mapped in that group. <c>EmergencyLockTests</c> reads the routing table and the
    /// tool listing rather than a list of names, so a route or a tool the lock does not cover fails
    /// it the day it is added.
    /// </para>
    /// </remarks>
    public bool EmergencyLock { get; set; }

    /// <summary>
    /// The GitHub App the broker mints installation tokens as. Required: it is the one upstream this
    /// version mints for, and a broker that started without it would answer every allowed request
    /// with a failure. Its problems are reported as <c>GitHub.&lt;member&gt;</c>.
    /// </summary>
    public GitHubAppOptions GitHub { get; } = new();

    /// <summary>
    /// Approvals (S-80, S-81): off unless a member is set. Required when the rule file has an
    /// <c>approve</c> rule. Its problems are reported as <c>Approval.&lt;member&gt;</c>.
    /// </summary>
    public ApprovalOptions Approval { get; } = new();
}

/// <summary>One thing wrong with a broker's configuration.</summary>
/// <param name="Setting">
/// The <see cref="BrokerOptions"/> property it is about, or the name of a required seam that was not
/// registered (<c>ISecretSource</c>).
/// </param>
/// <param name="Problem">What is wrong, in a sentence.</param>
public sealed record BrokerConfigurationProblem(string Setting, string Problem)
{
    /// <inheritdoc />
    public override string ToString() => Setting + ": " + Problem;
}

/// <summary>
/// Every problem with a broker's configuration, in one exception (S-76, S-83).
/// </summary>
/// <remarks>
/// One exception carrying the whole list rather than one per restart. An operator who fixes a
/// missing issuer only to be told about the rule file on the next start, and about its third rule on
/// the start after that, is being made to discover a list the broker already had.
/// </remarks>
public sealed class BrokerConfigurationException : InvalidOperationException
{
    /// <summary>Report these problems.</summary>
    /// <param name="problems">Every problem found. Not empty.</param>
    public BrokerConfigurationException(IReadOnlyList<BrokerConfigurationProblem> problems)
        : base(Describe(problems))
    {
        Problems = problems;
    }

    /// <summary>Every problem found.</summary>
    public IReadOnlyList<BrokerConfigurationProblem> Problems { get; }

    private static string Describe(IReadOnlyList<BrokerConfigurationProblem> problems)
    {
        ArgumentNullException.ThrowIfNull(problems);

        return $"The credential broker is not configured correctly, and refuses to start rather than start "
            + $"with a hole in it. {problems.Count} problem(s):"
            + string.Concat(problems.Select(p => Environment.NewLine + "  - " + p));
    }
}
