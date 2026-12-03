namespace Boltway.AuthorizationServer.Configuration;

/// <summary>
/// The roles an account provisioned through one upstream receives when the upstream asserts one
/// claim value.
/// </summary>
/// <remarks>
/// <para>
/// <b>The case this exists for</b> is a deployment federating to an upstream that also runs its
/// own organisation's directory: everyone in the organisation's tenant should start with the
/// organisation's role, and everyone else with the deployment's defaults. Google's <c>hd</c> claim
/// is the usual example - it names the Workspace domain that manages the account, which is a
/// different statement from an <c>email</c> that ends in that domain. Anybody can create a
/// personal Google account on an address they can receive mail at, and its token then carries a
/// verified <c>email</c> in the domain and no <c>hd</c> at all. Matching on the address would hand
/// the organisation's role to anybody who ever held a mailbox there. Which claims a provider
/// asserts, and what each one proves, is the provider's documentation to settle; this type
/// compares one string and knows nothing about what it means.
/// </para>
/// <para>
/// <b>At provisioning only.</b> A rule runs once, when a first sign-in creates the account, and
/// never again. An account whose roles somebody later narrowed is not widened back at its next
/// sign-in, and an upstream that changes its assertion later changes nothing here. That makes a
/// rule a better default for one population, not a synchronisation of roles from the upstream.
/// </para>
/// <para>
/// <b>Exact, ordinal, whole value.</b> No wildcard, no suffix, no case folding. A suffix match on
/// a domain is how <c>evil-example.com</c> passes for <c>example.com</c>, and a case-insensitive
/// match on a value an upstream already normalised is a second normalisation nobody can see.
/// </para>
/// <para>
/// A matching rule's roles <i>replace</i> <c>AccountDefaults</c> rather than adding to them, for
/// the reason <c>AccountDefaults</c> gives about not unioning: the account holds exactly what one
/// decision gave it, and the audit record says which decision that was.
/// </para>
/// </remarks>
public sealed record ExternalProvisioningRule
{
    /// <summary>Declare one rule.</summary>
    /// <param name="scheme">
    /// The provider's scheme, as registered: the <c>{scheme}</c> in <c>/external/{scheme}/start</c>.
    /// Startup refuses a scheme no provider is registered under.
    /// </param>
    /// <param name="claim">
    /// The claim name, as the provider surfaces it in <c>ExternalPrincipal.Claims</c>. Startup
    /// refuses a claim a provider says it never surfaces, because a rule on one could never match
    /// and nothing would say so.
    /// </param>
    /// <param name="value">The exact value the claim must carry.</param>
    /// <param name="roles">
    /// Role ids, matched ordinally against the realm's definitions. At least one; none blank or
    /// carrying whitespace, the rules <c>AccountDefaults</c> applies, for its reasons.
    /// </param>
    /// <exception cref="ArgumentException">One of the rules above is broken.</exception>
    public ExternalProvisioningRule(string scheme, string claim, string value, IEnumerable<string> roles)
    {
        ArgumentNullException.ThrowIfNull(roles);

        Scheme = Required(scheme, nameof(scheme));
        Claim = Required(claim, nameof(claim));
        Value = Required(value, nameof(value));

        var held = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var role in roles)
        {
            if (string.IsNullOrWhiteSpace(role) || role.Any(char.IsWhiteSpace))
            {
                throw new ArgumentException(
                    $"The rule for `{scheme}` `{claim}` names the role `{role}`. Role ids are compared "
                    + "ordinally against a claim value, so a blank one or one carrying whitespace is a "
                    + "difference nobody can see.",
                    nameof(roles));
            }

            if (seen.Add(role))
            {
                held.Add(role);
            }
        }

        if (held.Count == 0)
        {
            throw new ArgumentException(
                $"The rule for `{scheme}` `{claim}` = `{value}` names no role. A rule that gives "
                + "nothing would replace the deployment's defaults with an empty set.",
                nameof(roles));
        }

        Roles = held;
    }

    /// <summary>The provider's scheme.</summary>
    public string Scheme { get; }

    /// <summary>The claim name.</summary>
    public string Claim { get; }

    /// <summary>The exact value the claim must carry.</summary>
    public string Value { get; }

    /// <summary>The roles a matching account is provisioned with, in declaration order.</summary>
    public IReadOnlyList<string> Roles { get; }

    /// <summary>Whether this rule applies to an identity asserted through <paramref name="scheme"/>.</summary>
    /// <param name="scheme">The scheme the sign-in came through.</param>
    /// <param name="claims">What that provider surfaced.</param>
    public bool Matches(string scheme, IReadOnlyDictionary<string, string> claims)
    {
        ArgumentNullException.ThrowIfNull(claims);

        return string.Equals(Scheme, scheme, StringComparison.Ordinal)
            && claims.TryGetValue(Claim, out var asserted)
            && string.Equals(Value, asserted, StringComparison.Ordinal);
    }

    // Whitespace is refused rather than trimmed: every one of these is compared ordinally, and a
    // trimmed copy of what the operator typed is a value they did not write.
    private static string Required(string value, string name)
    {
        if (string.IsNullOrEmpty(value) || value.Any(char.IsWhiteSpace))
        {
            throw new ArgumentException(
                $"An external provisioning rule's {name} is `{value}`. It must be non-empty and carry "
                + "no whitespace: it is compared ordinally, whole.",
                name);
        }

        return value;
    }
}
