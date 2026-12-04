namespace Boltway.Broker.Rules;

/// <summary>
/// What a rule does to a request it applies to. When several apply, the strictest wins (S-74).
/// </summary>
/// <remarks>
/// The numeric values are the strictness order, highest strictest, so that "strictest wins" is a
/// comparison rather than a table somebody has to keep in step with this list.
/// </remarks>
public enum RuleEffect
{
    /// <summary><c>allow</c>: the request is answered with a credential.</summary>
    Allow = 1,

    /// <summary>
    /// <c>approve</c>: nothing is minted until a person signs the exact request (S-80). The signing is
    /// not built yet; the matcher already decides it, so a rule file written today means the same
    /// thing when it is.
    /// </summary>
    Approve = 2,

    /// <summary><c>deny</c>: refused, whatever else applies.</summary>
    Deny = 3,
}

/// <summary>The wire names of <see cref="RuleEffect"/>, both ways.</summary>
public static class RuleEffects
{
    /// <summary>Read an effect from its exact name. No trimming, no case folding (S-75).</summary>
    /// <param name="name">The name as written.</param>
    /// <param name="effect">The effect, when the name is one.</param>
    /// <returns>Whether <paramref name="name"/> is exactly <c>deny</c>, <c>approve</c> or <c>allow</c>.</returns>
    public static bool TryParse(string? name, out RuleEffect effect)
    {
        switch (name)
        {
            case "allow":
                effect = RuleEffect.Allow;
                return true;
            case "approve":
                effect = RuleEffect.Approve;
                return true;
            case "deny":
                effect = RuleEffect.Deny;
                return true;
            default:
                effect = default;
                return false;
        }
    }

    /// <summary>The wire name of an effect.</summary>
    /// <param name="effect">The effect.</param>
    /// <returns><c>allow</c>, <c>approve</c> or <c>deny</c>.</returns>
    public static string Name(RuleEffect effect) => effect switch
    {
        RuleEffect.Allow => "allow",
        RuleEffect.Approve => "approve",
        RuleEffect.Deny => "deny",
        _ => throw new ArgumentOutOfRangeException(nameof(effect), effect, "Not a rule effect."),
    };
}
