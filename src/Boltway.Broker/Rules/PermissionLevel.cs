namespace Boltway.Broker.Rules;

/// <summary>
/// How much a permission allows: <c>read</c>, <c>write</c> or <c>admin</c>, ordered.
/// </summary>
/// <remarks>
/// <para>
/// <b>The order is this broker's definition, and it is total:</b> <see cref="Admin"/> covers
/// <see cref="Write"/>, which covers <see cref="Read"/>. A rule allowing <c>contents: write</c>
/// therefore covers a request for <c>contents: read</c>, and never one for <c>contents: admin</c>.
/// The three names are the levels GitHub's documentation lists for an App's permissions, read on
/// 2026-12-04 and not captured; whether every GitHub permission accepts every level is GitHub's
/// business and is not modelled here. A request this broker allows may still be one GitHub refuses.
/// </para>
/// <para>
/// The numeric values carry the order and nothing else. They are never written to the rule file or
/// the wire, which use the names, compared ordinally (S-75): <c>Write</c> and <c>WRITE</c> are not
/// levels.
/// </para>
/// </remarks>
public enum PermissionLevel
{
    /// <summary><c>read</c>: the narrowest level.</summary>
    Read = 1,

    /// <summary><c>write</c>: covers <see cref="Read"/>.</summary>
    Write = 2,

    /// <summary><c>admin</c>: covers <see cref="Write"/> and <see cref="Read"/>.</summary>
    Admin = 3,
}

/// <summary>The wire names of <see cref="PermissionLevel"/>, both ways.</summary>
public static class PermissionLevels
{
    /// <summary>
    /// Read a level from its exact name. No trimming, no case folding (S-75).
    /// </summary>
    /// <param name="name">The name as written.</param>
    /// <param name="level">The level, when the name is one.</param>
    /// <returns>Whether <paramref name="name"/> is exactly <c>read</c>, <c>write</c> or <c>admin</c>.</returns>
    public static bool TryParse(string? name, out PermissionLevel level)
    {
        switch (name)
        {
            case "read":
                level = PermissionLevel.Read;
                return true;
            case "write":
                level = PermissionLevel.Write;
                return true;
            case "admin":
                level = PermissionLevel.Admin;
                return true;
            default:
                level = default;
                return false;
        }
    }

    /// <summary>The wire name of a level.</summary>
    /// <param name="level">The level.</param>
    /// <returns><c>read</c>, <c>write</c> or <c>admin</c>.</returns>
    public static string Name(PermissionLevel level) => level switch
    {
        PermissionLevel.Read => "read",
        PermissionLevel.Write => "write",
        PermissionLevel.Admin => "admin",
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Not a permission level."),
    };

    /// <summary>Whether a rule's level covers a requested one.</summary>
    /// <param name="allowed">The level a rule allows.</param>
    /// <param name="requested">The level asked for.</param>
    /// <returns><see langword="true"/> when <paramref name="requested"/> is at or below <paramref name="allowed"/>.</returns>
    public static bool Covers(PermissionLevel allowed, PermissionLevel requested) => requested <= allowed;
}
