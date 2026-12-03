using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.AuthorizationServer.Administration;

/// <summary>
/// The rules about <see cref="Configuration.AuthorizationServerOptions.ProtectedRoles"/>, in one place
/// for the HTTP admin API and the MCP tools both.
/// </summary>
public static class ProtectedRoleRules
{
    /// <summary>The protected roles a change from <paramref name="before"/> to <paramref name="after"/> adds or removes.</summary>
    /// <param name="protectedRoles">The configured protected roles.</param>
    /// <param name="before">The account's roles now.</param>
    /// <param name="after">The roles it would hold.</param>
    /// <returns>Every protected role in the difference, ordinally sorted; empty when none is touched.</returns>
    /// <remarks>
    /// Both directions, because taking an administrator's role away is the same escalation inverted:
    /// whoever can remove the last one decides who administers next.
    /// </remarks>
    public static IReadOnlyList<string> Touched(
        IEnumerable<string> protectedRoles, IEnumerable<string> before, IEnumerable<string> after)
    {
        ArgumentNullException.ThrowIfNull(protectedRoles);
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);

        var was = new HashSet<string>(before, StringComparer.Ordinal);
        var will = new HashSet<string>(after, StringComparer.Ordinal);

        return [.. protectedRoles
            .Where(role => was.Contains(role) != will.Contains(role))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)];
    }

    /// <summary>Does the account hold any protected role?</summary>
    /// <param name="protectedRoles">The configured protected roles.</param>
    /// <param name="roles">The account's roles.</param>
    /// <returns>True when it holds at least one.</returns>
    public static bool HoldsAny(IEnumerable<string> protectedRoles, IEnumerable<string> roles)
    {
        ArgumentNullException.ThrowIfNull(protectedRoles);
        ArgumentNullException.ThrowIfNull(roles);

        var held = new HashSet<string>(roles, StringComparer.Ordinal);
        return protectedRoles.Any(held.Contains);
    }

    /// <summary>Was this token obtained by a service account?</summary>
    /// <param name="clients">The client store, or null when the deployment has none.</param>
    /// <param name="clientId">The token's <c>client_id</c>, or null when it names none.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    /// <returns>True only for a stored client that has an owner.</returns>
    /// <remarks>
    /// The owner is what makes a client a service account here (<c>UserAdministration</c> creates them
    /// that way), and it is a fact of the stored record rather than of the token, so a token cannot
    /// claim its way out of it. A client this store does not hold - a configured client such as the
    /// admin console, or one that identifies itself by URL - is not a service account.
    /// </remarks>
    public static async Task<bool> IsServiceAccountAsync(
        IClientStore? clients, string? clientId, CancellationToken cancellationToken)
    {
        if (clients is null || string.IsNullOrEmpty(clientId))
        {
            return false;
        }

        var client = await clients.FindAsync(ClientIdentifier.ForPreRegistered(clientId), cancellationToken)
            .ConfigureAwait(false);

        return client?.Owner is not null;
    }
}
