using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Resources;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.OAuth.Primitives.Ids;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Authorize;

/// <summary>
/// Applies <see cref="ClientRecord.AllowedRoles"/> and <see cref="ResourceRegistration.AllowedRoles"/>,
/// in the one place every caller reaches. X-45.
/// </summary>
/// <remarks>
/// <para>
/// Called from the authorization endpoint, from the consent POST that resumes it, from refresh-token
/// issuance and from <c>client_credentials</c> - the same four places
/// <see cref="ScopeEntitlement"/> is applied, for the same reason its remarks give: when a check was
/// two copies, only one of them was complete, and the incomplete one was a bypass.
/// </para>
/// <para>
/// <b>Not folded into <see cref="IScopeEntitlementPolicy"/>.</b> That seam narrows a scope set and
/// is never shown the client, so it cannot say "not this client" - and the case this exists for, a
/// bare <c>openid</c> sign-in, leaves a scope filter nothing to remove. It is also a refusal where
/// the entitlement is a filter: an account that may not use a client has no narrower version of the
/// sign-in to be given.
/// </para>
/// <para>
/// The authorization-code exchange does not call this. A code lives for at most
/// <c>AuthorizationCodeLifetime</c> and was issued past this gate; the long-lived thing is the
/// refresh family, and that is checked at every rotation.
/// </para>
/// </remarks>
internal static class RoleGate
{
    /// <summary>
    /// Why this account may not use this client or these resources, or <see langword="null"/> when it
    /// may.
    /// </summary>
    /// <param name="services">Where the directory and the resource registry come from.</param>
    /// <param name="subject">Who is signing in, or whom a service account acts as.</param>
    /// <param name="client">The client asking.</param>
    /// <param name="resources">The canonical identifiers of every resource the request or grant covers.</param>
    /// <param name="cancellationToken">Cancels the lookups.</param>
    /// <returns>
    /// A log detail naming the boundary that refused - the client or the resource, its list, and what
    /// the account holds - for the caller to put in its <c>Rejection</c>. Never shown to the client.
    /// </returns>
    public static async ValueTask<string?> RefusalAsync(
        IServiceProvider services,
        SubjectId subject,
        ClientRecord client,
        IEnumerable<string> resources,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(resources);

        var lists = new List<(string Boundary, IReadOnlyList<string> Allowed)>();

        if (client.AllowedRoles is { } clientRoles)
        {
            lists.Add(($"client={client.ClientId.Value}", clientRoles));
        }

        var requested = resources.ToHashSet(StringComparer.Ordinal);

        // GetService rather than GetRequiredService: the token handlers are constructed without a
        // container in places, the same "nothing registered, nothing narrowed" ScopeEntitlement
        // allows. With no registry there is no registration to carry a list.
        if (requested.Count > 0 && services.GetService<IResourceRegistry>() is { } registry)
        {
            var registrations = await registry
                .AllAsync(cancellationToken)
                .ConfigureAwait(false);

            foreach (var registration in registrations)
            {
                if (registration.AllowedRoles is { } resourceRoles
                    && requested.Contains(registration.Resource.Canonical))
                {
                    lists.Add(($"resource={registration.Resource.Canonical}", resourceRoles));
                }
            }
        }

        // Nothing restricts this request, so nothing is read. Every client and resource registered
        // before the property existed lands here, and a directory read on every authorization and
        // every refresh would be the price of a check that cannot refuse.
        if (lists.Count == 0)
        {
            return null;
        }

        // A list with no directory to read it against refuses rather than passes: the alternative is
        // a gate that disappears when a registration is missing.
        var account = services.GetService<IUserStore>() is { } users
            ? await users.FindBySubjectAsync(subject, cancellationToken).ConfigureAwait(false)
            : null;

        // A session outlives the account it names. Treating a missing account as one nothing
        // restricts would make deleting an account the way past every list.
        if (account is null)
        {
            return $"subject={subject.Value}; no such account; {lists[0].Boundary}";
        }

        foreach (var (boundary, allowed) in lists)
        {
            // Any one role is enough, ordinally. An empty list matches nothing and so admits nobody,
            // which is the intended reading: see ClientRecord.AllowedRoles.
            if (!account.Roles.Any(held => allowed.Contains(held, StringComparer.Ordinal)))
            {
                return $"subject={subject.Value}; {boundary}; allowed={string.Join(' ', allowed)}; "
                    + $"held={string.Join(' ', account.Roles)}";
            }
        }

        return null;
    }
}
