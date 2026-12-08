using System.ComponentModel;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.Endpoints;
using Boltway.Mcp;
using Boltway.OAuth.Primitives.Ids;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Server;

namespace Boltway.AuthorizationServer.Mcp;

/// <summary>
/// The administration tools that change the directory, and only in ways that are cheap to undo: an
/// unprotected role, an account switched off or on, its sessions revoked, a service account switched off.
/// </summary>
/// <remarks>
/// <para>
/// <b>Who reads this surface decides what it may write.</b> A model calling these may be reading
/// strangers' documents through another connector in the same session, so every rule that stands
/// between a planted sentence and the directory is enforced here, by the server, and none is left to
/// the model's judgement:
/// </para>
/// <list type="bullet">
/// <item><description>a protected role (<see cref="AuthorizationServerOptions.ProtectedRoles"/>) is never
/// given or taken away - <c>protected_role</c>;</description></item>
/// <item><description>an account holding one is not touched at all, so nothing here can lock an
/// administrator out - <c>protected_account</c>;</description></item>
/// <item><description>the caller's own account is not touched - <c>self</c>;</description></item>
/// <item><description>and with no protected role configured every write is refused -
/// <c>no_protected_roles</c> - because the alternative is a surface that cannot tell an administrator
/// from anyone else.</description></item>
/// </list>
/// <para>
/// <b>One implementation per operation</b> (<c>S-53</c>): each tool calls the same
/// <see cref="UserAdministration"/> method the HTTP admin API calls, so the audit line is the same line,
/// attributed to the token's subject and client.
/// </para>
/// </remarks>
/// <param name="caller">The caller the request was authenticated as.</param>
/// <param name="services">The request's services.</param>
[McpServerToolType]
public sealed class AdministrationWriteTools(ConnectorCaller caller, IServiceProvider services)
{
    /// <summary>The protocol name of the role change.</summary>
    public const string RolesChange = "admin_user_roles_change";

    /// <summary>The protocol name of naming an account, or clearing its name.</summary>
    public const string DisplayNameSet = "admin_user_display_name_set";

    /// <summary>The protocol name of switching an account off.</summary>
    public const string Disable = "admin_user_disable";

    /// <summary>The protocol name of switching an account back on.</summary>
    public const string Enable = "admin_user_enable";

    /// <summary>The protocol name of revoking an account's sessions.</summary>
    public const string SessionsRevoke = "admin_user_sessions_revoke";

    /// <summary>The protocol name of switching a service account off.</summary>
    public const string ServiceAccountDisable = "admin_service_account_disable";

    /// <summary>Add and remove unprotected roles on one account.</summary>
    /// <param name="handle">The account.</param>
    /// <param name="add">Roles to add.</param>
    /// <param name="remove">Roles to remove.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The account as it now stands.</returns>
    [McpServerTool(Name = RolesChange, Destructive = false, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Add and/or remove roles on one account, leaving its other roles as they are. A protected role "
        + "(one whose holders administer this directory) is never given or taken away here: refused with "
        + "protected_role, and an administrator does it from the admin console. An account that holds a "
        + "protected role, or the caller's own account, is not changed at all (protected_account, self). A role "
        + "the directory does not define is refused with no_such_role. Returns the account as it now stands. "
        + "Needs the users:write scope.")]
    public async Task<AdminUserView> ChangeRolesAsync(
        [Description("The account's handle.")] string handle,
        [Description("Role ids to add.")] IReadOnlyList<string>? add = null,
        [Description("Role ids to remove.")] IReadOnlyList<string>? remove = null,
        CancellationToken cancellationToken = default)
    {
        var (actor, protectedRoles) = Begin(RolesChange);
        var account = await ReachableAsync(handle, actor, protectedRoles, cancellationToken).ConfigureAwait(false);

        add ??= [];
        remove ??= [];

        var touched = protectedRoles
            .Where(role => add.Contains(role, StringComparer.Ordinal) || remove.Contains(role, StringComparer.Ordinal))
            .Order(StringComparer.Ordinal)
            .ToList();

        if (touched.Count > 0)
        {
            throw new ConnectorToolException(
                $"{string.Join(", ", touched)} is a protected role: this surface never gives or takes it away. "
                + "An administrator does that from the admin console. Nothing was changed.",
                "protected_role");
        }

        IReadOnlyList<string> next =
        [
            .. account.Roles.Where(role => !remove.Contains(role, StringComparer.Ordinal)),
            .. add.Where(role => !account.Roles.Contains(role, StringComparer.Ordinal)),
        ];

        try
        {
            var result = await Administration.SetRolesAsync(actor, Realm, handle, next, cancellationToken)
                .ConfigureAwait(false);

            Ensure(result.Status, handle);
        }
        catch (InvalidOperationException undefined)
        {
            // The store's sentence names the role that does not exist, which is the caller's next move.
            throw new ConnectorToolException(undefined.Message, "no_such_role");
        }

        return AdminUserView.Of(await FindAsync(handle, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Give one account the name it is shown by, or take the name away.</summary>
    /// <param name="handle">The account.</param>
    /// <param name="display_name">The name, or empty (or omitted) to clear it.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The account as it now stands.</returns>
    [McpServerTool(Name = DisplayNameSet, Destructive = false, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Set the name an account is shown by (its display name), or clear it with an empty value. The "
        + "name is free text of at most 128 characters, not blank, without control characters; it is not unique "
        + "and changes nothing the account may do. A person or a service account can be named. An invalid name "
        + "is refused with invalid_display_name. An account holding a protected role, or the caller's own "
        + "account, is refused (protected_account, self). Needs the users:write scope.")]
    public async Task<AdminUserView> SetDisplayNameAsync(
        [Description("The account's handle.")] string handle,
        // The argument is named as the rest of the surface names it: the admin API's `display_name`
        // and the tool's own description both say so, and the SDK takes the wire name from this one.
#pragma warning disable CA1707
        [Description("The name to show. Empty or omitted clears it.")] string? display_name = null,
#pragma warning restore CA1707
        CancellationToken cancellationToken = default)
    {
        var (actor, protectedRoles) = Begin(DisplayNameSet);
        await ReachableAsync(handle, actor, protectedRoles, cancellationToken).ConfigureAwait(false);

        if (!UserAdministration.TryNormalizeDisplayName(display_name, out var name))
        {
            throw new ConnectorToolException(
                $"A display name is at most {UserAdministration.MaxDisplayNameLength} characters, is not blank "
                + "and holds no control or direction-override characters. Send an empty value to clear it. "
                + "Nothing was changed.",
                "invalid_display_name");
        }

        var result = await Administration.SetDisplayNameAsync(actor, Realm, handle, name, cancellationToken)
            .ConfigureAwait(false);

        Ensure(result.Status, handle);

        return AdminUserView.Of(await FindAsync(handle, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Switch one account off.</summary>
    /// <param name="handle">The account.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The account as it now stands.</returns>
    [McpServerTool(Name = Disable, Destructive = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Switch one account off, so it can no longer sign in or obtain tokens. Reversible with "
        + "admin_user_enable. Tokens already issued stay valid until they expire; revoke the account's sessions "
        + "as well to end its refresh tokens. An account holding a protected role, or the caller's own account, "
        + "is refused (protected_account, self). Needs the users:write scope.")]
    public Task<AdminUserView> DisableAsync(
        [Description("The account's handle.")] string handle,
        CancellationToken cancellationToken = default) =>
        SetEnabledAsync(Disable, handle, enabled: false, cancellationToken);

    /// <summary>Switch one account back on.</summary>
    /// <param name="handle">The account.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The account as it now stands.</returns>
    [McpServerTool(Name = Enable, Destructive = false, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Switch one account back on after admin_user_disable. An account holding a protected role, or "
        + "the caller's own account, is refused (protected_account, self). Needs the users:write scope.")]
    public Task<AdminUserView> EnableAsync(
        [Description("The account's handle.")] string handle,
        CancellationToken cancellationToken = default) =>
        SetEnabledAsync(Enable, handle, enabled: true, cancellationToken);

    /// <summary>Revoke every session one account holds.</summary>
    /// <param name="handle">The account.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>How many grants this call revoked.</returns>
    [McpServerTool(Name = SessionsRevoke, Destructive = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Revoke every grant one account holds, which ends its refresh tokens. Returns how many this "
        + "call revoked; 0 means none was live. An access token already issued stays valid until it expires, so "
        + "this is not an immediate sign-out. An account holding a protected role, or the caller's own account, "
        + "is refused (protected_account, self). Needs the users:write scope.")]
    public async Task<SessionsRevokedView> RevokeSessionsAsync(
        [Description("The account's handle.")] string handle,
        CancellationToken cancellationToken = default)
    {
        var (actor, protectedRoles) = Begin(SessionsRevoke);
        await ReachableAsync(handle, actor, protectedRoles, cancellationToken).ConfigureAwait(false);

        var result = await Administration.RevokeSessionsAsync(actor, Realm, handle, Now, cancellationToken)
            .ConfigureAwait(false);

        Ensure(result.Status, handle);

        return new SessionsRevokedView(result.Subject.Value ?? string.Empty, result.Revoked);
    }

    /// <summary>Switch off the service account one account holds.</summary>
    /// <param name="handle">The owning account.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The service account as it now stands, without its secret.</returns>
    [McpServerTool(Name = ServiceAccountDisable, Destructive = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Switch off the service account one account holds, so it can obtain no new token. The secret is "
        + "kept, and an administrator can switch it back on from the admin console; this surface does not. Tokens "
        + "already issued stay valid until they expire. Refused when the owning account holds a protected role or "
        + "is the caller's own (protected_account, self), and with no_service_account when it holds none. Needs "
        + "the users:write scope.")]
    public async Task<AdminServiceAccountView> DisableServiceAccountAsync(
        [Description("The handle of the account that owns the service account.")] string handle,
        CancellationToken cancellationToken = default)
    {
        var (actor, protectedRoles) = Begin(ServiceAccountDisable);
        await ReachableAsync(handle, actor, protectedRoles, cancellationToken).ConfigureAwait(false);

        var (_, client) = await Administration.FindServiceAccountAsync(Realm, handle, cancellationToken)
            .ConfigureAwait(false);

        if (client is null)
        {
            throw new ConnectorToolException($"The account '{handle}' holds no service account.", "no_service_account");
        }

        var result = await Administration.SetServiceAccountEnabledAsync(actor, Realm, handle, false, cancellationToken)
            .ConfigureAwait(false);

        Ensure(result.Status, handle);

        var (_, after) = await Administration.FindServiceAccountAsync(Realm, handle, cancellationToken)
            .ConfigureAwait(false);

        return AdminServiceAccountView.Of(after ?? client);
    }

    private async Task<AdminUserView> SetEnabledAsync(
        string tool, string handle, bool enabled, CancellationToken cancellationToken)
    {
        var (actor, protectedRoles) = Begin(tool);
        await ReachableAsync(handle, actor, protectedRoles, cancellationToken).ConfigureAwait(false);

        var result = await Administration.SetEnabledAsync(actor, Realm, handle, enabled, Now, cancellationToken)
            .ConfigureAwait(false);

        Ensure(result.Status, handle);

        return AdminUserView.Of(await FindAsync(handle, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>The scope gate, the configuration gate, and who is asking.</summary>
    private (Actor Actor, IReadOnlySet<string> ProtectedRoles) Begin(string tool)
    {
        AdministrationToolScopes.Demand(caller.Principal, tool);

        var protectedRoles = services.GetRequiredService<AuthorizationServerOptions>().ProtectedRoles;

        if (protectedRoles.Count == 0)
        {
            throw new ConnectorToolException(
                "No protected role is configured (AuthorizationServerOptions.ProtectedRoles; PROTECTED_ROLES on the "
                + "host image), so this surface cannot tell an administrator's account from anyone else's. Every "
                + "write through it is refused until one is. Nothing was changed.",
                "no_protected_roles");
        }

        return (CallerActor.From(services), new HashSet<string>(protectedRoles, StringComparer.Ordinal));
    }

    /// <summary>The account, unless it is out of this surface's reach.</summary>
    private async Task<UserAccount> ReachableAsync(
        string handle, Actor actor, IReadOnlySet<string> protectedRoles, CancellationToken cancellationToken)
    {
        var account = await FindAsync(handle, cancellationToken).ConfigureAwait(false);

        if (actor.Subject is { } self && self.Value == account.Subject.Value)
        {
            throw new ConnectorToolException(
                "That is the caller's own account, which this surface does not change. Nothing was changed.",
                "self");
        }

        if (ProtectedRoleRules.HoldsAny(protectedRoles, account.Roles))
        {
            throw new ConnectorToolException(
                $"The account '{handle}' holds a protected role, so this surface does not change it. An administrator "
                + "does, from the admin console. Nothing was changed.",
                "protected_account");
        }

        return account;
    }

    private static void Ensure(AdministrationStatus status, string handle)
    {
        switch (status)
        {
            case AdministrationStatus.Ok:
                return;
            case AdministrationStatus.NoSuchAccount:
                throw NotFound(handle);
            case AdministrationStatus.Gone:
                throw new ConnectorToolException(
                    $"The account '{handle}' was found and then gone when the write ran: something else changed the "
                    + "directory meanwhile. Whether anything was written is not known; read the account again.",
                    "gone");
            default:
                throw new ConnectorToolException($"The directory answered {status} for '{handle}'.", "refused");
        }
    }

    private UserAdministration Administration => services.GetRequiredService<UserAdministration>();

    private RealmId Realm => services.GetRequiredService<AuthorizationServerOptions>().Realm;

    private DateTimeOffset Now => (services.GetService<TimeProvider>() ?? TimeProvider.System).GetUtcNow();

    private async Task<UserAccount> FindAsync(string handle, CancellationToken cancellationToken) =>
        await services.GetRequiredService<IUserStore>()
            .FindByUsernameAsync(Realm, handle, cancellationToken).ConfigureAwait(false)
            ?? throw NotFound(handle);

    private static ConnectorToolException NotFound(string handle) =>
        new($"No account has the handle '{handle}' in this directory.", "not_found");
}
