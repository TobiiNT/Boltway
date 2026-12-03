using System.ComponentModel;
using System.Text.Json.Serialization;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Clients;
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
/// The administration tools: the account directory, its roles, its service accounts and its audit
/// trail, read through the same stores and the same <see cref="UserAdministration"/> the HTTP admin
/// API uses.
/// </summary>
/// <remarks>
/// <para>
/// <b>Read-only, every one of them.</b> A model reading this surface may also be reading documents
/// written by strangers through some other connector in the same session, and a sentence in one of
/// those is the attacker this surface is designed around (<c>S-54</c>'s reasoning, one level up from
/// the token). Reading the directory is the tier that survives that: the worst a planted sentence can
/// do with it is make the model repeat what an administrator could already see.
/// </para>
/// <para>
/// <b>The answers are the admin API's own views</b> - <see cref="AdminUserView"/>,
/// <see cref="AdminRoleView"/>, <see cref="AuditEntryView"/> - so a field means the same thing on
/// both surfaces and a change to one is a change to both. None of them carries a password hash or a
/// client secret, and <see cref="AdminServiceAccountView"/> was written without a secret field for the
/// same reason: there is nothing here to leak because nothing here holds it.
/// </para>
/// <para>
/// <b>A refusal says what is missing</b>, never an empty answer: an unknown handle is
/// <c>not_found</c> naming the handle, a deployment with no audit store says so. An empty list where an
/// error belongs reads as "there is nothing", which is the one conclusion about a directory a person
/// acts on.
/// </para>
/// </remarks>
/// <param name="caller">The caller the request was authenticated as.</param>
/// <param name="services">The request's services.</param>
[McpServerToolType]
public sealed class AdministrationTools(ConnectorCaller caller, IServiceProvider services)
{
    /// <summary>The protocol name of the account listing.</summary>
    public const string UserList = "admin_user_list";

    /// <summary>The protocol name of the single-account read.</summary>
    public const string UserGet = "admin_user_get";

    /// <summary>The protocol name of the role listing.</summary>
    public const string RoleList = "admin_role_list";

    /// <summary>The protocol name of the service-account read.</summary>
    public const string ServiceAccountGet = "admin_service_account_get";

    /// <summary>The protocol name of the service-account listing.</summary>
    public const string ServiceAccountList = "admin_service_account_list";

    /// <summary>The protocol name of the audit read.</summary>
    public const string AuditRead = "admin_audit_read";

    /// <summary>List accounts, oldest first, one keyset page at a time.</summary>
    /// <param name="after">The cursor from the previous page.</param>
    /// <param name="limit">How many accounts at most.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The page and the cursor for the next one.</returns>
    [McpServerTool(Name = UserList, ReadOnly = true, UseStructuredContent = true)]
    [Description("List accounts in the directory, oldest first. Pages by keyset: pass the previous page's "
        + "'next_after' as 'after' to continue; 'next_after' is null on the last page. Each account carries "
        + "its handle, subject, email, roles, kind (person or service) and whether it is disabled. Needs "
        + "the users:read scope.")]
    public async Task<UserPageView> ListUsersAsync(
        [Description("The 'next_after' value from the previous page; omit for the first page.")] string? after = null,
        [Description("How many accounts to return, 1 to 200. Default 50.")] int? limit = null,
        CancellationToken cancellationToken = default)
    {
        AdministrationToolScopes.Demand(caller.Principal, UserList);

        var size = Math.Clamp(limit ?? 50, 1, 200);

        var page = await Users.ListAsync(
            Realm,
            string.IsNullOrEmpty(after) ? null : SubjectId.FromStorage(after),
            size,
            cancellationToken).ConfigureAwait(false);

        // The same cursor rule as E-25: a full page might have a successor, a short one does not.
        return new UserPageView(
            [.. page.Select(AdminUserView.Of)],
            page.Count == size ? page[^1].Subject.Value : null);
    }

    /// <summary>Read one account by handle.</summary>
    /// <param name="handle">The handle.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The account.</returns>
    [McpServerTool(Name = UserGet, ReadOnly = true, UseStructuredContent = true)]
    [Description("Read one account by its handle: subject, email and whether it is verified, roles, kind "
        + "(person or service), whether it is disabled and whether it has a password. Refuses with "
        + "not_found when no account has that handle. Needs the users:read scope.")]
    public async Task<AdminUserView> GetUserAsync(
        [Description("The account's handle, as typed at the sign-in page.")] string handle,
        CancellationToken cancellationToken = default)
    {
        AdministrationToolScopes.Demand(caller.Principal, UserGet);

        return AdminUserView.Of(await FindAsync(handle, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>List the role definitions.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Every role this realm defines.</returns>
    [McpServerTool(Name = RoleList, ReadOnly = true, UseStructuredContent = true)]
    [Description("List the roles this directory defines: each role's id (what accounts hold and tokens "
        + "carry), its display name, and the permissions it stands for. Says nothing about which accounts "
        + "hold a role; use admin_user_list for that. Needs the roles:read or users:read scope.")]
    public async Task<RoleListView> ListRolesAsync(CancellationToken cancellationToken = default)
    {
        AdministrationToolScopes.Demand(caller.Principal, RoleList);

        var roles = await Roles.ListAsync(Realm, cancellationToken).ConfigureAwait(false);

        return new RoleListView([.. roles.OrderBy(r => r.Id, StringComparer.Ordinal).Select(AdminRoleView.Of)]);
    }

    /// <summary>Read the service account an account holds.</summary>
    /// <param name="handle">The owning account's handle.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The service account, without its secret.</returns>
    [McpServerTool(Name = ServiceAccountGet, ReadOnly = true, UseStructuredContent = true)]
    [Description("Read the service account an account holds: its client_id, the scopes its tokens may carry, "
        + "and whether it is enabled. Never returns the secret, which is not stored in a readable form. "
        + "Refuses with not_found when no account has the handle, and no_service_account when the account "
        + "holds none. Needs the users:read scope.")]
    public async Task<AdminServiceAccountView> GetServiceAccountAsync(
        [Description("The handle of the account that owns the service account.")] string handle,
        CancellationToken cancellationToken = default)
    {
        AdministrationToolScopes.Demand(caller.Principal, ServiceAccountGet);

        var (account, client) = await Administration.FindServiceAccountAsync(Realm, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            throw NotFound(handle);
        }

        return client is null
            ? throw new ConnectorToolException(
                $"The account '{handle}' holds no service account.", "no_service_account")
            : AdminServiceAccountView.Of(client);
    }

    /// <summary>Find the service accounts among one page of accounts.</summary>
    /// <param name="after">The cursor from the previous call.</param>
    /// <param name="limit">How many accounts to walk.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The service accounts found, how many accounts were walked, and where to resume.</returns>
    /// <remarks>
    /// <para>
    /// <b>It walks accounts, and says how many.</b> No store can list clients by owner across the
    /// directory, so this reads one page of accounts and asks each for the service account it holds -
    /// the same walk the admin UI's page does over HTTP, done here in one call per page instead of one
    /// per account. A page of accounts with no service account among them comes back empty with a
    /// cursor, which is "none in these", not "none".
    /// </para>
    /// <para>
    /// A listing query on the client store would make this one read. That is a change to every
    /// storage package and has not been made.
    /// </para>
    /// </remarks>
    [McpServerTool(Name = ServiceAccountList, ReadOnly = true, UseStructuredContent = true)]
    [Description("Find service accounts by walking accounts in the directory, oldest first. Each call walks "
        + "up to 'limit' accounts and returns the service accounts among them, with 'accounts_scanned' and "
        + "'next_after'. An empty result with a non-null 'next_after' means none among the accounts walked so "
        + "far, not none at all: call again with 'after' set to continue. Never returns a secret. Needs the "
        + "users:read scope.")]
    public async Task<ServiceAccountPageView> ListServiceAccountsAsync(
        [Description("The 'next_after' value from the previous call; omit to start from the oldest account.")] string? after = null,
        [Description("How many accounts to walk, 1 to 200. Default 100.")] int? limit = null,
        CancellationToken cancellationToken = default)
    {
        AdministrationToolScopes.Demand(caller.Principal, ServiceAccountList);

        var size = Math.Clamp(limit ?? 100, 1, 200);

        var page = await Users.ListAsync(
            Realm,
            string.IsNullOrEmpty(after) ? null : SubjectId.FromStorage(after),
            size,
            cancellationToken).ConfigureAwait(false);

        var found = new List<ServiceAccountEntryView>();

        foreach (var account in page)
        {
            if (await Clients.FindByOwnerAsync(account.Subject, cancellationToken).ConfigureAwait(false) is { } client)
            {
                found.Add(ServiceAccountEntryView.Of(account, client));
            }
        }

        return new ServiceAccountPageView(found, page.Count, page.Count == size ? page[^1].Subject.Value : null);
    }

    /// <summary>Read the administrative audit trail, newest first.</summary>
    /// <param name="handle">Only entries about this account.</param>
    /// <param name="since">Only entries at or after this instant.</param>
    /// <param name="limit">How many entries at most.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The entries.</returns>
    [McpServerTool(Name = AuditRead, ReadOnly = true, UseStructuredContent = true)]
    [Description("Read the administrative audit trail: who did what to which account, when, and whether it "
        + "succeeded or was refused. Optionally narrowed to one account by handle, or to entries since an "
        + "instant. Refuses with no_audit_store when this deployment records no audit trail, rather than "
        + "answering an empty list. Needs the users:read scope.")]
    public async Task<AuditPageView> ReadAuditAsync(
        [Description("Only entries about the account with this handle.")] string? handle = null,
        [Description("Only entries at or after this instant, ISO 8601 with an offset.")] DateTimeOffset? since = null,
        [Description("How many entries at most, 1 to 500. Default 100.")] int? limit = null,
        CancellationToken cancellationToken = default)
    {
        AdministrationToolScopes.Demand(caller.Principal, AuditRead);

        if (services.GetService<IAdminAuditStore>() is not { } audit)
        {
            // The service skips the entry when there is no store rather than refusing the operation,
            // so an empty answer here would say "nothing has been done" about a directory where
            // nothing was recorded. Not the same claim.
            throw new ConnectorToolException(
                "This deployment has no audit store registered, so no administrative action has been recorded.",
                "no_audit_store");
        }

        SubjectId? target = null;

        if (!string.IsNullOrEmpty(handle))
        {
            target = (await FindAsync(handle, cancellationToken).ConfigureAwait(false)).Subject;
        }

        var entries = await audit.ReadAsync(
            new AuditQuery(Realm, target, since, Math.Clamp(limit ?? 100, 1, 500)),
            cancellationToken).ConfigureAwait(false);

        return new AuditPageView([.. entries.Select(AuditEntryView.Of)]);
    }

    private IUserStore Users => services.GetRequiredService<IUserStore>();

    private IRoleStore Roles => services.GetRequiredService<IRoleStore>();

    private IClientStore Clients => services.GetRequiredService<IClientStore>();

    private UserAdministration Administration => services.GetRequiredService<UserAdministration>();

    private RealmId Realm => services.GetRequiredService<AuthorizationServerOptions>().Realm;

    private async Task<UserAccount> FindAsync(string handle, CancellationToken cancellationToken) =>
        await Users.FindByUsernameAsync(Realm, handle, cancellationToken).ConfigureAwait(false)
            ?? throw NotFound(handle);

    private static ConnectorToolException NotFound(string handle) =>
        new($"No account has the handle '{handle}' in this directory.", "not_found");
}

/// <summary>The role definitions.</summary>
/// <param name="Roles">Every role, by id.</param>
public sealed record RoleListView(
    [property: JsonPropertyName("roles")] IReadOnlyList<AdminRoleView> Roles);

/// <summary>A page of the audit trail.</summary>
/// <param name="Entries">Newest first.</param>
public sealed record AuditPageView(
    [property: JsonPropertyName("entries")] IReadOnlyList<AuditEntryView> Entries);

/// <summary>One service account, and the account it acts as.</summary>
/// <param name="Handle">The owning account's handle.</param>
/// <param name="Subject">The owning account's subject.</param>
/// <param name="ClientId">The service account's client identifier.</param>
/// <param name="Scopes">What its tokens may carry.</param>
/// <param name="Enabled">Whether it can obtain a token at all.</param>
public sealed record ServiceAccountEntryView(
    [property: JsonPropertyName("handle")] string Handle,
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("client_id")] string ClientId,
    [property: JsonPropertyName("scopes")] IReadOnlyList<string> Scopes,
    [property: JsonPropertyName("enabled")] bool Enabled)
{
    /// <summary>Describe <paramref name="client"/> as owned by <paramref name="account"/>.</summary>
    /// <param name="account">The owner.</param>
    /// <param name="client">The service account's client record.</param>
    /// <returns>The view.</returns>
    public static ServiceAccountEntryView Of(UserAccount account, ClientRecord client)
    {
        ArgumentNullException.ThrowIfNull(account);

        var view = AdminServiceAccountView.Of(client);
        return new ServiceAccountEntryView(account.Username, account.Subject.Value, view.ClientId, view.Scopes, view.Enabled);
    }
}

/// <summary>The service accounts found among one page of walked accounts.</summary>
/// <param name="ServiceAccounts">What was found.</param>
/// <param name="AccountsScanned">How many accounts this call walked.</param>
/// <param name="NextAfter">
/// Where to resume, or null when the walk reached the end. Written as null rather than omitted, because
/// the MCP serializer drops nulls and a missing cursor would leave "is there more" unanswered.
/// </param>
public sealed record ServiceAccountPageView(
    [property: JsonPropertyName("service_accounts")] IReadOnlyList<ServiceAccountEntryView> ServiceAccounts,
    [property: JsonPropertyName("accounts_scanned")] int AccountsScanned,
    [property: JsonPropertyName("next_after"), JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? NextAfter);
