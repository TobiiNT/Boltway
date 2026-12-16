using System.ComponentModel;
using System.Text.Json.Nodes;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.Endpoints;
using Boltway.Mcp;
using Boltway.OAuth.Primitives.Ids;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Server;

namespace Boltway.AuthorizationServer.Mcp;

/// <summary>
/// The changes that raise a privilege or mint a credential, which this surface can only ask for: each tool
/// stores a proposal, and a person approves or rejects it from a different client.
/// </summary>
/// <remarks>
/// <para>
/// <b>Nothing here carries a change out, and no tool here approves one.</b> A model reading this surface may
/// be reading strangers' documents too, and these are the changes a planted sentence would want most: an
/// administrative role, a role's permissions, a service account's secret, an account's kind, an account's password. Asking is
/// all it can do; <see cref="AdminProposals"/> refuses an approval from the client that asked, and the
/// approving response is the only place a minted credential ever appears.
/// </para>
/// <para>
/// A proposal is checked when it is made - the account exists, the role is defined - so a request that
/// could never succeed is refused here rather than waiting a day for somebody to approve it into a failure.
/// </para>
/// </remarks>
/// <param name="caller">The caller the request was authenticated as.</param>
/// <param name="services">The request's services.</param>
[McpServerToolType]
public sealed class AdministrationProposalTools(ConnectorCaller caller, IServiceProvider services)
{
    /// <summary>The protocol name.</summary>
    public const string RoleGrant = "admin_propose_role_grant";

    /// <summary>The protocol name.</summary>
    public const string RoleRevoke = "admin_propose_role_revoke";

    /// <summary>The protocol name.</summary>
    public const string RolePermissions = "admin_propose_role_permissions";

    /// <summary>The protocol name.</summary>
    public const string ServiceAccountIssue = "admin_propose_service_account_issue";

    /// <summary>The protocol name.</summary>
    public const string AccountCreate = "admin_propose_account_create";

    /// <summary>The protocol name.</summary>
    public const string AccountKind = "admin_propose_account_kind";

    /// <summary>The protocol name.</summary>
    public const string PasswordReset = "admin_propose_password_reset";

    /// <summary>The protocol name.</summary>
    public const string Anonymise = "admin_propose_anonymise";

    /// <summary>The protocol name.</summary>
    public const string List = "admin_proposal_list";

    /// <summary>The protocol name.</summary>
    public const string Get = "admin_proposal_get";

    private const string Waits =
        " Nothing changes until a person approves the proposal from the admin console, through a different "
        + "client than this one; tell the user it is waiting there, with its id. It expires if nobody decides it.";

    /// <summary>Ask for an account to be given a role.</summary>
    [McpServerTool(Name = RoleGrant, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Ask for an account to be given a role, including a protected (administrative) role." + Waits
        + " Refused with not_found, no_such_role, or no_change when the account already holds it. Needs users:write.")]
    public Task<ProposalView> ProposeRoleGrantAsync(
        [Description("The account's handle.")] string handle,
        [Description("The role id to give it.")] string role,
        CancellationToken cancellationToken = default) =>
        ProposeAsync(RoleGrant, AdminProposalActions.RoleGrant, handle, new JsonObject { ["role"] = role }, cancellationToken);

    /// <summary>Ask for a role to be taken from an account.</summary>
    [McpServerTool(Name = RoleRevoke, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Ask for a role to be taken from an account, including a protected role." + Waits
        + " Refused with not_found, no_such_role, or no_change when the account does not hold it. Needs users:write.")]
    public Task<ProposalView> ProposeRoleRevokeAsync(
        [Description("The account's handle.")] string handle,
        [Description("The role id to take away.")] string role,
        CancellationToken cancellationToken = default) =>
        ProposeAsync(RoleRevoke, AdminProposalActions.RoleRevoke, handle, new JsonObject { ["role"] = role }, cancellationToken);

    /// <summary>Ask for what a role stands for to be replaced.</summary>
    [McpServerTool(Name = RolePermissions, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Ask for a role's permissions to be replaced with a new list. This changes what every holder's next "
        + "token may do." + Waits + " Refused with no_such_role. Needs roles:write or users:write.")]
    public Task<ProposalView> ProposeRolePermissionsAsync(
        [Description("The role id.")] string role,
        [Description("The complete new list of permissions.")] IReadOnlyList<string> permissions,
        CancellationToken cancellationToken = default) =>
        ProposeAsync(RolePermissions, AdminProposalActions.RolePermissions, role,
            new JsonObject { ["permissions"] = new JsonArray([.. permissions.Select(p => JsonValue.Create(p))]) },
            cancellationToken);

    /// <summary>Ask for a service account to be created, or issued a new secret.</summary>
    [McpServerTool(Name = ServiceAccountIssue, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Ask for an account's service account to be created, or, if it has one, issued a new secret "
        + "(the old secret stops working). The secret is shown only to the person who approves, once; it never "
        + "comes back through this surface." + Waits + " Needs users:write.")]
    public Task<ProposalView> ProposeServiceAccountIssueAsync(
        [Description("The handle of the account the service account acts as.")] string handle,
        [Description("The scopes its tokens may carry.")] IReadOnlyList<string> scopes,
        CancellationToken cancellationToken = default) =>
        ProposeAsync(ServiceAccountIssue, AdminProposalActions.ServiceAccountIssue, handle,
            new JsonObject { ["scopes"] = new JsonArray([.. scopes.Select(s => JsonValue.Create(s))]) },
            cancellationToken);

    /// <summary>Ask for an account to be created.</summary>
    [McpServerTool(Name = AccountCreate, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Ask for a local account to be created. Its generated password is shown only to the person who "
        + "approves, once." + Waits + " Refused with handle_taken or no_such_role. Needs users:write.")]
    public Task<ProposalView> ProposeAccountCreateAsync(
        [Description("The handle the person will sign in with.")] string handle,
        [Description("Their email address.")] string? email = null,
        [Description("A role id to give the account.")] string? role = null,
        [Description("person (default) or service.")] string? kind = null,
        CancellationToken cancellationToken = default)
    {
        var payload = new JsonObject();
        if (!string.IsNullOrEmpty(email)) payload["email"] = email;
        if (!string.IsNullOrEmpty(role)) payload["role"] = role;
        if (!string.IsNullOrEmpty(kind)) payload["kind"] = kind;

        return ProposeAsync(AccountCreate, AdminProposalActions.AccountCreate, handle, payload, cancellationToken);
    }

    /// <summary>Ask for an account to be marked a person or a service.</summary>
    [McpServerTool(Name = AccountKind, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Ask for an existing account to be marked a person or a service. The kind decides what every "
        + "resource server provisions for the account, and a service client is only issued to an account marked a "
        + "service; tokens already issued keep what they said until they expire." + Waits
        + " Refused with not_found, invalid_request, or no_change when it already is that kind. Needs users:write.")]
    public Task<ProposalView> ProposeAccountKindAsync(
        [Description("The account's handle.")] string handle,
        [Description("person or service, exactly.")] string kind,
        CancellationToken cancellationToken = default) =>
        ProposeAsync(AccountKind, AdminProposalActions.AccountKind, handle, new JsonObject { ["kind"] = kind }, cancellationToken);

    /// <summary>Ask for an account's password to be reset.</summary>
    [McpServerTool(Name = PasswordReset, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Ask for a new password to be generated for an account. It is shown only to the person who "
        + "approves, once." + Waits + " Refused with not_found. Needs users:write.")]
    public Task<ProposalView> ProposePasswordResetAsync(
        [Description("The account's handle.")] string handle,
        CancellationToken cancellationToken = default) =>
        ProposeAsync(PasswordReset, AdminProposalActions.PasswordReset, handle, null, cancellationToken);

    /// <summary>Ask for an account to be anonymised.</summary>
    [McpServerTool(Name = Anonymise, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Ask for an account to be anonymised: its sessions revoked and its handle and email replaced, "
        + "permanently. The record of it stays." + Waits + " Refused with not_found. Needs users:write.")]
    public Task<ProposalView> ProposeAnonymiseAsync(
        [Description("The account's handle.")] string handle,
        CancellationToken cancellationToken = default) =>
        ProposeAsync(Anonymise, AdminProposalActions.Anonymise, handle, null, cancellationToken);

    /// <summary>The proposals waiting for a decision.</summary>
    [McpServerTool(Name = List, ReadOnly = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("List the proposals waiting for a person's decision, newest first. Expired and decided ones are "
        + "left out; read one by id with admin_proposal_get to see how it was decided. Needs users:read.")]
    public async Task<ProposalListView> ListAsync(CancellationToken cancellationToken = default)
    {
        AdministrationToolScopes.Demand(caller.Principal, List);

        var pending = await Run(p => p.ListPendingAsync(Realm, 50, cancellationToken)).ConfigureAwait(false);

        return new ProposalListView([.. pending.Select(ProposalView.Of)]);
    }

    /// <summary>One proposal, in whatever status.</summary>
    [McpServerTool(Name = Get, ReadOnly = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Read one proposal by id, in whatever status: pending, approved, rejected, or failed with the "
        + "reason. Never contains a secret: none is stored. Needs users:read.")]
    public async Task<ProposalView> GetAsync(
        [Description("The proposal's id.")] string id,
        CancellationToken cancellationToken = default)
    {
        AdministrationToolScopes.Demand(caller.Principal, Get);

        var proposal = await Run(p => p.FindAsync(id, cancellationToken)).ConfigureAwait(false);

        return proposal is null
            ? throw new ConnectorToolException($"No proposal has the id '{id}'.", "not_found")
            : ProposalView.Of(proposal);
    }

    private async Task<ProposalView> ProposeAsync(
        string tool, string action, string target, JsonObject? payload, CancellationToken cancellationToken)
    {
        AdministrationToolScopes.Demand(caller.Principal, tool);

        var actor = CallerActor.From(services);
        var proposal = await Run(p => p.ProposeAsync(actor, Realm, action, target, payload, cancellationToken))
            .ConfigureAwait(false);

        return ProposalView.Of(proposal);
    }

    private async Task<T> Run<T>(Func<AdminProposals, Task<T>> call)
    {
        try
        {
            return await call(services.GetRequiredService<AdminProposals>()).ConfigureAwait(false);
        }
        catch (AdminProposalException refused)
        {
            // The service's sentence already says what was wrong and what would fix it.
            throw new ConnectorToolException(refused.Message, refused.Code);
        }
    }

    private RealmId Realm => services.GetRequiredService<AuthorizationServerOptions>().Realm;
}
