using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Configuration;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.AuthorizationServer.Administration;

/// <summary>The changes a proposal can describe. Matched ordinally; the strings are stored.</summary>
public static class AdminProposalActions
{
    /// <summary>Give an account a role. Payload <c>{"role": id}</c>.</summary>
    public const string RoleGrant = "role.grant";

    /// <summary>Take a role from an account. Payload <c>{"role": id}</c>.</summary>
    public const string RoleRevoke = "role.revoke";

    /// <summary>Replace what a role stands for; the target is the role id. Payload <c>{"permissions": [..]}</c>.</summary>
    public const string RolePermissions = "role.permissions";

    /// <summary>Create an account's service account, or issue it a new secret. Payload <c>{"scopes": [..]}</c>.</summary>
    public const string ServiceAccountIssue = "service_account.issue";

    /// <summary>Create an account. Payload <c>{"email"?, "role"?, "kind"?: "person"|"service"}</c>.</summary>
    public const string AccountCreate = "account.create";

    /// <summary>
    /// Mark an account a person or a service. Payload <c>{"kind": "person"|"service"}</c>.
    /// </summary>
    public const string AccountKind = "account.kind";

    /// <summary>Generate a new password for an account. No payload.</summary>
    public const string PasswordReset = "password.reset";

    /// <summary>Anonymise an account. No payload.</summary>
    public const string Anonymise = "account.anonymise";

    /// <summary>Every action, for validation.</summary>
    public static IReadOnlySet<string> All { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        RoleGrant, RoleRevoke, RolePermissions, ServiceAccountIssue, AccountCreate, AccountKind, PasswordReset, Anonymise,
    };
}

/// <summary>A proposal refused before it was stored: what was wrong with it, and a code to branch on.</summary>
/// <param name="code">Machine-readable, e.g. <c>not_found</c>.</param>
/// <param name="message">What is wrong and what would fix it. Never a secret.</param>
public sealed class AdminProposalException(string code, string message) : Exception(message)
{
    /// <summary>Machine-readable reason.</summary>
    public string Code { get; } = code;
}

/// <summary>How a decision on a proposal went.</summary>
public enum AdminProposalDecision
{
    /// <summary>Decided as asked; for an approval, the change was made.</summary>
    Ok,

    /// <summary>No proposal has that id.</summary>
    NotFound,

    /// <summary>It was already decided.</summary>
    NotPending,

    /// <summary>It expired before anybody decided it.</summary>
    Expired,

    /// <summary>The client deciding is the client that proposed it.</summary>
    SameClient,

    /// <summary>The token deciding belongs to a service account, which never decides a proposal.</summary>
    ServiceAccount,

    /// <summary>Approved, and the change was then refused; <see cref="AdminProposalOutcome.Detail"/> says why.</summary>
    Failed,

    /// <summary>This deployment registered no proposal store.</summary>
    NoStore,
}

/// <summary>The result of deciding a proposal.</summary>
/// <param name="Decision">How it went.</param>
/// <param name="Proposal">The proposal as it now stands, when there is one.</param>
/// <remarks>
/// The minted credential, when the change minted one, is on this object and nowhere else: not on the
/// proposal, not in the store, not in the audit. Whoever receives it hands it to a person or loses it.
/// </remarks>
public sealed record AdminProposalOutcome(AdminProposalDecision Decision, AdminProposal? Proposal = null)
{
    /// <summary>The service account's client id, for <see cref="AdminProposalActions.ServiceAccountIssue"/>.</summary>
    public string? ClientId { get; init; }

    /// <summary>The service account's new secret, shown once.</summary>
    public string? ClientSecret { get; init; }

    /// <summary>A generated password, for an account created or a password reset, shown once.</summary>
    public string? Password { get; init; }

    /// <summary>Why it failed or was refused. Never a secret.</summary>
    public string? Detail { get; init; }
}

/// <summary>
/// Administrative changes that one caller asks for and a person approves: proposed, listed, approved -
/// carrying the change out through <see cref="UserAdministration"/> - or rejected.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why this exists.</b> The changes here raise privileges or mint credentials: an administrative role,
/// a role's permissions, a service account's secret, a new account's password. A model that may be
/// reading strangers' documents can be talked into asking for any of them, so through that surface it
/// can only ask. A person decides, through a different client, and the credential the change mints is
/// returned to that person in the approving response and stored nowhere.
/// </para>
/// <para>
/// <b>Who may decide.</b> Not the client that proposed it, so a caller cannot approve its own request
/// with the token it asked with; and never a service account, whose secret sits where no person is
/// watching. The same person may propose through one client and approve through another - that is the
/// intended flow: ask from a chat, approve from the admin console.
/// </para>
/// <para>
/// <b>Approval is a compare-and-set, then the change.</b> The proposal moves from pending to approved
/// first, so two approvals at once carry it out once; if the change is then refused it moves to failed,
/// with the reason, and nothing is retried.
/// </para>
/// </remarks>
/// <param name="administration">The operations a proposal carries out.</param>
/// <param name="users">For validation at proposal time.</param>
/// <param name="options">The realm-independent settings: lifetime and protected roles.</param>
/// <param name="store">Where proposals wait. Optional; every call says so when it is absent.</param>
/// <param name="roles">For validating a role a proposal names.</param>
/// <param name="clients">For telling a service account's token from a person's.</param>
/// <param name="audit">Where proposing and deciding are recorded.</param>
/// <param name="clock">The time.</param>
public sealed class AdminProposals(
    UserAdministration administration,
    IUserStore users,
    AuthorizationServerOptions options,
    IAdminProposalStore? store = null,
    IRoleStore? roles = null,
    IClientStore? clients = null,
    IAdminAuditStore? audit = null,
    TimeProvider? clock = null)
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    /// <summary>Ask for a change.</summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="action">One of <see cref="AdminProposalActions"/>.</param>
    /// <param name="target">The account handle, or the role id for <see cref="AdminProposalActions.RolePermissions"/>.</param>
    /// <param name="payload">The rest of the change; see each action.</param>
    /// <param name="cancellationToken">Cancels the work.</param>
    /// <returns>The stored, pending proposal.</returns>
    /// <exception cref="AdminProposalException">The change is malformed, or names something that does not exist.</exception>
    public async Task<AdminProposal> ProposeAsync(
        Actor actor,
        RealmId realm,
        string action,
        string target,
        JsonObject? payload,
        CancellationToken cancellationToken)
    {
        var proposals = Store;

        if (!AdminProposalActions.All.Contains(action))
        {
            throw new AdminProposalException("unknown_action", $"'{action}' is not a change this server can carry out.");
        }

        if (string.IsNullOrWhiteSpace(target))
        {
            throw new AdminProposalException("invalid_request", "A proposal names what it acts on.");
        }

        payload ??= [];
        await ValidateAsync(realm, action, target, payload, cancellationToken).ConfigureAwait(false);

        var now = _clock.GetUtcNow();
        var proposal = new AdminProposal(
            NewId(),
            realm.OrDefault,
            action,
            target,
            payload.ToJsonString(),
            actor.Subject,
            actor.Client,
            now,
            now + options.AdminProposalLifetime);

        await proposals.StoreAsync(proposal, cancellationToken).ConfigureAwait(false);

        await RecordAsync(actor, "proposal.create", proposal, AdminAuditOutcome.Succeeded,
            $"id={proposal.Id} action={action}", cancellationToken).ConfigureAwait(false);

        return proposal;
    }

    /// <summary>The proposals waiting in a realm, newest first.</summary>
    /// <param name="realm">Which directory.</param>
    /// <param name="limit">How many at most.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>The pending, unexpired proposals.</returns>
    public Task<IReadOnlyList<AdminProposal>> ListPendingAsync(RealmId realm, int limit, CancellationToken cancellationToken) =>
        Store.ListPendingAsync(realm.OrDefault, _clock.GetUtcNow(), limit, cancellationToken);

    /// <summary>One proposal, or null.</summary>
    /// <param name="id">Its id.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>The proposal in whatever status.</returns>
    public Task<AdminProposal?> FindAsync(string id, CancellationToken cancellationToken) =>
        Store.FindAsync(id, cancellationToken);

    /// <summary>Approve a proposal and carry it out.</summary>
    /// <param name="actor">The person approving, with the client they approve through.</param>
    /// <param name="id">The proposal.</param>
    /// <param name="cancellationToken">Cancels the work.</param>
    /// <returns>How it went, with the minted credential when there is one.</returns>
    public async Task<AdminProposalOutcome> ApproveAsync(Actor actor, string id, CancellationToken cancellationToken)
    {
        if (store is null)
        {
            return new AdminProposalOutcome(AdminProposalDecision.NoStore);
        }

        var (refusal, proposal) = await DecidableAsync(actor, id, cancellationToken).ConfigureAwait(false);

        if (refusal is not null)
        {
            return refusal;
        }

        // DecidableAsync answers a proposal whenever it answers no refusal.
        ArgumentNullException.ThrowIfNull(proposal);

        var now = _clock.GetUtcNow();

        if (!await store.TryTransitionAsync(
                id, AdminProposalStatus.Pending, AdminProposalStatus.Approved, actor.Subject, actor.Client, now, null,
                cancellationToken).ConfigureAwait(false))
        {
            return new AdminProposalOutcome(AdminProposalDecision.NotPending, await store.FindAsync(id, cancellationToken).ConfigureAwait(false));
        }

        await RecordAsync(actor, "proposal.approve", proposal, AdminAuditOutcome.Succeeded,
            $"id={id} action={proposal.Action} proposed_by={proposal.ProposedBy?.Value ?? "-"} via={proposal.ProposedByClient ?? "-"}",
            cancellationToken).ConfigureAwait(false);

        AdminProposalOutcome carried;

        try
        {
            carried = await CarryOutAsync(actor, proposal, now, cancellationToken).ConfigureAwait(false);
        }
        catch (InvalidOperationException refused)
        {
            // The operations throw for a definition the directory does not hold - a role deleted since the
            // proposal was made. Recorded on the proposal so the next reader sees why, not only this caller.
            carried = new AdminProposalOutcome(AdminProposalDecision.Failed) { Detail = refused.Message };
        }

        if (carried.Decision is AdminProposalDecision.Failed)
        {
            await store.TryTransitionAsync(
                id, AdminProposalStatus.Approved, AdminProposalStatus.Failed, actor.Subject, actor.Client, now,
                Truncate(carried.Detail), cancellationToken).ConfigureAwait(false);
        }

        return carried with { Proposal = await store.FindAsync(id, cancellationToken).ConfigureAwait(false) };
    }

    /// <summary>Reject a proposal. Nothing is changed.</summary>
    /// <param name="actor">The person rejecting.</param>
    /// <param name="id">The proposal.</param>
    /// <param name="cancellationToken">Cancels the work.</param>
    /// <returns>How it went.</returns>
    /// <remarks>
    /// The same rules as approval decide who may reject, so a caller cannot clear the queue of somebody
    /// else's requests from the client it proposes through.
    /// </remarks>
    public async Task<AdminProposalOutcome> RejectAsync(Actor actor, string id, CancellationToken cancellationToken)
    {
        if (store is null)
        {
            return new AdminProposalOutcome(AdminProposalDecision.NoStore);
        }

        var (refusal, proposal) = await DecidableAsync(actor, id, cancellationToken).ConfigureAwait(false);

        if (refusal is not null)
        {
            return refusal;
        }

        // DecidableAsync answers a proposal whenever it answers no refusal.
        ArgumentNullException.ThrowIfNull(proposal);

        if (!await store.TryTransitionAsync(
                id, AdminProposalStatus.Pending, AdminProposalStatus.Rejected, actor.Subject, actor.Client,
                _clock.GetUtcNow(), null, cancellationToken).ConfigureAwait(false))
        {
            return new AdminProposalOutcome(AdminProposalDecision.NotPending, await store.FindAsync(id, cancellationToken).ConfigureAwait(false));
        }

        await RecordAsync(actor, "proposal.reject", proposal, AdminAuditOutcome.Succeeded,
            $"id={id} action={proposal.Action}", cancellationToken).ConfigureAwait(false);

        return new AdminProposalOutcome(AdminProposalDecision.Ok, await store.FindAsync(id, cancellationToken).ConfigureAwait(false));
    }

    private async Task<(AdminProposalOutcome? Refusal, AdminProposal? Proposal)> DecidableAsync(
        Actor actor, string id, CancellationToken cancellationToken)
    {
        var proposal = await Store.FindAsync(id, cancellationToken).ConfigureAwait(false);

        if (proposal is null)
        {
            return (new AdminProposalOutcome(AdminProposalDecision.NotFound), null);
        }

        if (proposal.Status is not AdminProposalStatus.Pending)
        {
            return (new AdminProposalOutcome(AdminProposalDecision.NotPending, proposal), proposal);
        }

        if (proposal.ExpiresAt <= _clock.GetUtcNow())
        {
            return (new AdminProposalOutcome(AdminProposalDecision.Expired, proposal), proposal);
        }

        if (actor.Client is { } client && string.Equals(client, proposal.ProposedByClient, StringComparison.Ordinal))
        {
            return (new AdminProposalOutcome(AdminProposalDecision.SameClient, proposal), proposal);
        }

        if (await ProtectedRoleRules.IsServiceAccountAsync(clients, actor.Client, cancellationToken).ConfigureAwait(false))
        {
            return (new AdminProposalOutcome(AdminProposalDecision.ServiceAccount, proposal), proposal);
        }

        return (null, proposal);
    }

    private async Task<AdminProposalOutcome> CarryOutAsync(
        Actor actor, AdminProposal proposal, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var realm = proposal.Realm;
        var handle = proposal.Target;
        var payload = JsonNode.Parse(proposal.Payload) as JsonObject ?? [];

        switch (proposal.Action)
        {
            case AdminProposalActions.RoleGrant:
            case AdminProposalActions.RoleRevoke:
            {
                var account = await users.FindByUsernameAsync(realm, handle, cancellationToken).ConfigureAwait(false);

                if (account is null)
                {
                    return Failed($"No account has the handle '{handle}' any more.");
                }

                var role = Text(payload, "role")!;
                IReadOnlyList<string> next = proposal.Action == AdminProposalActions.RoleGrant
                    ? [.. account.Roles.Where(r => r != role), role]
                    : [.. account.Roles.Where(r => r != role)];

                var result = await administration.SetRolesAsync(actor, realm, handle, next, cancellationToken).ConfigureAwait(false);
                return Done(result.Status, handle);
            }

            case AdminProposalActions.RolePermissions:
            {
                var applied = await administration.SetRolePermissionsAsync(
                    actor, realm, handle, Texts(payload, "permissions"), cancellationToken).ConfigureAwait(false);

                return applied
                    ? new AdminProposalOutcome(AdminProposalDecision.Ok)
                    : Failed($"No role has the id '{handle}' any more.");
            }

            case AdminProposalActions.ServiceAccountIssue:
            {
                var result = await administration.CreateServiceAccountAsync(
                    actor, realm, handle, Texts(payload, "scopes"), cancellationToken).ConfigureAwait(false);

                return result.Status is AdministrationStatus.Ok
                    ? new AdminProposalOutcome(AdminProposalDecision.Ok) { ClientId = result.ClientId, ClientSecret = result.Secret }
                    : Done(result.Status, handle);
            }

            case AdminProposalActions.AccountCreate:
            {
                var kind = Text(payload, "kind") is "service" ? AccountKind.Service : AccountKind.Person;

                var created = await administration.CreateAsync(
                    actor, realm, handle, Text(payload, "email"), Text(payload, "role"), kind, cancellationToken).ConfigureAwait(false);

                return new AdminProposalOutcome(AdminProposalDecision.Ok) { Password = created.Password };
            }

            case AdminProposalActions.AccountKind:
            {
                var kind = Text(payload, "kind") is "service" ? AccountKind.Service : AccountKind.Person;
                var result = await administration.SetKindAsync(actor, realm, handle, kind, cancellationToken).ConfigureAwait(false);

                return Done(result.Status, handle);
            }

            case AdminProposalActions.PasswordReset:
            {
                var result = await administration.ResetPasswordAsync(actor, realm, handle, cancellationToken).ConfigureAwait(false);

                return result.Status is AdministrationStatus.Ok
                    ? new AdminProposalOutcome(AdminProposalDecision.Ok) { Password = result.Password }
                    : Done(result.Status, handle);
            }

            case AdminProposalActions.Anonymise:
            {
                var result = await administration.AnonymiseAsync(actor, realm, handle, now, cancellationToken).ConfigureAwait(false);
                return Done(result.Status, handle);
            }

            default:
                return Failed($"'{proposal.Action}' is not a change this build can carry out.");
        }
    }

    private async Task ValidateAsync(
        RealmId realm, string action, string target, JsonObject payload, CancellationToken cancellationToken)
    {
        switch (action)
        {
            case AdminProposalActions.AccountCreate:
                if (await users.FindByUsernameAsync(realm, target, cancellationToken).ConfigureAwait(false) is not null)
                {
                    throw new AdminProposalException("handle_taken", $"An account with the handle '{target}' already exists.");
                }

                if (Text(payload, "kind") is { } kind && kind is not ("person" or "service"))
                {
                    throw new AdminProposalException("invalid_request", $"'{kind}' is not an account kind; use person or service.");
                }

                if (Text(payload, "role") is { } initial)
                {
                    await RequireRoleAsync(realm, initial, cancellationToken).ConfigureAwait(false);
                }

                return;

            case AdminProposalActions.RolePermissions:
                await RequireRoleAsync(realm, target, cancellationToken).ConfigureAwait(false);

                if (payload["permissions"] is not JsonArray)
                {
                    throw new AdminProposalException("invalid_request", "A change to a role's permissions carries the whole new list.");
                }

                return;
        }

        var account = await users.FindByUsernameAsync(realm, target, cancellationToken).ConfigureAwait(false)
            ?? throw new AdminProposalException("not_found", $"No account has the handle '{target}' in this directory.");

        switch (action)
        {
            case AdminProposalActions.RoleGrant:
            case AdminProposalActions.RoleRevoke:
            {
                var role = Text(payload, "role")
                    ?? throw new AdminProposalException("invalid_request", "A role change names the role.");

                await RequireRoleAsync(realm, role, cancellationToken).ConfigureAwait(false);

                var holds = account.Roles.Contains(role, StringComparer.Ordinal);

                if (action == AdminProposalActions.RoleGrant && holds)
                {
                    throw new AdminProposalException("no_change", $"'{target}' already holds '{role}'.");
                }

                if (action == AdminProposalActions.RoleRevoke && !holds)
                {
                    throw new AdminProposalException("no_change", $"'{target}' does not hold '{role}'.");
                }

                return;
            }

            case AdminProposalActions.ServiceAccountIssue:
                if (Texts(payload, "scopes").Count == 0)
                {
                    throw new AdminProposalException("invalid_request", "A service account names the scopes its tokens may carry.");
                }

                // The refusal the approval would meet, made here so nobody approves a request that was
                // never going to work. Rotating a client the account already has is not refused: see
                // UserAdministration.CreateServiceAccountAsync for why.
                if (account.Kind is not AccountKind.Service
                    && (clients is null
                        || await clients.FindByOwnerAsync(account.Subject, cancellationToken).ConfigureAwait(false) is null))
                {
                    throw new AdminProposalException(
                        "account_not_service",
                        $"'{target}' is a person, and a service client is only issued to an account marked a service. "
                        + "Propose its kind first (account.kind, or admin_propose_account_kind), have it approved, "
                        + "then ask for the client.");
                }

                return;

            case AdminProposalActions.AccountKind:
            {
                var kind = Text(payload, "kind")
                    ?? throw new AdminProposalException("invalid_request", "A kind change names the kind: person or service.");

                if (kind is not ("person" or "service"))
                {
                    throw new AdminProposalException("invalid_request", $"'{kind}' is not an account kind; use person or service.");
                }

                if ((kind is "service") == (account.Kind is AccountKind.Service))
                {
                    throw new AdminProposalException("no_change", $"'{target}' is already a {kind}.");
                }

                return;
            }
        }
    }

    private async Task RequireRoleAsync(RealmId realm, string id, CancellationToken cancellationToken)
    {
        if (roles is not null && await roles.FindAsync(realm, id, cancellationToken).ConfigureAwait(false) is null)
        {
            throw new AdminProposalException("no_such_role", $"This directory defines no role '{id}'.");
        }
    }

    private IAdminProposalStore Store =>
        store ?? throw new AdminProposalException(
            "no_proposal_store",
            "This deployment registered no IAdminProposalStore, so nothing can be proposed or approved. "
            + "AddBoltwayInMemoryStores and AddBoltwayEntityFrameworkStores both register one.");

    /// <summary>
    /// One audit line about a proposal, filed against the account it is about when that account exists, so
    /// "what has been done to this account" finds the request as well as the change.
    /// </summary>
    private async Task RecordAsync(
        Actor actor, string action, AdminProposal proposal, AdminAuditOutcome outcome, string detail,
        CancellationToken cancellationToken)
    {
        if (audit is null)
        {
            return;
        }

        var aboutAccount = proposal.Action != AdminProposalActions.RolePermissions;
        var account = aboutAccount
            ? await users.FindByUsernameAsync(proposal.Realm, proposal.Target, cancellationToken).ConfigureAwait(false)
            : null;

        await audit.RecordAsync(
            new AdminAuditEntry(
                _clock.GetUtcNow(),
                actor.Kind is ActorKind.Cli ? "cli" : "client",
                actor.Subject,
                actor.Client,
                action,
                proposal.Realm.OrDefault,
                account?.Subject,
                aboutAccount ? proposal.Target : null,
                outcome,
                actor.CorrelationId)
            {
                Detail = Truncate(aboutAccount ? detail : $"{detail} role={proposal.Target}"),
            },
            cancellationToken).ConfigureAwait(false);
    }

    private static AdminProposalOutcome Done(AdministrationStatus status, string handle) => status switch
    {
        AdministrationStatus.Ok => new AdminProposalOutcome(AdminProposalDecision.Ok),
        AdministrationStatus.NoSuchAccount => Failed($"No account has the handle '{handle}' any more."),
        AdministrationStatus.Gone => Failed($"The account '{handle}' was gone when the change ran."),
        AdministrationStatus.NotAService => Failed(
            $"'{handle}' is not marked a service, so it cannot be issued a service client; approve a kind change first."),
        _ => Failed($"The directory answered {status} for '{handle}'."),
    };

    private static AdminProposalOutcome Failed(string detail) =>
        new(AdminProposalDecision.Failed) { Detail = detail };

    private static string? Text(JsonObject payload, string name) =>
        payload[name] is JsonValue value && value.TryGetValue<string>(out var text) && text.Length > 0 ? text : null;

    private static List<string> Texts(JsonObject payload, string name) =>
        payload[name] is JsonArray array
            ? [.. array.OfType<JsonValue>()
                .Select(v => v.TryGetValue<string>(out var text) ? text : null)
                .OfType<string>()
                .Where(t => t.Length > 0)]
            : [];

    // The audit and the store both bound their detail column; a sentence cut short is better than a write
    // refused for its length after the change it describes was made.
    private static string? Truncate(string? detail) =>
        detail is { Length: > 256 } long_ ? long_[..256] : detail;

    private static string NewId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
}
