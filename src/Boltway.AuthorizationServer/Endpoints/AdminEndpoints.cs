using System.Text.Json;
using System.Text.Json.Serialization;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.Diagnostics;
using Boltway.OAuth.Primitives.Errors;
using Boltway.OAuth.Primitives.Ids;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Boltway.AuthorizationServer.Endpoints;

/// <summary>The administrative surface. E-25 to E-32.</summary>
/// <remarks>
/// <para>
/// <b>Mapped only when a deployment asks for it</b>, because an admin API on an authorization server
/// is the highest-value target in the system: a flaw here is not a leaked document, it is the
/// directory. A deployment managing accounts over ssh should not be serving this at all, and
/// "routed or absent" is <c>N-06</c> besides.
/// </para>
/// <para>
/// <b>Bearer only - <c>N-17</c>.</b> Every route here refuses a cookie principal, and an
/// architecture test asserts over the routing table that none of them carries a cookie scheme. The
/// reasoning is on <see cref="AdminAuthorization"/>; the short version is that the sign-in pages
/// share this origin, so a cookie-authenticated admin API turns any XSS on the login page into
/// takeover of everyone.
/// </para>
/// <para>
/// <b>What revoking sessions reaches, since two endpoints here claim to do it.</b> Revoking a
/// grant kills every refresh chain descended from it - the refresh handler loads the grant and
/// refuses when it is not active. It does <b>not</b> reach an access token already issued: those are
/// signed rather than looked up, and <c>IGrantStore.IsRevokedAsync</c>, which exists for a resource
/// server to consult, is called by nothing in this repository. The responses say counts and never
/// "signed out", because the gap is one access-token lifetime long and an operator acting on an
/// incident is the person who most needs to know that.
/// </para>
/// </remarks>
public static class AdminEndpoints
{
    /// <summary>Map the administrative endpoints.</summary>
    /// <param name="endpoints">The route builder.</param>
    public static IEndpointRouteBuilder MapAdministration(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        // Every route below answers a script in a page, which can use the status and nothing else.
        // X-43.
        var api = endpoints.ShedsOnStoreFailure(OAuthSurface.Administration, rendered: false);


        // No `.RequireAuthorization()` and no auth scheme on any of these. The gate is inside each
        // handler, and that is deliberate: an ASP.NET Core authorization policy authenticates
        // against whatever schemes it is told to, and "whichever scheme the host made default" is
        // how a cookie ends up authenticating this surface. The architecture test asserts the
        // absence, so adding one is a failing build rather than a review comment.
        api.MapGet(AuthorizationServerPaths.AdminUsers, ListUsersAsync)
            .AllowAnonymous().WithName("boltway-admin-user-list");

        api.MapGet(AuthorizationServerPaths.AdminUser, GetUserAsync)
            .AllowAnonymous().WithName("boltway-admin-user-get");

        api.MapPost(AuthorizationServerPaths.AdminUsers, PostUserAsync)
            .AllowAnonymous().WithName("boltway-admin-user-create");

        api.MapPatch(AuthorizationServerPaths.AdminUser, PatchUserAsync)
            .AllowAnonymous().WithName("boltway-admin-user-patch");

        api.MapPost(AuthorizationServerPaths.AdminUserPassword, PostPasswordAsync)
            .AllowAnonymous().WithName("boltway-admin-user-password");

        api.MapDelete(AuthorizationServerPaths.AdminUserSessions, DeleteSessionsAsync)
            .AllowAnonymous().WithName("boltway-admin-user-sessions");

        api.MapPost(AuthorizationServerPaths.AdminUserAnonymise, PostAnonymiseAsync)
            .AllowAnonymous().WithName("boltway-admin-user-anonymise");

        api.MapGet(AuthorizationServerPaths.AdminServiceAccounts, ListServiceAccountsAsync)
            .AllowAnonymous().WithName("boltway-admin-service-account-list");

        api.MapGet(AuthorizationServerPaths.AdminUserServiceAccount, GetServiceAccountAsync)
            .AllowAnonymous().WithName("AdminGetServiceAccount");

        api.MapPost(AuthorizationServerPaths.AdminUserServiceAccount, PostServiceAccountAsync)
            .AllowAnonymous().WithName("AdminPostServiceAccount");

        api.MapPatch(AuthorizationServerPaths.AdminUserServiceAccount, PatchServiceAccountAsync)
            .AllowAnonymous().WithName("AdminPatchServiceAccount");

        api.MapDelete(AuthorizationServerPaths.AdminUserServiceAccount, DeleteServiceAccountAsync)
            .AllowAnonymous().WithName("AdminDeleteServiceAccount");

        api.MapGet(AuthorizationServerPaths.AdminRoles, ListRolesAsync)
            .AllowAnonymous().WithName("boltway-admin-role-list");

        api.MapPost(AuthorizationServerPaths.AdminRoles, PostRoleAsync)
            .AllowAnonymous().WithName("boltway-admin-role-create");

        api.MapPatch(AuthorizationServerPaths.AdminRole, PatchRoleAsync)
            .AllowAnonymous().WithName("boltway-admin-role-patch");

        api.MapDelete(AuthorizationServerPaths.AdminRole, DeleteRoleAsync)
            .AllowAnonymous().WithName("boltway-admin-role-delete");

        api.MapGet(AuthorizationServerPaths.AdminGroups, ListGroupsAsync)
            .AllowAnonymous().WithName("boltway-admin-group-list");

        api.MapPost(AuthorizationServerPaths.AdminGroups, PostGroupAsync)
            .AllowAnonymous().WithName("boltway-admin-group-create");

        api.MapPatch(AuthorizationServerPaths.AdminGroup, PatchGroupAsync)
            .AllowAnonymous().WithName("boltway-admin-group-patch");

        api.MapGet(AuthorizationServerPaths.AdminGroupMembers, ListGroupMembersAsync)
            .AllowAnonymous().WithName("boltway-admin-group-member-list");

        api.MapGet(AuthorizationServerPaths.AdminGroupMembersFlattened, ListFlattenedGroupMembersAsync)
            .AllowAnonymous().WithName("boltway-admin-group-member-list-flattened");

        api.MapPost(AuthorizationServerPaths.AdminGroupMembers, PostGroupMemberAsync)
            .AllowAnonymous().WithName("boltway-admin-group-member-add");

        api.MapDelete(AuthorizationServerPaths.AdminGroupUserMember, DeleteGroupUserMemberAsync)
            .AllowAnonymous().WithName("boltway-admin-group-member-remove-user");

        api.MapDelete(AuthorizationServerPaths.AdminGroupGroupMember, DeleteGroupGroupMemberAsync)
            .AllowAnonymous().WithName("boltway-admin-group-member-remove-group");

        api.MapGet(AuthorizationServerPaths.AdminAudit, GetAuditAsync)
            .AllowAnonymous().WithName("boltway-admin-audit");

        api.MapGet(AuthorizationServerPaths.AdminProposals, ListProposalsAsync)
            .AllowAnonymous().WithName("boltway-admin-proposal-list");

        api.MapGet(AuthorizationServerPaths.AdminProposal, GetProposalAsync)
            .AllowAnonymous().WithName("boltway-admin-proposal-get");

        api.MapPost(AuthorizationServerPaths.AdminProposalApprove, ApproveProposalAsync)
            .AllowAnonymous().WithName("boltway-admin-proposal-approve");

        api.MapPost(AuthorizationServerPaths.AdminProposalReject, RejectProposalAsync)
            .AllowAnonymous().WithName("boltway-admin-proposal-reject");

        return endpoints;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // E-25  GET /admin/users
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A page of accounts, oldest first.
    /// </summary>
    /// <remarks>
    /// <b>Keyset, and the cursor is the last subject on the page.</b> <c>?after=<![CDATA[<subject>]]></c>
    /// rather than <c>?page=3</c>: subjects are ULIDs so ordering by subject is ordering by creation, and
    /// an offset would make the last page read every page before it - on the one table that grows
    /// for the life of the deployment, paged through exactly when somebody is trying to find
    /// something out.
    /// </remarks>
    private static async Task<IResult> ListUsersAsync(HttpContext http, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Read, out _) is { } refusal)
        {
            return refusal;
        }

        var limit = int.TryParse(http.Request.Query["limit"], out var requested)
            ? Math.Clamp(requested, 1, 200)
            : 50;

        var after = http.Request.Query["after"].ToString();

        var page = await Users(http).ListAsync(
            Realm(http),
            string.IsNullOrEmpty(after) ? null : SubjectId.FromStorage(after),
            limit,
            cancellationToken);

        // The cursor for the next call, or null when this page is the end. A total would be a second
        // query over the whole table for a number that is stale before it renders.
        return Results.Json(new UserPageView(
            [.. page.Select(AdminUserView.Of)],
            page.Count == limit ? page[^1].Subject.Value : null));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // E-26  GET /admin/users/{handle}
    // ─────────────────────────────────────────────────────────────────────────

    private static async Task<IResult> GetUserAsync(
        HttpContext http, string handle, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Read, out _) is { } refusal)
        {
            return refusal;
        }

        var account = await Users(http).FindByUsernameAsync(Realm(http), handle, cancellationToken);

        return account is null ? NotFound() : Results.Json(AdminUserView.Of(account));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // E-27  POST /admin/users
    // ─────────────────────────────────────────────────────────────────────────

    private static async Task<IResult> PostUserAsync(
        HttpContext http, CreateUserRequest? body, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal)
        {
            return refusal;
        }

        if (body is null || string.IsNullOrWhiteSpace(body.Handle))
        {
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", "A handle is required.");
        }

        var kind = AccountKind.Person;

        if (body.Kind is not null && !TryParseKind(body.Kind, out kind))
        {
            return UnknownKind(body.Kind);
        }

        try
        {
            var created = await Administration(http).CreateAsync(
                actor, Realm(http), body.Handle, body.Email, body.Role, kind, cancellationToken);

            // 201 with the password in the body, once. It is never stored in this form and there is
            // no endpoint that can show it again - the caller hands it to a person or loses it.
            return Results.Json(
                new CreatedUserView(
                    created.Subject.Value, created.Handle, created.Email, created.Role, created.Password)
                {
                    Kind = KindWire(created.Kind),
                },
                statusCode: StatusCodes.Status201Created);
        }
        catch (InvalidOperationException taken)
        {
            // The store's message, which already says accounts are add-only and why. 409 rather than
            // 400: the request was well-formed and the directory disagreed.
            return Problem(StatusCodes.Status409Conflict, "handle_taken", taken.Message);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // E-28  PATCH /admin/users/{handle}
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Change a role, an address, or whether the account may sign in.
    /// </summary>
    /// <remarks>
    /// <b>Absent means unchanged, and that is why every field is nullable with a sentinel.</b> A PATCH
    /// where a missing field meant "clear it" would turn "disable this account" into "disable it and
    /// remove its role and its email", which is the kind of thing discovered a week later. Clearing a
    /// role or an address is asked for explicitly with <c>"-"</c>, the same convention the CLI uses.
    /// </remarks>
    private static async Task<IResult> PatchUserAsync(
        HttpContext http, string handle, PatchUserRequest? body, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal)
        {
            return refusal;
        }

        if (body is null)
        {
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", "A body is required.");
        }

        // Both fields are accepted and `roles` is the general one. Sending both is refused rather
        // than ranked: they are two ways to say the same thing, and picking a winner would make
        // `{"role":"founder","roles":[]}` mean whichever this file checks first. Refused before any
        // write, because the check used to sit after `role` was applied and answered 400 for a
        // change that had already been saved.
        if (body.Role is not null && body.Roles is not null)
        {
            return Problem(
                StatusCodes.Status400BadRequest,
                "invalid_request",
                "Send `role` or `roles`, not both. They are two ways to set the same thing and there "
                + "is no correct way to merge them.");
        }

        // Parsed before any write, for the reason the check above gives: a refusal after `enabled`
        // had landed would answer 400 for a change that was saved.
        var kind = AccountKind.Person;

        if (body.Kind is not null && !TryParseKind(body.Kind, out kind))
        {
            return UnknownKind(body.Kind);
        }

        // Also before any write. Null leaves the name alone; "" clears it.
        string? displayName = null;

        if (body.DisplayName is not null
            && !UserAdministration.TryNormalizeDisplayName(body.DisplayName, out displayName))
        {
            return Problem(
                StatusCodes.Status400BadRequest,
                "invalid_request",
                $"display_name is at most {UserAdministration.MaxDisplayNameLength} characters, is not "
                + "blank and holds no control or direction-override characters. Send \"\" to clear it.");
        }

        var service = Administration(http);
        var realm = Realm(http);
        var applied = 0;

        // Before any write, like every refusal above.
        if ((body.Role is not null || body.Roles is not null)
            && await ProtectedRoleRefusalAsync(http, realm, handle, actor, body, cancellationToken) is { } guarded)
        {
            return guarded;
        }

        if (body.Role is not null)
        {
            var role = body.Role == "-" ? null : body.Role;
            var result = await service.SetRoleAsync(actor, realm, handle, role, cancellationToken);

            if (result.Status is AdministrationStatus.NoSuchAccount)
            {
                return NotFound();
            }

            if (result.Status is AdministrationStatus.Gone)
            {
                return Gone();
            }

            applied++;
        }

        if (body.Roles is not null)
        {
            try
            {
                var result = await service.SetRolesAsync(actor, realm, handle, body.Roles, cancellationToken);

                if (result.Status is AdministrationStatus.NoSuchAccount)
                {
                    return NotFound();
                }

                if (result.Status is AdministrationStatus.Gone)
                {
                    return Gone();
                }
            }
            catch (InvalidOperationException undefined)
            {
                // The store's message names the id that does not exist, which is the caller's next
                // move. 409 rather than 404: the account was found and the directory disagreed
                // about the role.
                return Problem(StatusCodes.Status409Conflict, "no_such_role", undefined.Message);
            }

            applied++;
        }

        if (body.Email is not null)
        {
            var email = body.Email == "-" ? null : body.Email;
            var result = await service.SetEmailAsync(
                actor, realm, handle, email, body.EmailVerified ?? false, cancellationToken);

            if (result.Status is AdministrationStatus.NoSuchAccount)
            {
                return NotFound();
            }

            if (result.Status is AdministrationStatus.Gone)
            {
                return Gone();
            }

            applied++;
        }

        if (body.Enabled is { } enabled)
        {
            var result = await service.SetEnabledAsync(
                actor, realm, handle, enabled, Clock(http).GetUtcNow(), cancellationToken);

            if (result.Status is AdministrationStatus.NoSuchAccount)
            {
                return NotFound();
            }

            if (result.Status is AdministrationStatus.Gone)
            {
                return Gone();
            }

            applied++;
        }

        if (body.Kind is not null)
        {
            var result = await service.SetKindAsync(actor, realm, handle, kind, cancellationToken);

            if (result.Status is AdministrationStatus.NoSuchAccount)
            {
                return NotFound();
            }

            if (result.Status is AdministrationStatus.Gone)
            {
                return Gone();
            }

            applied++;
        }

        if (body.DisplayName is not null)
        {
            var result = await service.SetDisplayNameAsync(actor, realm, handle, displayName, cancellationToken);

            if (result.Status is AdministrationStatus.NoSuchAccount)
            {
                return NotFound();
            }

            if (result.Status is AdministrationStatus.Gone)
            {
                return Gone();
            }

            applied++;
        }

        if (applied == 0)
        {
            // A PATCH that changed nothing is almost always a client sending a field this server does
            // not know about. Answering 200 would let it believe the change landed.
            return Problem(
                StatusCodes.Status400BadRequest,
                "invalid_request",
                "No known field was present. Send role, roles, email, enabled, kind or display_name.");
        }

        var account = await Users(http).FindByUsernameAsync(realm, handle, cancellationToken);

        return account is null ? NotFound() : Results.Json(AdminUserView.Of(account));
    }

    /// <summary>An account kind from its wire spelling: <c>person</c> or <c>service</c>, exactly.</summary>
    /// <remarks>
    /// Ordinal and exact, and not <see cref="Enum.TryParse{TEnum}(string, bool, out TEnum)"/>, which
    /// accepts <c>Service</c>, <c>1</c> and <c>" service"</c>. The value ends up in a claim that
    /// several resource servers compare to a constant, so there is one spelling for each kind and it
    /// is the one this accepts.
    /// </remarks>
    private static bool TryParseKind(string value, out AccountKind kind)
    {
        switch (value)
        {
            case "person":
                kind = AccountKind.Person;
                return true;

            case "service":
                kind = AccountKind.Service;
                return true;

            default:
                kind = AccountKind.Person;
                return false;
        }
    }

    /// <summary>The wire spelling of a kind, the inverse of <see cref="TryParseKind"/>.</summary>
    internal static string KindWire(AccountKind kind) => kind is AccountKind.Service ? "service" : "person";

    private static IResult UnknownKind(string value) => Problem(
        StatusCodes.Status400BadRequest,
        "invalid_request",
        $"'{value}' is not an account kind. Send \"person\" or \"service\", exactly.");

    /// <summary>
    /// The refusal when a service account's token would give or take away a protected role, or null.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Server-side because the client-side version protected nothing.</b> A script that refused to
    /// assign an administrative role stopped that script, and every other holder of a service
    /// account's secret could still send the same <c>PATCH</c>. The token's client is looked up rather
    /// than trusted: a client with an owner is a service account, and the token cannot say otherwise.
    /// </para>
    /// <para>
    /// A person's token is not refused, because that is the admin console - the place a protected role
    /// is meant to be assigned. An unknown handle answers null and falls through to the write's own
    /// <c>404</c>, so this adds no second way to ask whether an account exists.
    /// </para>
    /// </remarks>
    private static async Task<IResult?> ProtectedRoleRefusalAsync(
        HttpContext http, RealmId realm, string handle, Actor actor, PatchUserRequest body,
        CancellationToken cancellationToken)
    {
        var protectedRoles = http.RequestServices.GetRequiredService<AuthorizationServerOptions>().ProtectedRoles;

        if (protectedRoles.Count == 0
            || !await ProtectedRoleRules.IsServiceAccountAsync(
                http.RequestServices.GetService<IClientStore>(), actor.Client, cancellationToken))
        {
            return null;
        }

        if (await Users(http).FindByUsernameAsync(realm, handle, cancellationToken) is not { } account)
        {
            return null;
        }

        IReadOnlyList<string> after = body.Roles
            ?? (body.Role is null or "-" ? [] : [body.Role]);

        var touched = ProtectedRoleRules.Touched(protectedRoles, account.Roles, after);

        return touched.Count == 0
            ? null
            : Problem(
                StatusCodes.Status403Forbidden,
                "protected_role",
                $"A service account's token may not give or take away {string.Join(", ", touched)}: "
                + "it is a protected role. An administrator assigns it from a person's session. Nothing was changed.");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // E-29  POST /admin/users/{handle}/password
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Generate a new password. <b>It takes none.</b>
    /// </summary>
    /// <remarks>
    /// There is no request body, because <see cref="UserAdministration"/> has no parameter for a
    /// password and adding one here would mean deleting a line the CLI depends on. A chosen password
    /// arriving over HTTP lands in a proxy log, an access log and whatever traced the request.
    /// </remarks>
    private static async Task<IResult> PostPasswordAsync(
        HttpContext http, string handle, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal)
        {
            return refusal;
        }

        var reset = await Administration(http)
            .ResetPasswordAsync(actor, Realm(http), handle, cancellationToken);

        return reset.Status switch
        {
            AdministrationStatus.Ok =>
                Results.Json(new PasswordView(reset.Subject.Value, reset.Password!)),
            AdministrationStatus.NoSuchAccount => NotFound(),
            _ => Problem(
                StatusCodes.Status409Conflict,
                "gone",
                "The account was there a moment ago and is not now. Something else changed the "
                + "directory while this ran."),
        };
    }

    // ─────────────────────────────────────────────────────────────────────────
    // E-30  DELETE /admin/users/{handle}/sessions
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Revoke every grant this account holds.
    /// </summary>
    /// <remarks>
    /// <b>200 with a count, not 204.</b> How many were live is the thing the caller wants and cannot
    /// get any other way, and zero - "there was nothing to revoke" - is a different answer from "3
    /// sessions ended" that a no-content response would collapse. It is also what makes running this
    /// twice legible: the second call says zero.
    /// </remarks>
    private static async Task<IResult> DeleteSessionsAsync(
        HttpContext http, string handle, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal)
        {
            return refusal;
        }

        var result = await Administration(http).RevokeSessionsAsync(
            actor, Realm(http), handle, Clock(http).GetUtcNow(), cancellationToken);

        return result.Status switch
        {
            AdministrationStatus.Ok =>
                Results.Json(new SessionsRevokedView(result.Subject.Value!, result.Revoked)),
            AdministrationStatus.NoSuchAccount => NotFound(),
            _ => Gone(),
        };
    }

    // ─────────────────────────────────────────────────────────────────────────
    // E-31  POST /admin/users/{handle}/anonymise
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Anonymise an account. Irreversible, and it takes no body.
    /// </summary>
    /// <remarks>
    /// <b>No confirmation field, deliberately.</b> A <c>{"confirm": true}</c> in the body is a
    /// speed bump for a program and no protection at all - the thing that makes this hard to do by
    /// accident is that it is a distinct verb on a distinct path requiring <c>users:write</c>, not a
    /// flag somebody could pass to an update. What it does provide is a response that says what
    /// happened, so an accidental call is visible immediately rather than at the next sign-in.
    /// </remarks>
    private static async Task<IResult> PostAnonymiseAsync(
        HttpContext http, string handle, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal)
        {
            return refusal;
        }

        var result = await Administration(http).AnonymiseAsync(
            actor, Realm(http), handle, Clock(http).GetUtcNow(), cancellationToken);

        return result.Status switch
        {
            AdministrationStatus.Ok =>
                Results.Json(new AnonymisedView(result.Subject.Value!, result.Handle!, result.Revoked)),
            AdministrationStatus.NoSuchAccount => NotFound(),
            _ => Gone(),
        };
    }

    // ─────────────────────────────────────────────────────────────────────────
    // E-32  GET /admin/audit
    // ─────────────────────────────────────────────────────────────────────────

    private static async Task<IResult> GetAuditAsync(
        HttpContext http, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Read, out _) is { } refusal)
        {
            return refusal;
        }

        if (http.RequestServices.GetService<IAdminAuditStore>() is not { } audit)
        {
            // A deployment can run without an audit store - the service skips the entry rather than
            // refusing the operation. Saying so is better than an empty list, which reads as "nothing
            // has ever happened".
            return Problem(
                StatusCodes.Status501NotImplemented,
                "no_audit_store",
                "This deployment has no audit store registered, so no administrative action has been "
                + "recorded. Register an IAdminAuditStore.");
        }

        var limit = int.TryParse(http.Request.Query["limit"], out var requested)
            ? Math.Clamp(requested, 1, 500)
            : 100;

        var entries = await audit.ReadAsync(
            new AuditQuery(Realm(http), Limit: limit), cancellationToken);

        return Results.Json(entries.Select(AuditEntryView.Of).ToList());
    }

    // ─────────────────────────────────────────────────────────────────────────
    // E-54  /admin/proposals
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The proposals waiting for a decision, newest first.</summary>
    private static async Task<IResult> ListProposalsAsync(HttpContext http, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Read, out _) is { } refusal)
        {
            return refusal;
        }

        if (Proposals(http) is not { } proposals)
        {
            return NoProposalStore();
        }

        var limit = int.TryParse(http.Request.Query["limit"], out var requested) ? Math.Clamp(requested, 1, 200) : 50;
        var pending = await proposals.ListPendingAsync(Realm(http), limit, cancellationToken);

        return Results.Json(new ProposalListView([.. pending.Select(ProposalView.Of)]));
    }

    /// <summary>One proposal, in whatever status. Never a secret: none is stored.</summary>
    private static async Task<IResult> GetProposalAsync(HttpContext http, string id, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Read, out _) is { } refusal)
        {
            return refusal;
        }

        if (Proposals(http) is not { } proposals)
        {
            return NoProposalStore();
        }

        return await proposals.FindAsync(id, cancellationToken) is { } proposal
            ? Results.Json(ProposalView.Of(proposal))
            : NotFound();
    }

    /// <summary>Approve, carrying the change out; a minted credential is in this response and nowhere else.</summary>
    /// <remarks>
    /// <b>Not a service account, and not the client that asked.</b> Both are refused with 403 naming which,
    /// because each is the rule that keeps a request from approving itself: an agent proposes through its
    /// client, and a person approves through another.
    /// </remarks>
    private static async Task<IResult> ApproveProposalAsync(HttpContext http, string id, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal)
        {
            return refusal;
        }

        if (Proposals(http) is not { } proposals)
        {
            return NoProposalStore();
        }

        var outcome = await proposals.ApproveAsync(actor, id, cancellationToken);

        return outcome.Decision is AdminProposalDecision.Ok
            ? Results.Json(new ApprovedProposalView(ProposalView.Of(outcome.Proposal!))
            {
                ClientId = outcome.ClientId,
                ClientSecret = outcome.ClientSecret,
                Password = outcome.Password,
            })
            : Undecided(outcome);
    }

    /// <summary>Reject; nothing is changed.</summary>
    private static async Task<IResult> RejectProposalAsync(HttpContext http, string id, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal)
        {
            return refusal;
        }

        if (Proposals(http) is not { } proposals)
        {
            return NoProposalStore();
        }

        var outcome = await proposals.RejectAsync(actor, id, cancellationToken);

        return outcome.Decision is AdminProposalDecision.Ok
            ? Results.Json(ProposalView.Of(outcome.Proposal!))
            : Undecided(outcome);
    }

    private static IResult Undecided(AdminProposalOutcome outcome) => outcome.Decision switch
    {
        AdminProposalDecision.NotFound => NotFound(),
        AdminProposalDecision.NotPending => Problem(StatusCodes.Status409Conflict, "not_pending",
            $"This proposal was already decided: it is {Status(outcome.Proposal?.Status)}."),
        AdminProposalDecision.Expired => Problem(StatusCodes.Status410Gone, "expired",
            "This proposal expired before anybody decided it. Nothing was changed; ask again if it is still wanted."),
        AdminProposalDecision.SameClient => Problem(StatusCodes.Status403Forbidden, "same_client",
            "The client that asked for this change cannot decide it. Approve it from another client, such as the admin console."),
        AdminProposalDecision.ServiceAccount => Problem(StatusCodes.Status403Forbidden, "service_account",
            "A service account's token never decides a proposal. A person does, from their own session."),
        AdminProposalDecision.Failed => Problem(StatusCodes.Status409Conflict, "proposal_failed",
            "The proposal was approved and the change was then refused: " + outcome.Detail),
        AdminProposalDecision.NoStore => NoProposalStore(),
        _ => Problem(StatusCodes.Status500InternalServerError, "server_error", "The decision ended in a state this build does not know."),
    };

    private static IResult NoProposalStore() =>
        Problem(StatusCodes.Status501NotImplemented, "no_proposal_store",
            "This deployment has no proposal store registered, so nothing can be proposed or approved. Register an IAdminProposalStore.");

    // Resolved only when a store exists, so a deployment without one gets a sentence rather than a 500.
    private static AdminProposals? Proposals(HttpContext http) =>
        http.RequestServices.GetService<IAdminProposalStore>() is null
            ? null
            : http.RequestServices.GetRequiredService<AdminProposals>();

    internal static string Status(AdminProposalStatus? status) => status switch
    {
        AdminProposalStatus.Pending => "pending",
        AdminProposalStatus.Approved => "approved",
        AdminProposalStatus.Rejected => "rejected",
        AdminProposalStatus.Failed => "failed",
        _ => "unknown",
    };

    // ─────────────────────────────────────────────────────────────────────────
    // shared
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The refusal, or <see langword="null"/> when the caller may proceed.</summary>
    /// <remarks>
    /// <b>The three refusals are three different answers, and collapsing them would be wrong in both
    /// directions.</b> No principal is 401 with a challenge - the caller can fix it by
    /// authenticating. A cookie principal is 401 <i>without</i> inviting a retry with the same
    /// cookie, because no cookie will ever work here. Insufficient scope is 403: the caller is who
    /// they say and may not do this, and telling them to authenticate again would send them round a
    /// loop that cannot terminate.
    /// </remarks>
    private static IResult? Refuse(HttpContext http, string scope, out Actor actor) =>
        Refuse(http, [scope], out actor);

    /// <summary>
    /// The same gate for an endpoint that several scopes each allow - the role surface, where the
    /// narrow <c>roles:*</c> scope and the directory-wide <c>users:*</c> one are both enough.
    /// </summary>
    private static IResult? Refuse(HttpContext http, IReadOnlyList<string> anyOf, out Actor actor)
    {
        SecurityHeaders.Apply(http);

        var failure = AdminAuthorization.Check(http, anyOf, out var subject);

        if (failure is not AdminAuthorizationFailure.None)
        {
            // Logged here, with the correlation id, rather than through the rejection writer.
            //
            // A-09's requirement is that a refusal is visible and joinable - not that it travels
            // through one particular type - and this one is not an OAuth protocol error: it has no
            // row in the error table, no `error` code a client branches on, and no redirect. Minting
            // a table row for it would put an admin-API concern in the shared OAuth error surface.
            //
            // What matters is that it is not silent. A 401 on this endpoint is somebody probing the
            // directory with a cookie, or with a token minted for something else, and it never
            // reaches the audit log because it never reaches the service - so if it is not written
            // here it is written nowhere.
            http.RequestServices
                .GetService<Microsoft.Extensions.Logging.ILoggerFactory>()
                ?.CreateLogger("Boltway.AuthorizationServer.Admin")
                .LogWarning(
                    new Microsoft.Extensions.Logging.EventId(101, "AdminRefused"),
                    "Administrative request refused: {Failure}; scope={Scope}; path={Path}; "
                    + "correlation_id={CorrelationId}",
                    failure,
                    string.Join(' ', anyOf),
                    http.Request.Path.Value,
                    http.TraceIdentifier);
        }

        actor = new Actor(ActorKind.Client, subject.Value is null ? null : subject)
        {
            Client = http.User.FindFirst("client_id")?.Value,
            CorrelationId = http.TraceIdentifier,
        };

        return failure switch
        {
            AdminAuthorizationFailure.None => null,

            AdminAuthorizationFailure.Unauthenticated => Problem(
                StatusCodes.Status401Unauthorized,
                "unauthorized",
                "This endpoint requires an access token."),

            AdminAuthorizationFailure.CookiePrincipal => Problem(
                StatusCodes.Status401Unauthorized,
                "unauthorized",
                "This endpoint is bearer-only. A session cookie authenticates the sign-in pages and "
                + "never this surface, so that any flaw in a page cannot become a change to the "
                + "directory."),

            // Every scope that would have done, so a caller holding the wrong token is sent for
            // the narrowest grant that works rather than for the only name the message happened
            // to say.
            _ => Problem(
                StatusCodes.Status403Forbidden,
                "insufficient_scope",
                anyOf.Count == 1
                    ? $"This token does not carry the '{anyOf[0]}' scope."
                    : "This token does not carry any of the scopes that allow this: "
                      + string.Join(", ", anyOf.Select(s => $"'{s}'")) + "."),
        };
    }

    /// <summary>
    /// A refusal that says nothing about whether the handle exists.
    /// </summary>
    /// <remarks>
    /// The caller already holds <c>users:read</c> or <c>users:write</c>, so "does this account exist"
    /// is not a secret from them - this is 404 because it is a 404, not to hide anything.
    /// </remarks>
    private static IResult NotFound() =>
        Problem(StatusCodes.Status404NotFound, "no_such_account", "No account with that handle.");

    /// <summary>Found, then not there when the write ran.</summary>
    private static IResult Gone() =>
        Problem(
            StatusCodes.Status409Conflict,
            "gone",
            "The account was there a moment ago and is not now. Something else changed the "
            + "directory while this ran.");

    private static IResult Problem(int status, string error, string description) =>
        Results.Json(new ProblemView(error, description), statusCode: status);

    // ─────────────────────────────────────────────────────────────────────────
    // Roles
    // ─────────────────────────────────────────────────────────────────────────
    // E-52  GET /admin/service-accounts
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The service accounts among one page of accounts.</summary>
    /// <remarks>
    /// <b>Paged by the accounts it walks, not by the service accounts it finds</b>, because the walk is
    /// what costs: <c>?limit=</c> is how many accounts to read, and the answer says how many it read and
    /// where to resume. An empty list with a cursor means none among those accounts. The admin UI used
    /// to make this walk itself, one request per account; it is now one request per page.
    /// </remarks>
    private static async Task<IResult> ListServiceAccountsAsync(HttpContext http, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Read, out _) is { } refusal)
        {
            return refusal;
        }

        var limit = int.TryParse(http.Request.Query["limit"], out var requested)
            ? Math.Clamp(requested, 1, 200)
            : 100;

        var after = http.Request.Query["after"].ToString();

        var page = await Administration(http).ListServiceAccountsAsync(
            Realm(http),
            string.IsNullOrEmpty(after) ? null : SubjectId.FromStorage(after),
            limit,
            cancellationToken);

        return Results.Json(ServiceAccountPageView.Of(page));
    }

    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>Every role this realm defines.</summary>
    /// <remarks>
    /// Behind <c>roles:read</c> - or <c>users:read</c>, which covers everything here - rather than
    /// open. A role list is the directory's own vocabulary and says what the deployment can grant,
    /// which is not something an unauthenticated caller has any business enumerating - and it is
    /// the list an admin page renders as choices, so the page is already holding a scope for it.
    /// The narrow one exists so a credential can read the vocabulary without being able to read a
    /// single account.
    /// </remarks>
    private static async Task<IResult> ListRolesAsync(HttpContext http, CancellationToken cancellationToken)
    {
        if (Refuse(http, [AdminScopes.RolesRead, AdminScopes.Read], out _) is { } refusal) return refusal;

        var roles = await Administration(http).ListRolesAsync(Realm(http), cancellationToken);

        return Results.Json(new { roles = roles.Select(AdminRoleView.Of).ToList() });
    }

    /// <summary>Define a role.</summary>
    /// <summary>Whether this account has a service account, and what it may do.</summary>
    private static async Task<IResult> GetServiceAccountAsync(
        HttpContext http, string handle, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Read, out _) is { } refusal) return refusal;

        var (account, client) = await Administration(http)
            .FindServiceAccountAsync(Realm(http), handle, cancellationToken);

        if (account is null) return NotFound();

        // 200 with a null body rather than 404 when the account exists and holds none. The question
        // "does this person have one" has the answer "no", and a 404 would say "no such person".
        return client is null
            ? Results.Json<AdminServiceAccountView?>(null)
            : Results.Json(AdminServiceAccountView.Of(client));
    }

    /// <summary>Create the service account, or rotate its secret.</summary>
    /// <remarks>
    /// <b>The response carries the plaintext secret and is the only time it exists.</b> It is not
    /// stored, so it cannot be fetched again - a caller that does not show it has destroyed it, and
    /// the recovery is to POST again, which rotates rather than refusing.
    /// </remarks>
    private static async Task<IResult> PostServiceAccountAsync(
        HttpContext http, string handle, CreateServiceAccountRequest? body,
        CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal) return refusal;

        try
        {
            var result = await Administration(http).CreateServiceAccountAsync(
                actor, Realm(http), handle, body?.Scopes ?? [], cancellationToken);

            if (result.Status is AdministrationStatus.NoSuchAccount) return NotFound();

            // 409 rather than 400, as for a taken handle: the request is well-formed and the
            // directory's state disagrees with it. The description names the way out, because an
            // administrator who reads only this line has to know what to do next.
            if (result.Status is AdministrationStatus.NotAService)
            {
                return Problem(
                    StatusCodes.Status409Conflict,
                    "account_not_service",
                    $"'{handle}' is a person, and a service client is only issued to an account marked a "
                    + "service: its tokens would not say so, and a resource server that provisions on "
                    + "that would treat them as an ordinary user. Set its kind to service first - PATCH "
                    + "/admin/users/{handle} with {\"kind\":\"service\"}, or the admin_propose_account_kind "
                    + "tool, which a person approves.");
            }

            return Results.Json(
                new CreatedServiceAccountView(result.ClientId!, result.Secret!),
                statusCode: StatusCodes.Status201Created);
        }
        catch (ArgumentException malformed)
        {
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", malformed.Message);
        }
    }

    /// <summary>Turn it off or back on.</summary>
    private static async Task<IResult> PatchServiceAccountAsync(
        HttpContext http, string handle, PatchServiceAccountRequest? body,
        CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal) return refusal;

        if (body is null || (body.Enabled is null && body.Scopes is null))
        {
            return Problem(
                StatusCodes.Status400BadRequest,
                "invalid_request",
                "Send `enabled` (true or false), `scopes` (the whole new list), or both.");
        }

        var service = Administration(http);

        // Scopes first, because they are the half that can be refused for what was sent. A body
        // carrying both must not flip the switch and then answer 400 for the scopes: that is a
        // refusal that had already written, which is the defect PatchUserAsync above documents
        // having had.
        if (body.Scopes is { } scopes)
        {
            try
            {
                var changed = await service
                    .SetServiceAccountScopesAsync(actor, Realm(http), handle, scopes, cancellationToken);

                if (changed.Status is AdministrationStatus.NoSuchAccount)
                {
                    return NotFound();
                }
            }
            catch (ArgumentException malformed)
            {
                return Problem(StatusCodes.Status400BadRequest, "invalid_request", malformed.Message);
            }
        }

        if (body.Enabled is { } enabled)
        {
            var result = await service
                .SetServiceAccountEnabledAsync(actor, Realm(http), handle, enabled, cancellationToken);

            if (result.Status is AdministrationStatus.NoSuchAccount)
            {
                return NotFound();
            }
        }

        return Results.NoContent();
    }

    /// <summary>Remove it. The credential is gone; tokens already issued are not.</summary>
    private static async Task<IResult> DeleteServiceAccountAsync(
        HttpContext http, string handle, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal) return refusal;

        var result = await Administration(http)
            .DeleteServiceAccountAsync(actor, Realm(http), handle, cancellationToken);

        return result.Status is AdministrationStatus.NoSuchAccount ? NotFound() : Results.NoContent();
    }

    private static async Task<IResult> PostRoleAsync(
        HttpContext http, CreateRoleRequest? body, CancellationToken cancellationToken)
    {
        // roles:write or users:write - the narrow scope is a narrower domain, not a lesser danger;
        // AdminScopes has the argument. The same pair gates the two mutations below.
        if (Refuse(http, [AdminScopes.RolesWrite, AdminScopes.Write], out var actor) is { } refusal)
        {
            return refusal;
        }

        if (body is null || string.IsNullOrWhiteSpace(body.Id))
        {
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", "A role needs an `id`.");
        }

        try
        {
            var role = await Administration(http).CreateRoleAsync(
                actor, Realm(http), body.Id, body.Name, body.Permissions ?? [], cancellationToken);

            return Results.Json(AdminRoleView.Of(role), statusCode: StatusCodes.Status201Created);
        }
        catch (ArgumentException malformed)
        {
            // RoleDefinition's own rules - blank, too long, or carrying whitespace. 400 rather than
            // 409: the request is wrong, not the directory's state.
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", malformed.Message);
        }
        catch (InvalidOperationException taken)
        {
            // The store's message, which already says roles are add-only and why. 409 for the same
            // reason a taken handle is: the request was well-formed and the directory disagreed.
            return Problem(StatusCodes.Status409Conflict, "role_exists", taken.Message);
        }
    }

    /// <summary>Reword a role, or replace what it stands for.</summary>
    /// <remarks>
    /// Absent means unchanged, the same convention <c>PATCH /admin/users/{handle}</c> uses. There is
    /// no clearing sentinel for permissions because an empty list already says it: a role that
    /// stands for nothing is a legitimate thing to define, unlike an account with no address.
    /// </remarks>
    private static async Task<IResult> PatchRoleAsync(
        HttpContext http, string id, PatchRoleRequest? body, CancellationToken cancellationToken)
    {
        if (Refuse(http, [AdminScopes.RolesWrite, AdminScopes.Write], out var actor) is { } refusal)
        {
            return refusal;
        }

        if (body is null)
        {
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", "No body.");
        }

        var service = Administration(http);
        var realm = Realm(http);
        var applied = 0;

        if (body.Name is { Length: > 0 })
        {
            if (!await service.SetRoleNameAsync(actor, realm, id, body.Name, cancellationToken))
            {
                return NotFound();
            }

            applied++;
        }

        if (body.Permissions is not null)
        {
            try
            {
                if (!await service.SetRolePermissionsAsync(actor, realm, id, body.Permissions, cancellationToken))
                {
                    return NotFound();
                }
            }
            catch (ArgumentException malformed)
            {
                return Problem(StatusCodes.Status400BadRequest, "invalid_request", malformed.Message);
            }

            applied++;
        }

        if (applied == 0)
        {
            // The same refusal the user patch makes, and for the same reason: a PATCH that changed
            // nothing is almost always a client sending a field this server does not know about,
            // and answering 200 would let it believe the change landed.
            return Problem(
                StatusCodes.Status400BadRequest, "invalid_request", "No known field was present. Send name or permissions.");
        }

        var role = await service.FindRoleAsync(realm, id, cancellationToken);

        return role is null ? NotFound() : Results.Json(AdminRoleView.Of(role));
    }

    /// <summary>Remove a role, and every assignment of it.</summary>
    private static async Task<IResult> DeleteRoleAsync(
        HttpContext http, string id, CancellationToken cancellationToken)
    {
        if (Refuse(http, [AdminScopes.RolesWrite, AdminScopes.Write], out var actor) is { } refusal)
        {
            return refusal;
        }

        return await Administration(http).DeleteRoleAsync(actor, Realm(http), id, cancellationToken)
            ? Results.NoContent()
            : NotFound();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // E-56  Groups
    // ─────────────────────────────────────────────────────────────────────────
    //
    // Behind users:read and users:write, not a narrow pair of their own. A group's members are
    // accounts, so listing them reads the directory, and changing them changes what every member's
    // next token says - the same weight as assigning a role, which users:write already carries.

    /// <summary>Every group this realm defines.</summary>
    private static async Task<IResult> ListGroupsAsync(HttpContext http, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Read, out _) is { } refusal) return refusal;

        var groups = await Administration(http).ListGroupsAsync(Realm(http), cancellationToken);

        return Results.Json(new { groups = groups.Select(AdminGroupView.Of).ToList() });
    }

    /// <summary>Define a group.</summary>
    private static async Task<IResult> PostGroupAsync(
        HttpContext http, CreateGroupRequest? body, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal) return refusal;

        if (body is null || string.IsNullOrWhiteSpace(body.Name))
        {
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", "A group needs a `name`.");
        }

        try
        {
            var group = await Administration(http).CreateGroupAsync(
                actor, Realm(http), body.Name, body.DisplayName, cancellationToken);

            return Results.Json(AdminGroupView.Of(group), statusCode: StatusCodes.Status201Created);
        }
        catch (ArgumentException malformed)
        {
            // GroupDefinition's own rules: blank, too long, or a name carrying whitespace.
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", malformed.Message);
        }
        catch (InvalidOperationException taken)
        {
            // The store's message, which says groups are add-only and why.
            return Problem(StatusCodes.Status409Conflict, "group_exists", taken.Message);
        }
    }

    /// <summary>Reword a group. The name is not a field: it never changes.</summary>
    private static async Task<IResult> PatchGroupAsync(
        HttpContext http, string name, PatchGroupRequest? body, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal) return refusal;

        if (body?.DisplayName is not { Length: > 0 } displayName)
        {
            // The same refusal the other patches make: a PATCH that changed nothing is almost always
            // a client sending a field this server does not know, and 200 would say it landed.
            return Problem(StatusCodes.Status400BadRequest, "invalid_request",
                "No known field was present. Send display_name; a group's name never changes.");
        }

        var service = Administration(http);
        var realm = Realm(http);

        try
        {
            if (!await service.SetGroupDisplayNameAsync(actor, realm, name, displayName, cancellationToken))
            {
                return NoSuchGroup();
            }
        }
        catch (ArgumentException malformed)
        {
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", malformed.Message);
        }

        var group = await service.FindGroupAsync(realm, name, cancellationToken);

        return group is null ? NoSuchGroup() : Results.Json(AdminGroupView.Of(group));
    }

    /// <summary>A group's direct members: accounts by handle, then groups by name.</summary>
    private static async Task<IResult> ListGroupMembersAsync(
        HttpContext http, string name, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Read, out _) is { } refusal) return refusal;

        var members = await Administration(http).ListGroupMembersAsync(Realm(http), name, cancellationToken);

        return members is null
            ? NoSuchGroup()
            : Results.Json(new { members = members.Select(AdminGroupMemberView.Of).ToList() });
    }

    /// <summary>
    /// Who is in a group once nesting is opened: a handle and whether the account is active, and
    /// nothing else about anyone.
    /// </summary>
    /// <remarks>
    /// <c>groups:members:read</c> <b>or</b> <c>users:read</c>, the narrow-or-broad pair the role
    /// endpoints use. The narrow scope exists for a resource server that needs to know who is in a
    /// group and has no business reading the directory, so the projection is deliberately not
    /// <see cref="AdminGroupMemberView"/>: no subject, no email, no role, and no group names.
    /// </remarks>
    private static async Task<IResult> ListFlattenedGroupMembersAsync(
        HttpContext http, string name, CancellationToken cancellationToken)
    {
        if (Refuse(http, [AdminScopes.GroupMembersRead, AdminScopes.Read], out _) is { } refusal) return refusal;

        var members = await Administration(http)
            .ListFlattenedGroupMembersAsync(Realm(http), name, cancellationToken);

        return members is null
            ? NoSuchGroup()
            : Results.Json(new FlattenedGroupMembersView(
                name, members.Select(m => new FlattenedGroupMemberView(m.Handle, m.Active)).ToList()));
    }

    /// <summary>Add an account or a group to a group.</summary>
    /// <remarks>
    /// 200 with the outcome rather than 201, because adding a member that is already there is a
    /// success that created nothing - and a retried request must converge rather than fail.
    /// </remarks>
    private static async Task<IResult> PostGroupMemberAsync(
        HttpContext http, string name, AddGroupMemberRequest? body, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal) return refusal;

        // One or the other, refused rather than ranked when both arrive - the rule PATCH
        // /admin/users applies to `role` and `roles`, for the same reason.
        if (body is null
            || (body.User is { Length: > 0 }) == (body.Group is { Length: > 0 }))
        {
            return Problem(StatusCodes.Status400BadRequest, "invalid_request",
                "Send `user` (an account's handle) or `group` (a group's name), not both and not neither.");
        }

        var (kind, reference) = body.User is { Length: > 0 } handle
            ? (GroupMemberKind.User, handle)
            : (GroupMemberKind.Group, body.Group!);

        try
        {
            var result = await Administration(http).AddGroupMemberAsync(
                actor, Realm(http), name, kind, reference, cancellationToken);

            return MemberOutcome(result);
        }
        catch (ArgumentException malformed)
        {
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", malformed.Message);
        }
    }

    /// <summary>Remove an account from a group.</summary>
    private static Task<IResult> DeleteGroupUserMemberAsync(
        HttpContext http, string name, string handle, CancellationToken cancellationToken) =>
        RemoveGroupMemberAsync(http, name, GroupMemberKind.User, handle, cancellationToken);

    /// <summary>Remove a group from a group.</summary>
    private static Task<IResult> DeleteGroupGroupMemberAsync(
        HttpContext http, string name, string member, CancellationToken cancellationToken) =>
        RemoveGroupMemberAsync(http, name, GroupMemberKind.Group, member, cancellationToken);

    private static async Task<IResult> RemoveGroupMemberAsync(
        HttpContext http, string name, GroupMemberKind kind, string reference, CancellationToken cancellationToken)
    {
        if (Refuse(http, AdminScopes.Write, out var actor) is { } refusal) return refusal;

        try
        {
            var result = await Administration(http).RemoveGroupMemberAsync(
                actor, Realm(http), name, kind, reference, cancellationToken);

            return result.Status is GroupMemberChangeStatus.Removed ? Results.NoContent() : MemberOutcome(result);
        }
        catch (ArgumentException malformed)
        {
            return Problem(StatusCodes.Status400BadRequest, "invalid_request", malformed.Message);
        }
    }

    /// <summary>A membership change, as a status and a body.</summary>
    /// <remarks>
    /// <b>Each absence is named as what is absent</b>, because three different things can be missing
    /// from one request - the group in the path, the account named, the group named - and a bare 404
    /// would leave the caller guessing which. A member group that does not exist answers
    /// <c>no_such_group</c> like the path's: it is the same fact about the same table.
    /// </remarks>
    private static IResult MemberOutcome(GroupMemberChangeResult result) => result.Status switch
    {
        GroupMemberChangeStatus.Added => Results.Json(new { status = "added" }),
        GroupMemberChangeStatus.AlreadyMember => Results.Json(new { status = "already_member" }),
        GroupMemberChangeStatus.Removed => Results.Json(new { status = "removed" }),
        GroupMemberChangeStatus.NotMember => Problem(StatusCodes.Status404NotFound, "not_member",
            "That is not a direct member of this group. Nothing was changed."),
        GroupMemberChangeStatus.NoSuchGroup => NoSuchGroup(),
        GroupMemberChangeStatus.NoSuchMemberGroup => Problem(StatusCodes.Status404NotFound, "no_such_group",
            "No group with the name given as the member."),
        GroupMemberChangeStatus.NoSuchAccount => NotFound(),
        GroupMemberChangeStatus.Cycle => Results.Json(
            new GroupCycleView(
                "group_cycle",
                "Adding it would make a group contain itself: " + string.Join(" > ", result.Cycle)
                + ". Nothing was changed; remove one of those memberships first.",
                result.Cycle),
            statusCode: StatusCodes.Status409Conflict),
        _ => Problem(StatusCodes.Status500InternalServerError, "server_error",
            "The change ended in a state this build does not know."),
    };

    private static IResult NoSuchGroup() =>
        Problem(StatusCodes.Status404NotFound, "no_such_group", "No group with that name.");

    private static IUserStore Users(HttpContext http) =>
        http.RequestServices.GetRequiredService<IUserStore>();

    private static UserAdministration Administration(HttpContext http) =>
        http.RequestServices.GetRequiredService<UserAdministration>();

    private static TimeProvider Clock(HttpContext http) =>
        http.RequestServices.GetRequiredService<TimeProvider>();

    private static RealmId Realm(HttpContext http) =>
        http.RequestServices.GetRequiredService<AuthorizationServerOptions>().Realm;
}

/// <summary>What a create request may say.</summary>
/// <param name="Handle">What they will type at the login page.</param>
/// <param name="Email">Their address, or null.</param>
/// <param name="Role">What its tokens should claim, or null. Every one the account holds, in id order.</param>
/// <remarks>
/// <b>No password field, and its absence is the control.</b> The service generates one and has no
/// parameter for anything else; a field here would be the first half of adding one there.
/// </remarks>
public sealed record CreateUserRequest(
    [property: JsonPropertyName("handle")] string Handle,
    [property: JsonPropertyName("email")] string? Email = null,
    [property: JsonPropertyName("role")] string? Role = null)
{
    /// <summary>
    /// <c>"person"</c> or <c>"service"</c>, exactly, or null for a person. Anything else is refused
    /// before the account is created.
    /// </summary>
    /// <remarks>An init-only property, so the positional constructor of 0.5.x still links.</remarks>
    [JsonPropertyName("kind")]
    public string? Kind { get; init; }
}

/// <summary>What to create a service account with.</summary>
/// <param name="Scopes">
/// Exactly what its tokens will carry. Required, and not derivable.
/// </param>
/// <remarks>
/// A role holds <i>permissions</i> in the resource server's vocabulary and a token carries
/// <i>scopes</i> in OAuth's; nothing maps one to the other, so this cannot default from the owner's
/// roles and the caller names them.
/// </remarks>
public sealed record CreateServiceAccountRequest(
    [property: JsonPropertyName("scopes")] IReadOnlyList<string>? Scopes = null);

/// <summary>What to change about a service account, leaving its credential alone.</summary>
/// <param name="Enabled">True to allow it to obtain tokens, false to stop. Absent is unchanged.</param>
/// <remarks>
/// Neither field touches the secret. Issuing a new one is <c>POST</c>, which is its own act.
/// </remarks>
public sealed record PatchServiceAccountRequest(
    [property: JsonPropertyName("enabled")] bool? Enabled = null)
{
    /// <summary>
    /// The scopes it holds from now on, replacing the ones it held. Absent is unchanged.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The whole new set rather than a delta, the same shape creation takes, so what a caller
    /// sends is what the next token carries and there is no order of adds and removes to get
    /// wrong. An empty array is refused rather than read as "none": a service account with no
    /// scope cannot obtain a token, and the way to stop one is <see cref="Enabled"/>.
    /// </para>
    /// <para>
    /// A property rather than a second constructor parameter, because the constructor is in the
    /// published surface and a parameter added to it is a removed signature to anything compiled
    /// against the release before.
    /// </para>
    /// </remarks>
    [JsonPropertyName("scopes")]
    public IReadOnlyList<string>? Scopes { get; init; }
}

/// <summary>A service account, as the admin API returns it.</summary>
/// <param name="ClientId">What it presents as.</param>
/// <param name="Scopes">Exactly what its tokens carry.</param>
/// <param name="Enabled">Whether it may obtain tokens.</param>
/// <remarks>
/// <b>No secret, ever.</b> Only the digest is stored and even that stays here - an API returning a
/// credential's shadow makes every reader of its logs a candidate for an offline attack, the same
/// rule <see cref="AdminUserView"/> follows for password hashes.
/// </remarks>
public sealed record AdminServiceAccountView(
    [property: JsonPropertyName("client_id")] string ClientId,
    [property: JsonPropertyName("scopes")] IReadOnlyList<string> Scopes,
    [property: JsonPropertyName("enabled")] bool Enabled)
{
    /// <summary>Project a client for the wire.</summary>
    /// <param name="client">The client.</param>
    public static AdminServiceAccountView Of(ClientRecord client)
    {
        ArgumentNullException.ThrowIfNull(client);

        return new AdminServiceAccountView(
            client.ClientId.Value ?? string.Empty, client.AllowedScopes.Values, client.IsEnabled);
    }
}

/// <summary>A service account just created, with the one copy of its secret.</summary>
/// <param name="ClientId">What it presents as.</param>
/// <param name="Secret">
/// The plaintext, <b>which exists only in this response</b>. Not stored, not recoverable, and
/// rotated by POSTing again.
/// </param>
public sealed record CreatedServiceAccountView(
    [property: JsonPropertyName("client_id")] string ClientId,
    [property: JsonPropertyName("client_secret")] string Secret);

/// <summary>A role to define.</summary>
/// <param name="Id">The immutable id a token will carry. Matched ordinally and exactly.</param>
/// <param name="Name">What to call it. Defaults to the id when absent.</param>
/// <param name="Permissions">What it stands for, in the resource server's vocabulary.</param>
public sealed record CreateRoleRequest(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("name")] string? Name = null,
    [property: JsonPropertyName("permissions")] IReadOnlyList<string>? Permissions = null);

/// <summary>A group to define.</summary>
/// <param name="Name">The name a token will carry. Matched ordinally and exactly, and never changed.</param>
/// <param name="DisplayName">What to call it. Defaults to the name when absent.</param>
public sealed record CreateGroupRequest(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("display_name")] string? DisplayName = null);

/// <summary>What a group patch may change: its display name, and nothing else.</summary>
/// <param name="DisplayName">The new display name.</param>
public sealed record PatchGroupRequest(
    [property: JsonPropertyName("display_name")] string? DisplayName = null);

/// <summary>A member to add: an account by handle, or a group by name. Exactly one.</summary>
/// <param name="User">An account's handle. A service account is an account.</param>
/// <param name="Group">A group's name.</param>
public sealed record AddGroupMemberRequest(
    [property: JsonPropertyName("user")] string? User = null,
    [property: JsonPropertyName("group")] string? Group = null);

/// <summary>A group, as the admin API returns it.</summary>
/// <param name="Name">What a token carries.</param>
/// <param name="DisplayName">What a person reads.</param>
public sealed record AdminGroupView(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("display_name")] string DisplayName)
{
    /// <summary>Project a group for the wire.</summary>
    /// <param name="group">The group.</param>
    public static AdminGroupView Of(GroupDefinition group)
    {
        ArgumentNullException.ThrowIfNull(group);

        return new AdminGroupView(group.Name, group.DisplayName);
    }
}

/// <summary>One direct member of a group, as the admin API returns it.</summary>
/// <param name="Kind"><c>user</c> or <c>group</c>.</param>
/// <param name="Subject">An account's subject; null for a group.</param>
/// <param name="Handle">An account's current handle; null for a group, or for an account the directory no longer holds.</param>
/// <param name="Name">A group's name; null for an account.</param>
public sealed record AdminGroupMemberView(
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("subject")] string? Subject,
    [property: JsonPropertyName("handle")] string? Handle,
    [property: JsonPropertyName("name")] string? Name)
{
    /// <summary>Project a member for the wire.</summary>
    /// <param name="listing">The member, with its handle when it is an account.</param>
    public static AdminGroupMemberView Of(GroupMemberListing listing)
    {
        ArgumentNullException.ThrowIfNull(listing);

        return listing.Member.Kind is GroupMemberKind.Group
            ? new AdminGroupMemberView("group", null, null, listing.Member.Id)
            : new AdminGroupMemberView("user", listing.Member.Id, listing.Handle, null);
    }
}

/// <summary>A group's members with nesting opened, as the admin API returns them.</summary>
/// <param name="Group">The group's name.</param>
/// <param name="Members">Each account once, ordered by handle.</param>
public sealed record FlattenedGroupMembersView(
    [property: JsonPropertyName("group")] string Group,
    [property: JsonPropertyName("members")] IReadOnlyList<FlattenedGroupMemberView> Members);

/// <summary>One account in a flattened group: its handle and whether it can sign in.</summary>
/// <param name="Handle">The account's current handle.</param>
/// <param name="Active"><see langword="false"/> for a disabled account.</param>
public sealed record FlattenedGroupMemberView(
    [property: JsonPropertyName("handle")] string Handle,
    [property: JsonPropertyName("active")] bool Active);

/// <summary>The refusal of a membership that would make a loop.</summary>
/// <param name="Error"><c>group_cycle</c>.</param>
/// <param name="Description">The sentence, naming the chain.</param>
/// <param name="Cycle">The chain, from the group being added to back round to itself.</param>
public sealed record GroupCycleView(
    [property: JsonPropertyName("error")] string Error,
    [property: JsonPropertyName("error_description")] string Description,
    [property: JsonPropertyName("cycle")] IReadOnlyList<string> Cycle);

/// <summary>What a role patch may change. Absent means unchanged.</summary>
/// <param name="Name">The new name, or null to leave it alone.</param>
/// <param name="Permissions">
/// The new permissions, replacing all of them, or null to leave them alone. An empty list is a role
/// that stands for nothing, which is a thing a directory may legitimately hold - so there is no
/// clearing sentinel here, unlike an address.
/// </param>
public sealed record PatchRoleRequest(
    [property: JsonPropertyName("name")] string? Name = null,
    [property: JsonPropertyName("permissions")] IReadOnlyList<string>? Permissions = null);

/// <summary>A role, as the admin API returns it.</summary>
/// <param name="Id">What a token carries.</param>
/// <param name="Name">What a person reads.</param>
/// <param name="Permissions">What it stands for, in id order.</param>
public sealed record AdminRoleView(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("permissions")] IReadOnlyList<string> Permissions)
{
    /// <summary>Project a role for the wire.</summary>
    /// <param name="role">The role.</param>
    public static AdminRoleView Of(RoleDefinition role)
    {
        ArgumentNullException.ThrowIfNull(role);

        return new AdminRoleView(
            role.Id, role.Name, [.. role.Permissions.Order(StringComparer.Ordinal)]);
    }
}

/// <summary>What a patch may change. Absent means unchanged; <c>"-"</c> means cleared.</summary>
/// <param name="Role">The new role, <c>"-"</c> to clear, or null to leave alone.</param>
/// <param name="Roles">
/// Every role the account should hold, replacing all of them, or null to leave them alone. An empty
/// list clears them, which is what <c>"-"</c> means on the single-valued field. Sending both is
/// refused rather than ranked.
/// </param>
/// <param name="Email">The new address, <c>"-"</c> to clear, or null to leave alone.</param>
/// <param name="EmailVerified">Whether the address has been proven. Only read with an address.</param>
/// <param name="Enabled">Whether the account may sign in, or null to leave alone.</param>
public sealed record PatchUserRequest(
    [property: JsonPropertyName("role")] string? Role = null,
    [property: JsonPropertyName("roles")] IReadOnlyList<string>? Roles = null,
    [property: JsonPropertyName("email")] string? Email = null,
    [property: JsonPropertyName("email_verified")] bool? EmailVerified = null,
    [property: JsonPropertyName("enabled")] bool? Enabled = null)
{
    /// <summary>
    /// <c>"person"</c> or <c>"service"</c>, exactly, or null to leave it alone. Anything else is
    /// refused before any field of the patch is written.
    /// </summary>
    /// <remarks>An init-only property, so the positional constructor of 0.5.x still links.</remarks>
    [JsonPropertyName("kind")]
    public string? Kind { get; init; }

    /// <summary>
    /// The name the account is shown by, <c>""</c> to clear it, or null to leave it alone.
    /// </summary>
    /// <remarks>
    /// An init-only property, so the positional constructor still links. Unlike <c>role</c> and
    /// <c>email</c>, clearing is the empty string and not <c>"-"</c>: a name is free text, and the
    /// form a person types it into has an empty field, not a dash, for "none". Refused before any
    /// field of the patch is written when it is blank, too long or holds control characters.
    /// </remarks>
    [JsonPropertyName("display_name")]
    public string? DisplayName { get; init; }
}

/// <summary>An account, as the admin API returns it.</summary>
/// <remarks>
/// <b>No password hash, ever.</b> Not the stored value and not its length: a hash is a credential's
/// shadow, and an API that returns one has made every reader of its logs a candidate for an offline
/// attack.
/// </remarks>
/// <param name="Subject">The <c>sub</c>.</param>
/// <param name="Handle">What they type at the login page.</param>
/// <param name="Realm">Which directory.</param>
/// <param name="Email">Their address, if any.</param>
/// <param name="EmailVerified">Whether it has been proven.</param>
/// <param name="Roles">What its tokens claim. Every one the account holds, in id order.</param>
/// <param name="DisabledAt">When it was disabled, if it is.</param>
/// <param name="HasPassword">Whether a local password exists at all - not what it is.</param>
public sealed record AdminUserView(
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("handle")] string Handle,
    [property: JsonPropertyName("realm")] string Realm,
    [property: JsonPropertyName("email")] string? Email,
    [property: JsonPropertyName("email_verified")] bool EmailVerified,
    [property: JsonPropertyName("role")] IReadOnlyList<string> Roles,
    [property: JsonPropertyName("disabled_at")] DateTimeOffset? DisabledAt,
    [property: JsonPropertyName("has_password")] bool HasPassword)
{
    /// <summary>
    /// <c>"person"</c> or <c>"service"</c>. Always present here, unlike the token's
    /// <c>principal_kind</c>, because an operator comparing accounts needs a value on each.
    /// </summary>
    /// <remarks>An init-only property, so the positional constructor of 0.5.x still links.</remarks>
    [JsonPropertyName("kind")]
    public string Kind { get; init; } = "person";

    /// <summary>
    /// The name the account is shown by, or null when nobody has named it. Never the handle in its
    /// place: a reader that wants a fallback chooses it.
    /// </summary>
    /// <remarks>An init-only property, so the positional constructor still links.</remarks>
    [JsonPropertyName("display_name")]
    public string? DisplayName { get; init; }

    /// <summary>Project an account for the wire.</summary>
    /// <param name="account">The account.</param>
    public static AdminUserView Of(UserAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);

        return new AdminUserView(
            account.Subject.Value,
            account.Username,
            account.Realm.OrDefault.Value,
            account.Email,
            account.EmailVerified,
            account.Roles,
            account.DisabledAt,
            account.PasswordHash is not null)
        {
            Kind = AdminEndpoints.KindWire(account.Kind),
            DisplayName = account.DisplayName,
        };
    }
}

/// <summary>A newly created account, and its password once.</summary>
/// <param name="Subject">The <c>sub</c> minted for it.</param>
/// <param name="Handle">What they type at the login page.</param>
/// <param name="Email">Their address, if one was given.</param>
/// <param name="Role">What its tokens will claim. Every one the account holds, in id order.</param>
/// <param name="Password">Generated here and returned once. Nothing can show it again.</param>
public sealed record CreatedUserView(
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("handle")] string Handle,
    [property: JsonPropertyName("email")] string? Email,
    [property: JsonPropertyName("role")] string? Role,
    [property: JsonPropertyName("password")] string Password)
{
    /// <summary><c>"person"</c> or <c>"service"</c>: what it was created as.</summary>
    /// <remarks>An init-only property, so the positional constructor of 0.5.x still links.</remarks>
    [JsonPropertyName("kind")]
    public string Kind { get; init; } = "person";
}

/// <summary>A reset password, once.</summary>
/// <param name="Subject">Whose.</param>
/// <param name="Password">The new one.</param>
public sealed record PasswordView(
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("password")] string Password);

/// <summary>One audit entry, as the API returns it.</summary>
/// <param name="At">When.</param>
/// <param name="ActorKind">What sort of caller.</param>
/// <param name="ActorSubject">Which account acted, if one did.</param>
/// <param name="Action">What was done.</param>
/// <param name="TargetSubject">Whose account, if the handle resolved.</param>
/// <param name="TargetHandle">The handle as typed.</param>
/// <param name="Outcome">Whether it landed.</param>
/// <param name="Detail">What changed, in one short string.</param>
public sealed record AuditEntryView(
    [property: JsonPropertyName("at")] DateTimeOffset At,
    [property: JsonPropertyName("actor_kind")] string ActorKind,
    [property: JsonPropertyName("actor_subject")] string? ActorSubject,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("target_subject")] string? TargetSubject,
    [property: JsonPropertyName("target_handle")] string? TargetHandle,
    [property: JsonPropertyName("outcome")] string Outcome,
    [property: JsonPropertyName("detail")] string? Detail)
{
    /// <summary>Project an entry for the wire.</summary>
    /// <param name="entry">The entry.</param>
    public static AuditEntryView Of(AdminAuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        return new AuditEntryView(
            entry.At,
            entry.ActorKind,
            entry.ActorSubject?.Value,
            entry.Action,
            entry.TargetSubject?.Value,
            entry.TargetHandle,
            entry.Outcome is AdminAuditOutcome.Succeeded ? "succeeded" : "refused",
            entry.Detail);
    }
}

/// <summary>What revoking an account's sessions did.</summary>
/// <param name="Subject">Whose.</param>
/// <param name="Revoked">
/// How many grants this call revoked. Zero means nothing was live, not that it failed.
/// </param>
/// <remarks>
/// <b>There is no "signed out" flag, because it would not be true.</b> Refresh chains die with the
/// grant; access tokens already issued are signed rather than looked up and keep working until they
/// expire. A field claiming otherwise is the kind of reassurance an operator acts on during an
/// incident.
/// </remarks>
public sealed record SessionsRevokedView(
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("revoked")] int Revoked);

/// <summary>What anonymising an account did.</summary>
/// <param name="Subject">Which account - it still exists, which is the point.</param>
/// <param name="Handle">The tombstone the username became.</param>
/// <param name="Revoked">How many grants were revoked on the way.</param>
public sealed record AnonymisedView(
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("handle")] string Handle,
    [property: JsonPropertyName("revoked")] int Revoked);

/// <summary>One page of accounts, and where the next one starts.</summary>
/// <param name="Users">The accounts, oldest first.</param>
/// <param name="NextAfter">
/// The cursor for the next page, or <see langword="null"/> when this was the last one. Written as
/// <c>null</c> even by a serializer that omits nulls: an absent cursor and a null one are different
/// answers to "is there more", and the MCP surface's serializer is one that omits them.
/// </param>
public sealed record UserPageView(
    [property: JsonPropertyName("users")] IReadOnlyList<AdminUserView> Users,
    [property: JsonPropertyName("next_after"), JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? NextAfter);

/// <summary>A refusal, in the shape the OAuth endpoints already use.</summary>
/// <param name="Error">A stable code.</param>
/// <param name="Description">What to do about it.</param>
public sealed record ProblemView(
    [property: JsonPropertyName("error")] string Error,
    [property: JsonPropertyName("error_description")] string Description);

/// <summary>One service account, and the account it acts as.</summary>
/// <param name="Handle">The owning account's handle.</param>
/// <param name="Subject">The owning account's subject.</param>
/// <param name="Roles">The owning account's roles, which are the ceiling on what its tokens may do.</param>
/// <param name="ClientId">The service account's client identifier.</param>
/// <param name="Scopes">What its tokens may carry.</param>
/// <param name="Enabled">Whether it can obtain a token at all.</param>
public sealed record ServiceAccountEntryView(
    [property: JsonPropertyName("handle")] string Handle,
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("role")] IReadOnlyList<string> Roles,
    [property: JsonPropertyName("client_id")] string ClientId,
    [property: JsonPropertyName("scopes")] IReadOnlyList<string> Scopes,
    [property: JsonPropertyName("enabled")] bool Enabled)
{
    /// <summary>Describe one listing.</summary>
    /// <param name="listing">The account and its service account.</param>
    /// <returns>The view. It has no field a secret could go in.</returns>
    public static ServiceAccountEntryView Of(ServiceAccountListing listing)
    {
        ArgumentNullException.ThrowIfNull(listing);

        var client = AdminServiceAccountView.Of(listing.Client);

        return new ServiceAccountEntryView(
            listing.Owner.Username,
            listing.Owner.Subject.Value,
            listing.Owner.Roles,
            client.ClientId,
            client.Scopes,
            client.Enabled);
    }
}

/// <summary>The service accounts found among one page of walked accounts. E-52.</summary>
/// <param name="ServiceAccounts">What was found, in account order.</param>
/// <param name="AccountsScanned">How many accounts this call walked.</param>
/// <param name="NextAfter">
/// Where to resume, or <see langword="null"/> when the walk reached the last account. Written as null
/// rather than omitted by every serializer, for the reason <see cref="UserPageView"/> gives.
/// </param>
public sealed record ServiceAccountPageView(
    [property: JsonPropertyName("service_accounts")] IReadOnlyList<ServiceAccountEntryView> ServiceAccounts,
    [property: JsonPropertyName("accounts_scanned")] int AccountsScanned,
    [property: JsonPropertyName("next_after"), JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? NextAfter)
{
    /// <summary>Describe one page of the walk.</summary>
    /// <param name="page">What <see cref="UserAdministration.ListServiceAccountsAsync"/> returned.</param>
    /// <returns>The view.</returns>
    public static ServiceAccountPageView Of(ServiceAccountPage page)
    {
        ArgumentNullException.ThrowIfNull(page);

        return new ServiceAccountPageView(
            [.. page.ServiceAccounts.Select(ServiceAccountEntryView.Of)],
            page.AccountsScanned,
            page.NextAfter?.Value);
    }
}

/// <summary>An administrative proposal on the wire. E-54.</summary>
/// <param name="Id">Its id.</param>
/// <param name="Action">What it would do.</param>
/// <param name="Target">The handle, or role id, it acts on.</param>
/// <param name="Payload">The rest of it. Never a secret.</param>
/// <param name="ProposedBy">The subject that asked.</param>
/// <param name="ProposedByClient">The client it asked through.</param>
/// <param name="ProposedAt">When.</param>
/// <param name="ExpiresAt">Until when it can be decided.</param>
/// <param name="Status">pending, approved, rejected or failed.</param>
public sealed record ProposalView(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("target")] string Target,
    [property: JsonPropertyName("payload")] JsonElement Payload,
    [property: JsonPropertyName("proposed_by")] string? ProposedBy,
    [property: JsonPropertyName("proposed_by_client")] string? ProposedByClient,
    [property: JsonPropertyName("proposed_at")] DateTimeOffset ProposedAt,
    [property: JsonPropertyName("expires_at")] DateTimeOffset ExpiresAt,
    [property: JsonPropertyName("status")] string Status)
{
    /// <summary>Who decided it.</summary>
    [JsonPropertyName("decided_by")]
    public string? DecidedBy { get; init; }

    /// <summary>Through which client.</summary>
    [JsonPropertyName("decided_by_client")]
    public string? DecidedByClient { get; init; }

    /// <summary>When.</summary>
    [JsonPropertyName("decided_at")]
    public DateTimeOffset? DecidedAt { get; init; }

    /// <summary>Why it failed.</summary>
    [JsonPropertyName("detail")]
    public string? Detail { get; init; }

    /// <summary>Describe one proposal.</summary>
    /// <param name="proposal">The proposal.</param>
    /// <returns>The view.</returns>
    public static ProposalView Of(AdminProposal proposal)
    {
        ArgumentNullException.ThrowIfNull(proposal);

        return new ProposalView(
            proposal.Id,
            proposal.Action,
            proposal.Target,
            JsonDocument.Parse(proposal.Payload).RootElement.Clone(),
            proposal.ProposedBy?.Value,
            proposal.ProposedByClient,
            proposal.ProposedAt,
            proposal.ExpiresAt,
            AdminEndpoints.Status(proposal.Status))
        {
            DecidedBy = proposal.DecidedBy?.Value,
            DecidedByClient = proposal.DecidedByClient,
            DecidedAt = proposal.DecidedAt,
            Detail = proposal.Detail,
        };
    }
}

/// <summary>The proposals waiting for a decision.</summary>
/// <param name="Proposals">Newest first.</param>
public sealed record ProposalListView(
    [property: JsonPropertyName("proposals")] IReadOnlyList<ProposalView> Proposals);

/// <summary>An approved proposal, with what the change minted, shown once.</summary>
/// <param name="Proposal">The proposal as it now stands.</param>
public sealed record ApprovedProposalView(
    [property: JsonPropertyName("proposal")] ProposalView Proposal)
{
    /// <summary>The service account's client id, when one was issued.</summary>
    [JsonPropertyName("client_id")]
    public string? ClientId { get; init; }

    /// <summary>The service account's secret, when one was issued. In this response and nowhere else.</summary>
    [JsonPropertyName("client_secret")]
    public string? ClientSecret { get; init; }

    /// <summary>A generated password, when one was. In this response and nowhere else.</summary>
    [JsonPropertyName("password")]
    public string? Password { get; init; }
}
