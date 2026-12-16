using Boltway.AuthorizationServer.Abstractions.Clients;
using System.Security.Cryptography;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Stores;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Secrets;
using Boltway.OAuth.Primitives.Scopes;

namespace Boltway.AuthorizationServer.Administration;

/// <summary>Who asked for an administrative change.</summary>
/// <param name="Kind">What sort of caller it was.</param>
/// <param name="Subject">
/// Which account acted, when one did. <see langword="null"/> for a command line.
/// </param>
/// <remarks>
/// <b>The CLI's subject is honestly null.</b> Inventing one for a shell - or reusing the target's -
/// would make an audit trail that reads as if the person being changed made the change. "Somebody
/// with shell access did this" is a smaller claim and a true one, and it is the one an incident
/// review can act on.
/// </remarks>
public readonly record struct Actor(ActorKind Kind, SubjectId? Subject = null)
{
    /// <summary>A command run against the deployment.</summary>
    public static Actor Cli { get; } = new(ActorKind.Cli);

    /// <summary>Which client the subject acted through, when one was involved.</summary>
    public string? Client { get; init; }

    /// <summary>
    /// The correlation id this request already carries, so a refused action and its log line join up.
    /// </summary>
    public string? CorrelationId { get; init; }
}

/// <summary>What sort of caller made an administrative change.</summary>
public enum ActorKind
{
    /// <summary>A command line, with shell access and no subject.</summary>
    Cli,

    /// <summary>An authenticated client acting for a subject.</summary>
    Client,
}

/// <summary>How an administrative operation ended.</summary>
public enum AdministrationStatus
{
    /// <summary>It happened.</summary>
    Ok,

    /// <summary>No account with that handle in that realm.</summary>
    NoSuchAccount,

    /// <summary>
    /// The account was found and then not there when the write ran.
    /// </summary>
    /// <remarks>
    /// Rare, and distinct from <see cref="NoSuchAccount"/> on purpose: one means a typo and the
    /// other means something else changed the directory mid-operation. Collapsing them would tell
    /// an operator to check their spelling when the answer is to look at who else was working.
    /// </remarks>
    Gone,

    /// <summary>
    /// The current password did not verify. <c>S-49</c>, and only
    /// <see cref="UserAdministration.ChangePasswordAsync"/> returns it.
    /// </summary>
    WrongPassword,

    /// <summary>
    /// The account has no local password to change.
    /// </summary>
    /// <remarks>
    /// A federated-only account, or one that has been anonymised. Distinct from
    /// <see cref="WrongPassword"/> because the caller is the account holder and this is not an
    /// oracle about somebody else: telling them "there is nothing to verify against" is the only
    /// answer they can act on, and "wrong password" would send them hunting for a password that
    /// does not exist.
    /// </remarks>
    NoPassword,

    /// <summary>
    /// The account is not marked a service, so it was refused a service client.
    /// </summary>
    /// <remarks>
    /// Only <see cref="UserAdministration.CreateServiceAccountAsync"/> returns it, and only when it
    /// would have created the account's first client. The way forward is
    /// <see cref="UserAdministration.SetKindAsync"/>, which is why this is a status of its own
    /// rather than <see cref="Gone"/> or an exception: the caller has something to do about it.
    /// </remarks>
    NotAService,
}

/// <summary>An account that was just created, and its password.</summary>
/// <param name="Subject">The <c>sub</c> minted for it.</param>
/// <param name="Handle">What they type at the login page.</param>
/// <param name="Email">Their address, if one was given.</param>
/// <param name="Role">
/// What its tokens will claim it is, if anything - what was actually assigned, so a creation the
/// deployment's defaults filled in reports them here rather than <see langword="null"/>.
/// Space-separated when there are several, the same shape the claim has.
/// </param>
/// <param name="Password">
/// Generated here, returned once, and never stored in this form. The caller shows it to a person and
/// forgets it.
/// </param>
public sealed record CreatedAccount(
    SubjectId Subject, string Handle, string? Email, string? Role, string Password)
{
    /// <summary>Whether it was created as a person or a service.</summary>
    /// <remarks>An init-only property, so the positional constructor of 0.5.x still links.</remarks>
    public AccountKind Kind { get; init; } = AccountKind.Person;
}

/// <summary>The outcome of a password reset.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="Subject">Whose password it was, when there was one.</param>
/// <param name="Password">The new password, once.</param>
public sealed record PasswordResetResult(
    AdministrationStatus Status, SubjectId Subject = default, string? Password = null);

/// <summary>The outcome of somebody changing their own password.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="Subject">Whose password. Always the caller's - this operation reaches nobody else.</param>
/// <param name="Revoked">
/// How many grants were revoked on the way, when the caller asked. Zero when they did not, and zero
/// when there was nothing live: the two are the same number and the caller knows which they asked
/// for.
/// </param>
/// <remarks>
/// <b>No password field, unlike <see cref="PasswordResetResult"/>.</b> The caller chose it and
/// already has it; sending it back would put a live credential in a response body for no reader.
/// </remarks>
public sealed record PasswordChangeResult(
    AdministrationStatus Status, SubjectId Subject = default, int Revoked = 0);

/// <summary>The outcome of enabling or disabling an account.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="Subject">Which account, when there was one.</param>
/// <param name="DisabledAt">When it was disabled, or <see langword="null"/> if it is now enabled.</param>
public sealed record EnablementResult(
    AdministrationStatus Status, SubjectId Subject = default, DateTimeOffset? DisabledAt = null);

/// <summary>The outcome of an email change.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="Subject">Which account, when there was one.</param>
/// <param name="Email">The address now on the account.</param>
/// <param name="Verified">Whether it is recorded as proven.</param>
public sealed record EmailChangeResult(
    AdministrationStatus Status, SubjectId Subject = default, string? Email = null, bool Verified = false);

/// <summary>The outcome of marking an account a person or a service.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="Subject">Which account, when there was one.</param>
/// <param name="Kind">What it is now.</param>
public sealed record KindChangeResult(
    AdministrationStatus Status, SubjectId Subject = default, AccountKind Kind = AccountKind.Person);

/// <summary>The outcome of naming an account, or clearing its name.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="Subject">Which account, when there was one.</param>
/// <param name="DisplayName">The name the account has now, or <see langword="null"/> when it has none.</param>
public sealed record DisplayNameChangeResult(
    AdministrationStatus Status, SubjectId Subject = default, string? DisplayName = null);

/// <summary>The outcome of a role change.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="Subject">Whose role it was, when there was one.</param>
/// <param name="Role">What it is now, or <see langword="null"/> when cleared.</param>
public sealed record RoleChangeResult(
    AdministrationStatus Status, SubjectId Subject = default, string? Role = null);

/// <summary>The outcome of replacing which roles an account holds.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="Subject">Whose account, when there was one.</param>
/// <param name="Roles">What it holds now.</param>
public sealed record RolesChangeResult(
    AdministrationStatus Status, SubjectId Subject = default, IReadOnlyList<string>? Roles = null);


/// <summary>How a change to a group's members ended, as the administrative surface reports it.</summary>
public enum GroupMemberChangeStatus
{
    /// <summary>Not set. Never returned.</summary>
    Unknown = 0,

    /// <summary>The member was added.</summary>
    Added,

    /// <summary>The member was already there; nothing changed.</summary>
    AlreadyMember,

    /// <summary>The member was removed.</summary>
    Removed,

    /// <summary>The member was not there; nothing changed.</summary>
    NotMember,

    /// <summary>The realm defines no group by that name.</summary>
    NoSuchGroup,

    /// <summary>No account with that handle in the realm.</summary>
    NoSuchAccount,

    /// <summary>The member named is a group the realm does not define.</summary>
    NoSuchMemberGroup,

    /// <summary>
    /// The member is a group that already contains this one; <see cref="GroupMemberChangeResult.Cycle"/>
    /// names the chain.
    /// </summary>
    Cycle,
}

/// <summary>The outcome of adding or removing a group member.</summary>
/// <param name="Status">How it ended.</param>
public sealed record GroupMemberChangeResult(GroupMemberChangeStatus Status)
{
    /// <summary>
    /// For <see cref="GroupMemberChangeStatus.Cycle"/>, the loop the addition would have made, from
    /// the group being added to back round to itself; empty otherwise.
    /// </summary>
    public IReadOnlyList<string> Cycle { get; init; } = [];
}

/// <summary>One direct member of a group, with the handle a person reads for an account.</summary>
/// <param name="Member">The member, as stored.</param>
/// <param name="Handle">
/// The account's current handle, or <see langword="null"/> for a group member, and for an account the
/// directory no longer holds - which is a membership somebody should remove, and is shown rather than
/// hidden so they can.
/// </param>
public sealed record GroupMemberListing(GroupMember Member, string? Handle);

/// <summary>One account in a group once nesting is opened: a handle and whether it can sign in.</summary>
/// <param name="Handle">The account's current handle.</param>
/// <param name="Active">
/// <see langword="false"/> for a disabled account. Reported rather than filtered, so the reader decides
/// what a disabled member means to it; this library cannot know.
/// </param>
public sealed record FlattenedGroupMember(string Handle, bool Active);

/// <summary>A service account and the account it acts as.</summary>
/// <param name="Owner">The account.</param>
/// <param name="Client">Its service account's client record. It holds no secret: the store keeps a hash.</param>
public sealed record ServiceAccountListing(UserAccount Owner, ClientRecord Client);

/// <summary>The service accounts found among one page of walked accounts.</summary>
/// <param name="ServiceAccounts">What was found, in account order.</param>
/// <param name="AccountsScanned">How many accounts this call walked.</param>
/// <param name="NextAfter">Where to resume, or null when the walk reached the last account.</param>
public sealed record ServiceAccountPage(
    IReadOnlyList<ServiceAccountListing> ServiceAccounts, int AccountsScanned, SubjectId? NextAfter);
/// <summary>The outcome of creating a service account.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="ClientId">What the client presents as, when one was created.</param>
/// <param name="Secret">
/// The plaintext secret, <b>the only time it exists</b>.
/// </param>
/// <remarks>
/// <para>
/// <b>This field is the reason the whole operation is one call.</b> The store holds a SHA-256 and
/// nothing else, so this string cannot be recovered from anywhere afterwards - not from the
/// database, not from a log, not by an administrator with every permission there is. A caller that
/// does not show it to somebody has destroyed it.
/// </para>
/// <para>
/// Losing it is not a disaster and must not be treated as one: creating the service account again
/// rotates the secret in place. That is the recovery, and it is why nothing here tries to be
/// clever about escrowing a copy.
/// </para>
/// </remarks>
public sealed record ServiceAccountResult(
    AdministrationStatus Status, string? ClientId = null, string? Secret = null);

/// <summary>The outcome of revoking somebody's sessions.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="Subject">Whose sessions, when there was an account.</param>
/// <param name="Revoked">
/// How many grants <b>this call</b> revoked. Zero means there was nothing live, not that it failed -
/// running it twice is how an operator makes sure, and the second run should say zero rather than
/// repeat the first answer.
/// </param>
public sealed record SessionRevocationResult(
    AdministrationStatus Status, SubjectId Subject = default, int Revoked = 0);

/// <summary>The outcome of anonymising an account.</summary>
/// <param name="Status">Whether it happened.</param>
/// <param name="Subject">Which account. It still exists - that is the point of the operation.</param>
/// <param name="Handle">What the username is now.</param>
/// <param name="Revoked">How many grants were revoked on the way.</param>
public sealed record AnonymisationResult(
    AdministrationStatus Status, SubjectId Subject = default, string? Handle = null, int Revoked = 0);

/// <summary>
/// The one implementation of each administrative operation.
/// </summary>
/// <remarks>
/// <para>
/// <b>Every caller is a caller.</b> The CLI verbs used to reach <see cref="IUserStore"/> directly
/// from the host's <c>Program.cs</c>. The moment an HTTP admin surface exists, that would be two
/// implementations of one operation - and the half that drifts first is the audit write, on the
/// operator path, which is the path used at 2am during an incident.
/// </para>
/// <para>
/// <b>An operator never supplies a password; the account holder must.</b> This paragraph used to
/// read "the password is generated here and never accepted", and the reasoning under it was about a
/// value typed into a terminal, where it lands in shell history, in scrollback, and in whatever ran
/// the command. That reasoning holds exactly where it was aimed -
/// <see cref="ResetPasswordAsync"/> is one person acting on another's account and still takes no
/// password, so no CLI verb can grow a field that puts one in a shell.
/// </para>
/// <para>
/// <see cref="ChangePasswordAsync"/> is the other operation and it has to accept two, because
/// <c>S-49</c> requires the current one as proof and a password somebody must remember cannot be
/// generated for them. It is reachable only from <c>E-34</c>, with the account holder's own token,
/// over the transport the whole server already depends on. <b>What keeps the original rule intact is
/// that the two are separate methods</b>: an HTTP handler still cannot hand a chosen password to the
/// operator path, and the CLI has no verb that reaches this one.
/// </para>
/// <para>
/// <b>It resolves handles, not subjects.</b> Both callers start from what a person typed. Resolving
/// in one place is what keeps "which realm was that looked up in" a single answer.
/// </para>
/// </remarks>
/// <param name="users">The directory.</param>
/// <param name="hasher">How a password becomes a stored credential.</param>
/// <param name="subjects">
/// What mints a <c>sub</c> for a new account, when a deployment has one.
/// </param>
/// <param name="audit">
/// Where administrative actions are recorded. Optional so that a deployment without an audit store
/// keeps working - the entry is skipped rather than the operation refused, because refusing to reset
/// a password because a log is unavailable locks somebody out to protect a record of locking them
/// out.
/// </param>
/// <param name="clock">What the audit entry is timestamped from.</param>
/// <param name="grants">
/// The grants, for the two operations that end somebody's sessions. Optional for the same reason
/// <paramref name="subjects"/> is: only two methods need it, and one that needs it says which line
/// is missing rather than failing to construct the whole service.
/// </param>
/// <param name="roles">
/// Where role definitions live, for the operations that define or assign one. Optional like the
/// rest: a deployment that never defines a role never needs it, and the failure when one is needed
/// names what was not registered rather than throwing a null reference two frames down.
/// </param>
/// <param name="clients">
/// Where service accounts live. Optional for the same reason and with the same failure: a
/// deployment that offers none never needs it.
/// </param>
/// <param name="tokens">
/// The one-time links, so that changing a password destroys every outstanding reset link for the
/// account - <c>S-47</c>'s fourth clause, which applies to <b>every</b> route and therefore to the
/// two here as well as to the reset link itself. Optional, because a deployment that has not turned
/// the email flows on has no links to destroy; when one is registered, every password change
/// destroys them, including the operator's.
/// </param>
/// <param name="accountDefaults">
/// What a new account holds when its creator names no role. Optional because absence is the
/// meaning: unregistered, creation assigns nothing it was not told to - see
/// <see cref="AccountDefaults"/> for why there is no empty value of it.
/// </param>
/// <param name="groups">
/// Where groups live, for the operations that define one or change its members. Optional like
/// <paramref name="roles"/>, and with the same failure when one is needed and absent.
/// </param>
public sealed class UserAdministration(
    IUserStore users,
    IPasswordHasher hasher,
    ISubjectIdFactory? subjects = null,
    IAdminAuditStore? audit = null,
    TimeProvider? clock = null,
    IGrantStore? grants = null,
    IUserTokenStore? tokens = null,
    IRoleStore? roles = null,
    IClientStore? clients = null,
    AccountDefaults? accountDefaults = null,
    IGroupStore? groups = null)
{
    /// <summary>
    /// The constructor of 0.6.x, kept so a consumer compiled against it still links. It has no group
    /// store, so every group operation names the missing registration.
    /// </summary>
    /// <param name="users">The directory.</param>
    /// <param name="hasher">How a password becomes a stored credential.</param>
    /// <param name="subjects">What mints a <c>sub</c> for a new account.</param>
    /// <param name="audit">Where administrative actions are recorded.</param>
    /// <param name="clock">What the audit entry is timestamped from.</param>
    /// <param name="grants">The grants, for the operations that end somebody's sessions.</param>
    /// <param name="tokens">The one-time links.</param>
    /// <param name="roles">Where role definitions live.</param>
    /// <param name="clients">Where service accounts live.</param>
    /// <param name="accountDefaults">What a new account holds when its creator names no role.</param>
    /// <remarks>
    /// Every parameter required, unlike the primary constructor's, so a call naming fewer than all
    /// ten binds to that one unambiguously.
    /// </remarks>
    public UserAdministration(
        IUserStore users,
        IPasswordHasher hasher,
        ISubjectIdFactory? subjects,
        IAdminAuditStore? audit,
        TimeProvider? clock,
        IGrantStore? grants,
        IUserTokenStore? tokens,
        IRoleStore? roles,
        IClientStore? clients,
        AccountDefaults? accountDefaults)
        : this(users, hasher, subjects, audit, clock, grants, tokens, roles, clients, accountDefaults, groups: null)
    {
    }

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    /// <summary>
    /// What an anonymised account's username becomes.
    /// </summary>
    /// <remarks>
    /// Derived from the subject, which is unique, so the <c>(realm, normalized_username)</c> index
    /// cannot collide however many accounts are anonymised - and so anonymising the same account
    /// twice is idempotent rather than a unique-violation. The subject is already on the row and in
    /// every audit entry about it, so this reveals nothing the record does not already hold.
    /// </remarks>
    public const string TombstonePrefix = "anonymised-";

    /// <summary>
    /// How many bytes of entropy a generated password carries.
    /// </summary>
    /// <remarks>
    /// 24 bytes, rendered as 32 base64 characters. Long enough that the Argon2id cost is defence in
    /// depth rather than the whole defence, and short enough to be retyped from a vault by a person
    /// who has to.
    /// </remarks>
    public const int PasswordBytes = 24;

    /// <summary>Create an account and return its password once.</summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">What they will type at the login page.</param>
    /// <param name="email">Their address, or <see langword="null"/>.</param>
    /// <param name="role">
    /// What its tokens should claim, or <see langword="null"/> to take the deployment's
    /// <see cref="AccountDefaults"/> - which fill an absence only: a named role is exactly what the
    /// account gets, defaults not unioned in.
    /// </param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <exception cref="InvalidOperationException">
    /// The handle is taken. Raised by the store, whose message already says so - accounts are
    /// add-only, and overwriting one would replace its credentials. Also raised by the role
    /// assignment when a default names a role the realm does not define, which is the misconfigured
    /// deployment the host's <c>migrate</c> verb exists to catch first.
    /// </exception>
    public Task<CreatedAccount> CreateAsync(
        Actor actor,
        RealmId realm,
        string handle,
        string? email,
        string? role,
        CancellationToken cancellationToken) =>
        CreateAsync(actor, realm, handle, email, role, AccountKind.Person, cancellationToken);

    /// <summary>Create an account of a given kind and return its password once.</summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">What they will type at the login page.</param>
    /// <param name="email">Their address, or <see langword="null"/>.</param>
    /// <param name="role">As on the overload without a kind.</param>
    /// <param name="kind">
    /// Whether it is a person or a service. Set here rather than marked a moment later, so a service
    /// account is never a person in between - and its first token, minted perhaps before anybody
    /// remembers the second call, says what it is.
    /// </param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <exception cref="InvalidOperationException">As on the overload without a kind.</exception>
    public async Task<CreatedAccount> CreateAsync(
        Actor actor,
        RealmId realm,
        string handle,
        string? email,
        string? role,
        AccountKind kind,
        CancellationToken cancellationToken)
    {
        // Optional on the constructor and demanded here, because only this method needs it. The
        // shipped factory lives in Boltway.Identity, which this assembly does not reference -
        // so a deployment that never creates an account should not have to register one, and the
        // one that does should be told which line is missing rather than reading a container
        // activation failure naming a type it has never heard of.
        if (subjects is null)
        {
            throw new InvalidOperationException(
                "Creating an account mints a subject, and no ISubjectIdFactory is registered. "
                + "Ships: new UlidSubjectIdFactory(TimeProvider.System) from Boltway.Identity. "
                + "Every other operation here works without one.");
        }

        var password = NewPassword();
        var subject = subjects.Mint();

        await users.StoreAsync(
            new UserAccount(subject, handle, email, EmailVerified: false, hasher.Hash(password))
            {
                Realm = realm.OrDefault,
                Kind = kind,
            },
            cancellationToken).ConfigureAwait(false);

        // Created first, assigned second, because creation does not assign - see UserAccount.Roles.
        // Not one transaction, and the failure that leaves behind is an account with no roles rather
        // than a half-made one: it can sign in, it holds nothing, and `set-role` finishes the job.
        // The alternative, deleting the account when the assignment fails, turns a mistyped role
        // into a handle that is taken by a row nobody can see.
        //
        // A named role wins outright; the defaults only ever fill an absence - see AccountDefaults
        // for why they are not unioned in. An empty string counts as absence: it is what a form
        // whose role field was left blank submits, and treating it as a name would record `role=`
        // in the audit trail and assign nothing.
        var named = role is { Length: > 0 };
        IReadOnlyList<string> assigned = named ? [role!] : accountDefaults?.Roles ?? [];

        if (assigned.Count > 0)
        {
            await users.SetRolesAsync(subject, assigned, cancellationToken).ConfigureAwait(false);
        }

        // Space-joined for the same reason a token's claim is: several roles are one field
        // everywhere a person reads them.
        var claimed = assigned.Count > 0 ? string.Join(' ', assigned) : null;

        // The kind only when it is a service, so the creation line of every person reads as it
        // always has, and a service account's says so on the line an incident review reads first.
        string?[] details =
        [
            claimed is null ? null : "role=" + claimed + (named ? string.Empty : " (defaulted)"),
            kind is AccountKind.Service ? KindDetail(kind) : null,
        ];

        var detail = string.Join(' ', details.OfType<string>());

        await RecordAsync(actor, "user.create", realm, subject, handle, AdminAuditOutcome.Succeeded,
            detail.Length > 0 ? detail : null,
            cancellationToken).ConfigureAwait(false);

        return new CreatedAccount(subject, handle, email, claimed, password) { Kind = kind };
    }

    /// <summary>Generate a new password for an existing account.</summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose password.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// Sessions and refresh tokens already issued keep working: access tokens are signed rather than
    /// looked up, so nothing can withdraw one before it expires, and refresh tokens are derived from
    /// a key this does not touch. Revoking them is a separate decision and will be a separate flag.
    /// </remarks>
    public async Task<PasswordResetResult> ResetPasswordAsync(
        Actor actor, RealmId realm, string handle, CancellationToken cancellationToken)
    {
        var account = await users
            .FindByUsernameAsync(realm.OrDefault, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            await RecordAsync(actor, "user.password.reset", realm, null, handle,
                AdminAuditOutcome.Refused, null, cancellationToken).ConfigureAwait(false);

            return new PasswordResetResult(AdministrationStatus.NoSuchAccount);
        }

        var password = NewPassword();

        var applied = await users
            .SetPasswordHashAsync(account.Subject, hasher.Hash(password), cancellationToken)
            .ConfigureAwait(false);

        // Every session this account had predates the new password, so none of them are its
        // sessions any more. Separate from the write above by design - see StampSessionsAsync -
        // and unconditional on this path, because a password change nobody asked for is exactly
        // the case where the old browser must stop working.
        await users.StampSessionsAsync(account.Subject, _clock.GetUtcNow(), cancellationToken).ConfigureAwait(false);

        if (applied)
        {
            await DestroyResetLinksAsync(account.Subject, cancellationToken).ConfigureAwait(false);
        }

        await RecordAsync(actor, "user.password.reset", realm, account.Subject, handle,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            null, cancellationToken).ConfigureAwait(false);

        return applied
            ? new PasswordResetResult(AdministrationStatus.Ok, account.Subject, password)
            : new PasswordResetResult(AdministrationStatus.Gone, account.Subject);
    }

    /// <summary>
    /// Change your own password, proving you know the current one. <c>E-34</c>, <c>S-49</c>.
    /// </summary>
    /// <param name="actor">Who is asking. The subject on it is the account being changed.</param>
    /// <param name="subject">Whose password. <b>Never taken from a request body</b> - see remarks.</param>
    /// <param name="currentPassword">What is on the account now.</param>
    /// <param name="newPassword">What to replace it with.</param>
    /// <param name="revokeSessions">Whether to end every other session on the way.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// <para>
    /// <b>By subject, not by handle, and that is the difference from every other method here.</b>
    /// The rest resolve what a person typed, because an operator starts from a name. This one starts
    /// from the token: the caller supplies no identifier at all, so there is no parameter an
    /// <c>/account</c> handler could fill from a request body and no code path that reaches another
    /// account. §1.6 - two surfaces rather than one with a guard.
    /// </para>
    /// <para>
    /// <b>The current password is required even though the bearer token already authenticated the
    /// caller.</b> <c>S-49</c>: a stolen token is a credential that expires, and a password is one
    /// that does not. Without this check, thirty minutes of access becomes permanent access, and the
    /// theft survives every rotation the token design pays for.
    /// </para>
    /// <para>
    /// <b>Revoking other sessions is asked for, not inferred.</b> §1.10 splits on why: an email reset
    /// revokes because the person has probably lost control of something, and an operator reset does
    /// not because signing a colleague out of every device is a surprise. A self-service change is
    /// either of those and the server cannot tell which, so the caller says. The default is off, the
    /// same way <c>set-password</c>'s is, and the response carries the count so a caller who asked
    /// can say what happened.
    /// </para>
    /// <para>
    /// <b>The session this call is made from is revoked along with the rest.</b> Sparing it would
    /// mean deciding which grant the caller is holding, from a token that names a grant this service
    /// is not given - and getting that wrong leaves the compromised session alive, which is the one
    /// case the flag exists for.
    /// </para>
    /// </remarks>
    public async Task<PasswordChangeResult> ChangePasswordAsync(
        Actor actor,
        SubjectId subject,
        string currentPassword,
        string newPassword,
        bool revokeSessions,
        CancellationToken cancellationToken)
    {
        // Before anything is written, not beside the revocation itself. A caller who asked to end
        // their sessions asked because they think one of them is not theirs; discovering the store
        // is missing after the password has already changed would leave the account half-done and
        // the caller holding a 500 that says nothing about which half landed.
        if (revokeSessions)
        {
            RequireGrants();
        }

        var account = await users.FindBySubjectAsync(subject, cancellationToken).ConfigureAwait(false);

        // The realm comes off the account rather than from a parameter: the caller proved a subject,
        // and a subject is unique across realms, so asking which directory to look in would be
        // asking for something that could only ever disagree with the answer.
        var realm = account?.Realm ?? RealmId.Default;
        var handle = account?.Username ?? subject.Value;

        if (account is null)
        {
            await RecordAsync(actor, "user.password.change", realm, null, handle,
                AdminAuditOutcome.Refused, "no such account", cancellationToken).ConfigureAwait(false);

            return new PasswordChangeResult(AdministrationStatus.NoSuchAccount);
        }

        if (account.PasswordHash is not { } stored)
        {
            await RecordAsync(actor, "user.password.change", realm, subject, handle,
                AdminAuditOutcome.Refused, "no local password", cancellationToken).ConfigureAwait(false);

            return new PasswordChangeResult(AdministrationStatus.NoPassword, subject);
        }

        if (!hasher.Verify(currentPassword, stored))
        {
            // Audited as a refusal, and it is the entry in this file most worth having: a run of
            // these against one subject is somebody working through a stolen token, and it is
            // invisible in the sign-in logs because no sign-in happened.
            await RecordAsync(actor, "user.password.change", realm, subject, handle,
                AdminAuditOutcome.Refused, "current password did not verify", cancellationToken)
                .ConfigureAwait(false);

            return new PasswordChangeResult(AdministrationStatus.WrongPassword, subject);
        }

        var applied = await users
            .SetPasswordHashAsync(subject, hasher.Hash(newPassword), cancellationToken)
            .ConfigureAwait(false);

        // Every session this account had predates the new password, so none of them are its
        // sessions any more. Separate from the write above by design - see StampSessionsAsync -
        // and unconditional on this path, because a password change nobody asked for is exactly
        // the case where the old browser must stop working.
        await users.StampSessionsAsync(subject, _clock.GetUtcNow(), cancellationToken).ConfigureAwait(false);

        if (!applied)
        {
            await RecordAsync(actor, "user.password.change", realm, subject, handle,
                AdminAuditOutcome.Refused, "gone", cancellationToken).ConfigureAwait(false);

            return new PasswordChangeResult(AdministrationStatus.Gone, subject);
        }

        // After the password, not before. Dying in between this way leaves an account whose new
        // password works and whose old sessions are still live - recoverable by asking again. The
        // other order signs somebody out and then fails to change the credential they were signing
        // out to protect.
        await DestroyResetLinksAsync(subject, cancellationToken).ConfigureAwait(false);

        var revoked = revokeSessions
            ? await grants!.RevokeAllForSubjectAsync(subject, _clock.GetUtcNow(), cancellationToken)
                .ConfigureAwait(false)
            : 0;

        await RecordAsync(actor, "user.password.change", realm, subject, handle,
            AdminAuditOutcome.Succeeded,
            revokeSessions ? $"revoked {revoked} grant(s)" : null,
            cancellationToken).ConfigureAwait(false);

        return new PasswordChangeResult(AdministrationStatus.Ok, subject, revoked);
    }

    /// <summary>Set or clear an account's role.</summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose role.</param>
    /// <param name="role">The new role, or <see langword="null"/> to clear it.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// Tokens already issued keep the old role until they expire. The role is a claim, and a claim
    /// that has been signed is not something a directory change can reach.
    /// </remarks>
    public async Task<RoleChangeResult> SetRoleAsync(
        Actor actor, RealmId realm, string handle, string? role, CancellationToken cancellationToken)
    {
        // An empty role means "clear", and is recorded and returned exactly as null is.
        if (string.IsNullOrEmpty(role))
        {
            role = null;
        }

        var account = await users
            .FindByUsernameAsync(realm.OrDefault, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            await RecordAsync(actor, "user.role", realm, null, handle,
                AdminAuditOutcome.Refused, null, cancellationToken).ConfigureAwait(false);

            return new RoleChangeResult(AdministrationStatus.NoSuchAccount);
        }

        // One role, because that is what this operation has always meant and what every caller of
        // it says. Holding several is expressible in the store; offering it here is a surface with
        // its own audit shape, its own admin page and its own CLI verb, and none of those are this
        // method.
        var applied = await users
            .SetRolesAsync(account.Subject, role is { Length: > 0 } ? [role] : [], cancellationToken)
            .ConfigureAwait(false);

        await RecordAsync(actor, "user.role", realm, account.Subject, handle,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            role is null ? "cleared" : "role=" + role, cancellationToken).ConfigureAwait(false);

        return applied
            ? new RoleChangeResult(AdministrationStatus.Ok, account.Subject, role)
            : new RoleChangeResult(AdministrationStatus.Gone, account.Subject);
    }

    /// <summary>Disable an account, or enable one that was disabled.</summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose account.</param>
    /// <param name="enabled">Whether it should be able to sign in.</param>
    /// <param name="now">
    /// When the disabling happened. Passed in rather than read from a clock here, so the recorded
    /// time is the one the caller's <see cref="TimeProvider"/> reports and a test can move it.
    /// </param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// Disabling stops the next sign-in and nothing else. Tokens already issued are signed rather
    /// than looked up, so nothing can withdraw one before it expires - which is worth knowing before
    /// disabling somebody in response to an incident and believing it is over.
    /// </remarks>
    public async Task<EnablementResult> SetEnabledAsync(
        Actor actor,
        RealmId realm,
        string handle,
        bool enabled,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var account = await users
            .FindByUsernameAsync(realm.OrDefault, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            await RecordAsync(actor, "user.enablement", realm, null, handle,
                AdminAuditOutcome.Refused, null, cancellationToken).ConfigureAwait(false);

            return new EnablementResult(AdministrationStatus.NoSuchAccount);
        }

        // Re-disabling an already-disabled account keeps the original time rather than moving it.
        // "Since when" is the question a disabled account is asked, and answering it with the moment
        // somebody ran the command a second time loses the only fact worth having.
        DateTimeOffset? disabledAt = enabled ? null : account.DisabledAt ?? now;

        var applied = await users
            .SetEnabledAsync(account.Subject, disabledAt, cancellationToken)
            .ConfigureAwait(false);

        await RecordAsync(actor, "user.enablement", realm, account.Subject, handle,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            enabled ? "enabled" : "disabled", cancellationToken).ConfigureAwait(false);

        return applied
            ? new EnablementResult(AdministrationStatus.Ok, account.Subject, disabledAt)
            : new EnablementResult(AdministrationStatus.Gone, account.Subject);
    }

    /// <summary>Set or clear an account's email address.</summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose account.</param>
    /// <param name="email">The address, or <see langword="null"/> to remove it.</param>
    /// <param name="verified">Whether it has been proven to belong to this person.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// <para>
    /// <b>Clearing an address always clears the flag</b>, whatever the caller passed. A verified
    /// null is not a state - it would put <c>email_verified: true</c> in a token with no <c>email</c>
    /// claim beside it, which is a proof about nothing.
    /// </para>
    /// <para>
    /// Marking an address verified is an operator asserting it, not this server checking it. The
    /// flow that checks - a link sent to the address - is not built; until it is, this is the only
    /// thing that can make <c>email_verified</c> anything other than the constant it has always
    /// been, and it is worth knowing which of the two a given token's claim came from.
    /// </para>
    /// </remarks>
    public async Task<EmailChangeResult> SetEmailAsync(
        Actor actor,
        RealmId realm,
        string handle,
        string? email,
        bool verified,
        CancellationToken cancellationToken)
    {
        var account = await users
            .FindByUsernameAsync(realm.OrDefault, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            await RecordAsync(actor, "user.email", realm, null, handle,
                AdminAuditOutcome.Refused, null, cancellationToken).ConfigureAwait(false);

            return new EmailChangeResult(AdministrationStatus.NoSuchAccount);
        }

        var isVerified = email is not null && verified;

        var applied = await users
            .SetEmailAsync(account.Subject, email, isVerified, cancellationToken)
            .ConfigureAwait(false);

        // The address is not in the entry. It is on the account, and a log that accumulated every
        // address a person has ever had is a second copy of the directory that nothing deletes from.
        await RecordAsync(actor, "user.email", realm, account.Subject, handle,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            email is null ? "cleared" : isVerified ? "set, verified" : "set, unverified",
            cancellationToken).ConfigureAwait(false);

        return applied
            ? new EmailChangeResult(AdministrationStatus.Ok, account.Subject, email, isVerified)
            : new EmailChangeResult(AdministrationStatus.Gone, account.Subject);
    }

    /// <summary>Mark an account a person or a service.</summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose account.</param>
    /// <param name="kind">What it is.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// <para>
    /// <b>The only way to change it, and it is an administrator's.</b> The kind decides what every
    /// resource server provisions for this subject, so an account cannot choose its own: no
    /// self-service route and no sign-in path reaches this method. It is audited for the reason a
    /// role change is.
    /// </para>
    /// <para>
    /// <b>Creating a service account's client does not call this, and refuses an account that is
    /// not marked a service.</b> A token's <c>principal_kind</c> comes from the owner's kind, and a
    /// resource server that provisions on that claim sees an ordinary user where it should have seen
    /// a machine - measured 2026-12-08, when a person-kind account was given a client and the first
    /// token it obtained was provisioned as a standard user. Marking the account here as a side
    /// effect of issuing a secret would change what every token of a person says without anybody
    /// having asked, so the client is refused with <see cref="AdministrationStatus.NotAService"/>
    /// and the administrator marks the account first, through this method or an
    /// <see cref="AdminProposalActions.AccountKind"/> proposal.
    /// </para>
    /// <para>
    /// Tokens already issued keep what they said until they expire, as with a role.
    /// </para>
    /// </remarks>
    public async Task<KindChangeResult> SetKindAsync(
        Actor actor,
        RealmId realm,
        string handle,
        AccountKind kind,
        CancellationToken cancellationToken)
    {
        var account = await users
            .FindByUsernameAsync(realm.OrDefault, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            await RecordAsync(actor, "user.kind", realm, null, handle,
                AdminAuditOutcome.Refused, null, cancellationToken).ConfigureAwait(false);

            return new KindChangeResult(AdministrationStatus.NoSuchAccount);
        }

        var applied = await users
            .SetKindAsync(account.Subject, kind, cancellationToken)
            .ConfigureAwait(false);

        await RecordAsync(actor, "user.kind", realm, account.Subject, handle,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            KindDetail(kind), cancellationToken).ConfigureAwait(false);

        return applied
            ? new KindChangeResult(AdministrationStatus.Ok, account.Subject, kind)
            : new KindChangeResult(AdministrationStatus.Gone, account.Subject);
    }

    /// <summary>The longest display name an account may have, in UTF-16 code units.</summary>
    /// <remarks>
    /// A group's limit, and the width of the stored column. Counted in code units, the way
    /// <see cref="string.Length"/> and the column count them, so a limit a client enforces with
    /// <c>maxlength</c> and the one enforced here are the same number.
    /// </remarks>
    public const int MaxDisplayNameLength = 128;

    /// <summary>
    /// Whether <paramref name="value"/> is a display name this server will store, and the form it
    /// would be stored in.
    /// </summary>
    /// <param name="value">What was typed or sent. <see langword="null"/> is treated as empty.</param>
    /// <param name="normalized">
    /// The name to store: <paramref name="value"/> without surrounding whitespace, or
    /// <see langword="null"/> when <paramref name="value"/> is empty and the name is to be cleared.
    /// </param>
    /// <returns><see langword="false"/> when the value must be refused.</returns>
    /// <remarks>
    /// <para>
    /// <b>One rule for every way in.</b> The admin API, the MCP tool and the self-service form all
    /// call this before they write, so a name one of them takes is a name all of them take.
    /// </para>
    /// <para>
    /// <b>Empty clears and blank refuses.</b> A field left empty is somebody removing a name; a
    /// field holding only spaces is a name that would show as nothing, which is a mistake and not an
    /// intention.
    /// </para>
    /// <para>
    /// <b>Refused: longer than <see cref="MaxDisplayNameLength"/>, control characters (a line break
    /// in a name is somebody forging the next line of a log), the line and paragraph separators, and
    /// the bidirectional override and isolate characters that reorder the text around a name.</b>
    /// Format characters in general are kept: the zero-width joiner holds an emoji sequence together
    /// and the zero-width non-joiner is part of ordinary Persian spelling, and refusing either would
    /// refuse real names.
    /// </para>
    /// </remarks>
    public static bool TryNormalizeDisplayName(string? value, out string? normalized)
    {
        normalized = null;

        if (string.IsNullOrEmpty(value))
        {
            return true;
        }

        var trimmed = value.Trim();

        if (trimmed.Length == 0 || trimmed.Length > MaxDisplayNameLength)
        {
            return false;
        }

        foreach (var c in trimmed)
        {
            if (char.IsControl(c)
                || c is '\u2028' or '\u2029'
                || c is >= '\u202A' and <= '\u202E'
                || c is >= '\u2066' and <= '\u2069')
            {
                return false;
            }
        }

        normalized = trimmed;

        return true;
    }

    /// <summary>
    /// Give an account the name it is shown by, or take the name away.
    /// </summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose account.</param>
    /// <param name="displayName">
    /// The name, or <see langword="null"/> or empty to clear it. Already checked by
    /// <see cref="TryNormalizeDisplayName"/>: one this refuses is a caller's bug and is thrown, not
    /// reported, so a surface that forgot the check fails loudly in its own tests.
    /// </param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// <para>
    /// <b>The name describes and never identifies.</b> Nothing keys on it, it is not unique, and
    /// changing it changes no scope, role or grant. It is audited all the same, for the reason a
    /// role change is: it is words a screen shows next to an account, and who put them there is the
    /// question asked when somebody finds theirs wrong. The detail carries the new name, as a
    /// group's does, and nothing about the old one.
    /// </para>
    /// <para>
    /// <b>One method for the administrator and the account's holder.</b> Whether the actor may name
    /// <i>this</i> account is the caller's decision - the admin surfaces check their scope and the
    /// protected roles, <c>/me</c> checks that the account is the one signed in - and the audit line
    /// records who acted.
    /// </para>
    /// <para>
    /// Tokens already issued keep what they said until they expire, as with a role.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException"><paramref name="displayName"/> is not a name this server stores.</exception>
    public async Task<DisplayNameChangeResult> SetDisplayNameAsync(
        Actor actor,
        RealmId realm,
        string handle,
        string? displayName,
        CancellationToken cancellationToken)
    {
        if (!TryNormalizeDisplayName(displayName, out var name))
        {
            throw new ArgumentException(
                $"A display name is at most {MaxDisplayNameLength} characters, is not blank and holds no "
                + "control or direction-override characters. Check it with TryNormalizeDisplayName first.",
                nameof(displayName));
        }

        var account = await users
            .FindByUsernameAsync(realm.OrDefault, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            await RecordAsync(actor, "user.name", realm, null, handle,
                AdminAuditOutcome.Refused, null, cancellationToken).ConfigureAwait(false);

            return new DisplayNameChangeResult(AdministrationStatus.NoSuchAccount);
        }

        var applied = await users
            .SetDisplayNameAsync(account.Subject, name, cancellationToken)
            .ConfigureAwait(false);

        await RecordAsync(actor, "user.name", realm, account.Subject, handle,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            "display_name=" + name, cancellationToken).ConfigureAwait(false);

        return applied
            ? new DisplayNameChangeResult(AdministrationStatus.Ok, account.Subject, name)
            : new DisplayNameChangeResult(AdministrationStatus.Gone, account.Subject);
    }

    /// <summary>Revoke every grant this account holds. <c>E-30</c>.</summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose sessions.</param>
    /// <param name="now">When the revocation happened.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// <para>
    /// <b>Refresh chains stop immediately; access tokens do not.</b> The refresh handler loads the
    /// grant and refuses when it is not active, so every chain descended from a revoked grant is
    /// dead on its next rotation. An access token already issued is signed rather than looked up,
    /// and <c>IGrantStore.IsRevokedAsync</c> - the denylist a resource server would consult - is
    /// called by nothing in this repository. So "signed out everywhere" is true after one access
    /// token lifetime and not before, and an operator responding to a compromise should know which
    /// of the two they just did.
    /// </para>
    /// <para>
    /// <b>The account is untouched.</b> This does not disable it and does not change the password;
    /// somebody who still knows the password signs straight back in. Revoking sessions, disabling
    /// and resetting a password are three operations because they answer three different questions,
    /// and an incident usually wants more than one of them.
    /// </para>
    /// </remarks>
    public async Task<SessionRevocationResult> RevokeSessionsAsync(
        Actor actor, RealmId realm, string handle, DateTimeOffset now, CancellationToken cancellationToken)
    {
        RequireGrants();

        var account = await users
            .FindByUsernameAsync(realm.OrDefault, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            await RecordAsync(actor, "user.sessions.revoke", realm, null, handle,
                AdminAuditOutcome.Refused, null, cancellationToken).ConfigureAwait(false);

            return new SessionRevocationResult(AdministrationStatus.NoSuchAccount);
        }

        var revoked = await grants!
            .RevokeAllForSubjectAsync(account.Subject, now, cancellationToken)
            .ConfigureAwait(false);

        // Succeeded even at zero. There were no live grants, which is a true and useful answer -
        // recording it as a refusal would put "somebody tried and was stopped" in the log for an
        // operator who did exactly what they meant to.
        await RecordAsync(actor, "user.sessions.revoke", realm, account.Subject, handle,
            AdminAuditOutcome.Succeeded,
            "revoked=" + revoked.ToString(System.Globalization.CultureInfo.InvariantCulture),
            cancellationToken).ConfigureAwait(false);

        return new SessionRevocationResult(AdministrationStatus.Ok, account.Subject, revoked);
    }

    /// <summary>Anonymise an account. Irreversible. <c>E-31</c>.</summary>
    /// <param name="actor">Who is asking.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose account.</param>
    /// <param name="now">When it happened.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// <para>
    /// Username becomes a tombstone, email and credential and role are gone, external links are
    /// deleted, the account is disabled, and every grant is revoked. <b>The subject row stays</b>,
    /// so audit entries and grant history keep their referent - an audit trail that empties when the
    /// audited party asks is not an audit trail.
    /// </para>
    /// <para>
    /// <b>Sessions first, then the account, and the order is the recovery story.</b> These are two
    /// writes and nothing here can make them one. Anonymising first and dying in between would leave
    /// a tombstoned account whose refresh tokens still mint - a session belonging to a person the
    /// directory says is gone. This way round, dying in between leaves an ordinary account whose
    /// owner has been signed out, which is a state an operator can see and rerun.
    /// </para>
    /// </remarks>
    public async Task<AnonymisationResult> AnonymiseAsync(
        Actor actor, RealmId realm, string handle, DateTimeOffset now, CancellationToken cancellationToken)
    {
        RequireGrants();

        var account = await users
            .FindByUsernameAsync(realm.OrDefault, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            await RecordAsync(actor, "user.anonymise", realm, null, handle,
                AdminAuditOutcome.Refused, null, cancellationToken).ConfigureAwait(false);

            return new AnonymisationResult(AdministrationStatus.NoSuchAccount);
        }

        var revoked = await grants!
            .RevokeAllForSubjectAsync(account.Subject, now, cancellationToken)
            .ConfigureAwait(false);

        var tombstone = TombstonePrefix + account.Subject.Value;

        var applied = await users
            .AnonymiseAsync(account.Subject, tombstone, now, cancellationToken)
            .ConfigureAwait(false);

        // The handle as typed is in the entry, which is the one place it survives - the account no
        // longer carries it. That is deliberate and it is the boundary of what this operation
        // promises: the directory stops naming the person, and the record of who was administered
        // stays readable, because otherwise nobody can answer "was this done properly".
        await RecordAsync(actor, "user.anonymise", realm, account.Subject, handle,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            "revoked=" + revoked.ToString(System.Globalization.CultureInfo.InvariantCulture),
            cancellationToken).ConfigureAwait(false);

        return applied
            ? new AnonymisationResult(AdministrationStatus.Ok, account.Subject, tombstone, revoked)
            : new AnonymisationResult(AdministrationStatus.Gone, account.Subject, null, revoked);
    }

    /// <summary>
    /// Destroy every outstanding reset link for this account. <c>S-47</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Called after the password has actually changed, on every route that changes one. A link that
    /// still works afterwards is a second key to the account, held by whoever asked for it - which
    /// on the operator route may be a person who has since been let go, and on the self-service
    /// route may be the attacker whose access is the reason the password is being changed.
    /// </para>
    /// <para>
    /// Silent when no store is registered, because a deployment without the email flows has no
    /// links. It is not a failure to destroy nothing.
    /// </para>
    /// </remarks>
    private Task DestroyResetLinksAsync(SubjectId subject, CancellationToken cancellationToken) =>
        tokens is null
            ? Task.CompletedTask
            : tokens.DeleteForSubjectAsync(subject, UserTokenPurpose.PasswordReset, cancellationToken);

    /// <summary>The two session operations need a grant store; say which line is missing.</summary>
    private void RequireGrants()
    {
        if (grants is null)
        {
            throw new InvalidOperationException(
                "Ending somebody's sessions revokes their grants, and no IGrantStore is registered. "
                + "AddBoltwayAuthorizationServer registers one with either storage package. "
                + "Every operation here except this one and anonymise works without it.");
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Roles
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The roles a realm defines, ordered by id.</summary>
    /// <remarks>
    /// Not audited. Reading the directory's own vocabulary changes nothing and happens on every
    /// render of the page that offers it, so an entry per call would bury the writes that matter.
    /// </remarks>
    public Task<IReadOnlyList<RoleDefinition>> ListRolesAsync(
        RealmId realm, CancellationToken cancellationToken) =>
        Roles.ListAsync(realm, cancellationToken);

    /// <summary>One role, or null.</summary>
    public Task<RoleDefinition?> FindRoleAsync(
        RealmId realm, string id, CancellationToken cancellationToken) =>
        Roles.FindAsync(realm, id, cancellationToken);

    /// <summary>Define a role. Throws when the realm already defines that id.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">The directory.</param>
    /// <param name="id">The immutable id a token will carry.</param>
    /// <param name="name">What to call it, defaulting to the id.</param>
    /// <param name="permissions">What it stands for, in the resource server's vocabulary.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <exception cref="InvalidOperationException">The realm already defines that id.</exception>
    public async Task<RoleDefinition> CreateRoleAsync(
        Actor actor,
        RealmId realm,
        string id,
        string? name,
        IEnumerable<string> permissions,
        CancellationToken cancellationToken)
    {
        // Built before the audit entry, so a malformed id or a permission carrying whitespace is
        // refused without a "role.create succeeded" line to explain away afterwards.
        var role = new RoleDefinition(id, string.IsNullOrWhiteSpace(name) ? id : name, permissions)
        {
            Realm = realm.OrDefault,
        };

        await Roles.StoreAsync(role, cancellationToken).ConfigureAwait(false);

        await RecordAsync(actor, "role.create", realm, null, id, AdminAuditOutcome.Succeeded,
            Detail(role), cancellationToken).ConfigureAwait(false);

        return role;
    }

    /// <summary>Define the roles a deployment declares, skipping every one already defined.</summary>
    /// <param name="actor">Who is doing this - the CLI, when this runs from the migrate step.</param>
    /// <param name="realm">The directory.</param>
    /// <param name="seeds">What should exist.</param>
    /// <param name="cancellationToken">Cancels the writes.</param>
    /// <returns>One outcome per seed, in the seeds' order.</returns>
    /// <remarks>
    /// <para>
    /// <b>Create-if-absent, never converge-to-config.</b> After bootstrap the definitions belong to
    /// the admin surface, so a seed that finds its role already defined leaves it exactly as it is
    /// - name and permissions both - even when they differ from the seed. Re-asserting the seed on
    /// every deploy would quietly revert any edit an operator made in between, which turns the
    /// roles page into a lie that holds until the next deploy.
    /// </para>
    /// <para>
    /// Every seed is validated before anything is written, so one malformed entry fails the whole
    /// pass rather than applying half of it - a deploy log then shows either what was done or one
    /// message naming what to fix, never both. Validation must not depend on absence, or a typo in
    /// a seed would sit unnoticed exactly as long as the role it names exists.
    /// </para>
    /// <para>
    /// Each created role is audited through <see cref="CreateRoleAsync"/>; a skip writes no entry,
    /// because it changes nothing and this runs on every deploy - an entry per deploy per role
    /// would bury the writes that matter.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">A seed breaks <see cref="RoleDefinition"/>'s rules.</exception>
    public async Task<IReadOnlyList<SeededRole>> SeedRolesAsync(
        Actor actor, RealmId realm, IReadOnlyList<RoleSeed> seeds, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(seeds);

        foreach (var seed in seeds)
        {
            _ = new RoleDefinition(seed.Id, seed.Name ?? seed.Id, seed.Permissions ?? []);
        }

        var outcomes = new List<SeededRole>(seeds.Count);

        foreach (var seed in seeds)
        {
            // The find resolves the Roles property first, so the "no store registered" failure
            // surfaces here and cannot reach the catch below wearing the wrong meaning.
            if (await FindRoleAsync(realm, seed.Id, cancellationToken).ConfigureAwait(false) is not null)
            {
                outcomes.Add(new SeededRole(seed.Id, Created: false));
                continue;
            }

            try
            {
                await CreateRoleAsync(
                    actor, realm, seed.Id, seed.Name, seed.Permissions ?? [], cancellationToken)
                    .ConfigureAwait(false);

                outcomes.Add(new SeededRole(seed.Id, Created: true));
            }
            catch (InvalidOperationException)
            {
                // Defined between the read and the write - a concurrent migrate, or an operator on
                // the admin page at the wrong second. The role exists, which is all a seed asks for,
                // so this is the same outcome as finding it above, not a failure to report.
                outcomes.Add(new SeededRole(seed.Id, Created: false));
            }
        }

        return outcomes;
    }

    /// <summary>Reword a role. False when the realm does not define it.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">The directory.</param>
    /// <param name="id">The role id.</param>
    /// <param name="name">The new name.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    public async Task<bool> SetRoleNameAsync(
        Actor actor, RealmId realm, string id, string name, CancellationToken cancellationToken)
    {
        var applied = await Roles.SetNameAsync(realm, id, name, cancellationToken).ConfigureAwait(false);

        await RecordAsync(actor, "role.name", realm, null, id,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            applied ? "name=" + name : null, cancellationToken).ConfigureAwait(false);

        return applied;
    }

    /// <summary>Replace what a role stands for. False when the realm does not define it.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">The directory.</param>
    /// <param name="id">The role id.</param>
    /// <param name="permissions">The new permissions, replacing all of them.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// The audit detail is the whole new set rather than a diff, because a diff is only readable
    /// next to the entry before it and this line has to stand alone in a log somebody greps.
    /// </remarks>
    public async Task<bool> SetRolePermissionsAsync(
        Actor actor,
        RealmId realm,
        string id,
        IEnumerable<string> permissions,
        CancellationToken cancellationToken)
    {
        var listed = permissions.ToList();

        var applied = await Roles
            .SetPermissionsAsync(realm, id, listed, cancellationToken)
            .ConfigureAwait(false);

        await RecordAsync(actor, "role.permissions", realm, null, id,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            applied ? "permissions=" + string.Join(' ', listed.Order(StringComparer.Ordinal)) : null,
            cancellationToken).ConfigureAwait(false);

        return applied;
    }

    /// <summary>Remove a role and every assignment of it. False when it was not there.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">The directory.</param>
    /// <param name="id">The role id.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// Accounts holding only this role are left holding none. That is the least-privileged outcome
    /// rather than a refusal, and the audit entry is the only record that it happened to them -
    /// which is why this one is audited even when it changes nobody.
    /// </remarks>
    public async Task<bool> DeleteRoleAsync(
        Actor actor, RealmId realm, string id, CancellationToken cancellationToken)
    {
        var deleted = await Roles.DeleteAsync(realm, id, cancellationToken).ConfigureAwait(false);

        await RecordAsync(actor, "role.delete", realm, null, id,
            deleted ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            null, cancellationToken).ConfigureAwait(false);

        return deleted;
    }

    /// <summary>Replace which roles an account holds.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">The directory.</param>
    /// <param name="handle">Whose account.</param>
    /// <param name="assigned">The ids it should hold, replacing all of them.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// The multi-valued sibling of <see cref="SetRoleAsync"/>, which stays because one role is what
    /// almost every caller means and <c>set-role ada founder</c> should not have to become a list.
    /// </remarks>
    public async Task<RolesChangeResult> SetRolesAsync(
        Actor actor,
        RealmId realm,
        string handle,
        IReadOnlyList<string> assigned,
        CancellationToken cancellationToken)
    {
        var account = await users.FindByUsernameAsync(realm, handle, cancellationToken).ConfigureAwait(false);

        if (account is null)
        {
            await RecordAsync(actor, "user.roles", realm, null, handle,
                AdminAuditOutcome.Refused, null, cancellationToken).ConfigureAwait(false);

            return new RolesChangeResult(AdministrationStatus.NoSuchAccount);
        }

        var applied = await users
            .SetRolesAsync(account.Subject, assigned, cancellationToken)
            .ConfigureAwait(false);

        await RecordAsync(actor, "user.roles", realm, account.Subject, handle,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            assigned.Count == 0 ? "cleared" : "roles=" + string.Join(' ', assigned),
            cancellationToken).ConfigureAwait(false);

        return applied
            ? new RolesChangeResult(AdministrationStatus.Ok, account.Subject, assigned)
            : new RolesChangeResult(AdministrationStatus.Gone);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Groups
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The groups a realm defines, ordered by name.</summary>
    /// <remarks>Not audited, for the reason <see cref="ListRolesAsync"/> gives.</remarks>
    public Task<IReadOnlyList<GroupDefinition>> ListGroupsAsync(
        RealmId realm, CancellationToken cancellationToken) =>
        Groups.ListAsync(realm, cancellationToken);

    /// <summary>One group, or null.</summary>
    public Task<GroupDefinition?> FindGroupAsync(
        RealmId realm, string name, CancellationToken cancellationToken) =>
        Groups.FindAsync(realm, name, cancellationToken);

    /// <summary>Define a group. Throws when the realm already defines that name.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">The directory.</param>
    /// <param name="name">The name a token will carry, which never changes.</param>
    /// <param name="displayName">What to call it, defaulting to the name.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <exception cref="ArgumentException">The name or display name breaks <see cref="GroupDefinition"/>'s rules.</exception>
    /// <exception cref="InvalidOperationException">The realm already defines that name.</exception>
    public async Task<GroupDefinition> CreateGroupAsync(
        Actor actor, RealmId realm, string name, string? displayName, CancellationToken cancellationToken)
    {
        // Built before anything is written or audited, so a malformed name is refused without a
        // "group.create succeeded" line to explain away.
        var group = new GroupDefinition(name, string.IsNullOrWhiteSpace(displayName) ? name : displayName)
        {
            Realm = realm.OrDefault,
        };

        await Groups.StoreAsync(group, cancellationToken).ConfigureAwait(false);

        await RecordAsync(actor, "group.create", realm, null, name, AdminAuditOutcome.Succeeded,
            "display_name=" + group.DisplayName, cancellationToken).ConfigureAwait(false);

        return group;
    }

    /// <summary>Reword a group. False when the realm does not define it.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">The directory.</param>
    /// <param name="name">The group's name.</param>
    /// <param name="displayName">The new display name.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <exception cref="ArgumentException">The display name is blank or too long.</exception>
    public async Task<bool> SetGroupDisplayNameAsync(
        Actor actor, RealmId realm, string name, string displayName, CancellationToken cancellationToken)
    {
        var applied = await Groups.SetDisplayNameAsync(realm, name, displayName, cancellationToken)
            .ConfigureAwait(false);

        await RecordAsync(actor, "group.name", realm, null, name,
            applied ? AdminAuditOutcome.Succeeded : AdminAuditOutcome.Refused,
            applied ? "display_name=" + displayName : null, cancellationToken).ConfigureAwait(false);

        return applied;
    }

    /// <summary>
    /// The direct members of a group, each account with its current handle; or null when the realm
    /// does not define it.
    /// </summary>
    /// <param name="realm">The directory.</param>
    /// <param name="name">The group's name.</param>
    /// <param name="cancellationToken">Cancels the reads.</param>
    /// <remarks>
    /// One account read per member account. This is the page an administrator opens for one group,
    /// not a path any token takes, and resolving handles here is what keeps a subject out of the
    /// sentence a person reads.
    /// </remarks>
    public async Task<IReadOnlyList<GroupMemberListing>?> ListGroupMembersAsync(
        RealmId realm, string name, CancellationToken cancellationToken)
    {
        var members = await Groups.ListMembersAsync(realm, name, cancellationToken).ConfigureAwait(false);

        if (members is null)
        {
            return null;
        }

        var listed = new List<GroupMemberListing>(members.Count);

        foreach (var member in members)
        {
            var handle = member.Kind is GroupMemberKind.User
                ? (await users.FindBySubjectAsync(SubjectId.FromStorage(member.Id), cancellationToken)
                    .ConfigureAwait(false))?.Username
                : null;

            listed.Add(new GroupMemberListing(member, handle));
        }

        return listed;
    }

    /// <summary>
    /// Every account in a group, nested groups opened, each once and ordered by handle; or null when
    /// the realm does not define the group.
    /// </summary>
    /// <param name="realm">The directory.</param>
    /// <param name="name">The group's name.</param>
    /// <param name="cancellationToken">Cancels the reads.</param>
    /// <remarks>
    /// <para>
    /// Walks one group at a time and visits each group once, so a directory that holds a loop anyway
    /// (restored from two backups, or written by something other than the add call) terminates, which
    /// is the contract <see cref="IGroupStore.FindGroupsOfAsync"/> states for the opposite direction.
    /// A group that is nested but no longer defined contributes nothing rather than failing the read.
    /// </para>
    /// <para>
    /// An account the directory no longer holds is left out, not listed with an empty handle: this is
    /// the answer a resource server acts on, and it has nothing to act on for a member with no handle.
    /// <see cref="ListGroupMembersAsync"/> shows such a member, for the administrator who should
    /// remove it. An account that belongs to another realm is left out for the same reason.
    /// Three different things look alike here and are not: a <b>disabled</b> account is listed with
    /// its handle and <c>Active = false</c>; an <b>anonymised</b> account is listed too, under the
    /// tombstone handle anonymising gave it and <c>Active = false</c>, because the membership row
    /// still names a stored account; only an account the store does not return, or one from
    /// another realm, is absent. Not audited, for the reason <see cref="ListRolesAsync"/> gives.
    /// </para>
    /// <para>
    /// <b>Cost:</b> one store read per nested group and one per distinct account, run in sequence.
    /// Like <see cref="ListGroupMembersAsync"/> this is an administrator's or a resource server's
    /// occasional question, not a path any token takes, so it is not batched; a caller that asks per
    /// request should cache the answer.
    /// </para>
    /// </remarks>
    public async Task<IReadOnlyList<FlattenedGroupMember>?> ListFlattenedGroupMembersAsync(
        RealmId realm, string name, CancellationToken cancellationToken)
    {
        var first = await Groups.ListMembersAsync(realm, name, cancellationToken).ConfigureAwait(false);

        if (first is null)
        {
            return null;
        }

        var visited = new HashSet<string>(StringComparer.Ordinal) { name };
        var subjects = new HashSet<string>(StringComparer.Ordinal);
        var pending = new Queue<IReadOnlyList<GroupMember>>();
        pending.Enqueue(first);

        while (pending.TryDequeue(out var members))
        {
            foreach (var member in members)
            {
                if (member.Kind is GroupMemberKind.User)
                {
                    subjects.Add(member.Id);
                }
                else if (visited.Add(member.Id)
                    && await Groups.ListMembersAsync(realm, member.Id, cancellationToken).ConfigureAwait(false)
                        is { } nested)
                {
                    pending.Enqueue(nested);
                }
            }
        }

        var flattened = new List<FlattenedGroupMember>(subjects.Count);

        foreach (var subject in subjects)
        {
            var account = await users.FindBySubjectAsync(SubjectId.FromStorage(subject), cancellationToken)
                .ConfigureAwait(false);

            // FindBySubjectAsync is not realm-aware, so a membership naming a subject that lives in
            // another realm would otherwise surface its handle in this realm's answer.
            if (account is not null && account.Realm.OrDefault == realm.OrDefault)
            {
                flattened.Add(new FlattenedGroupMember(account.Username, account.IsActive));
            }
        }

        flattened.Sort((a, b) => string.CompareOrdinal(a.Handle, b.Handle));

        return flattened;
    }

    /// <summary>Add an account or a group to a group.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">The directory.</param>
    /// <param name="name">The group to add to.</param>
    /// <param name="kind">Whether <paramref name="reference"/> names an account or a group.</param>
    /// <param name="reference">An account's handle, or a group's name.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// <para>
    /// An account is named by its handle, which is what a person types, and stored by its subject,
    /// which is what never changes; <see cref="GroupMember"/> says why. A service account is an
    /// account, so this is also how a client that acts as one joins a group.
    /// </para>
    /// <para>
    /// A refused addition is audited with its reason, the cycle's chain included: a log that holds
    /// only successes cannot show somebody trying to build a loop.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">A group name breaks <see cref="GroupDefinition"/>'s rules.</exception>
    public async Task<GroupMemberChangeResult> AddGroupMemberAsync(
        Actor actor,
        RealmId realm,
        string name,
        GroupMemberKind kind,
        string reference,
        CancellationToken cancellationToken)
    {
        var (member, subject) = await ResolveMemberAsync(realm, kind, reference, cancellationToken)
            .ConfigureAwait(false);

        if (member is not { } resolved)
        {
            await RecordAsync(actor, "group.member.add", realm, null, name, AdminAuditOutcome.Refused,
                MemberDetail(kind, reference) + " no_such_account", cancellationToken).ConfigureAwait(false);

            return new GroupMemberChangeResult(GroupMemberChangeStatus.NoSuchAccount);
        }

        var outcome = await Groups.AddMemberAsync(realm, name, resolved, cancellationToken).ConfigureAwait(false);
        var status = Map(outcome.Status);

        await RecordAsync(actor, "group.member.add", realm, subject, name,
            status is GroupMemberChangeStatus.Added or GroupMemberChangeStatus.AlreadyMember
                ? AdminAuditOutcome.Succeeded
                : AdminAuditOutcome.Refused,
            MemberDetail(kind, reference) + " " + StatusDetail(status)
                + (outcome.Cycle.Count > 0 ? " cycle=" + string.Join('>', outcome.Cycle) : string.Empty),
            cancellationToken).ConfigureAwait(false);

        return new GroupMemberChangeResult(status) { Cycle = outcome.Cycle };
    }

    /// <summary>Remove an account or a group from a group.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">The directory.</param>
    /// <param name="name">The group to remove from.</param>
    /// <param name="kind">Whether <paramref name="reference"/> names an account or a group.</param>
    /// <param name="reference">An account's handle, or a group's name.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// Takes effect at the member's next token. One already issued keeps the group until it
    /// expires, unless the resource server checks revocation; <c>GroupsClaimOptions</c> says so too.
    /// </remarks>
    /// <exception cref="ArgumentException">A group name breaks <see cref="GroupDefinition"/>'s rules.</exception>
    public async Task<GroupMemberChangeResult> RemoveGroupMemberAsync(
        Actor actor,
        RealmId realm,
        string name,
        GroupMemberKind kind,
        string reference,
        CancellationToken cancellationToken)
    {
        var (member, subject) = await ResolveMemberAsync(realm, kind, reference, cancellationToken)
            .ConfigureAwait(false);

        if (member is not { } resolved)
        {
            await RecordAsync(actor, "group.member.remove", realm, null, name, AdminAuditOutcome.Refused,
                MemberDetail(kind, reference) + " no_such_account", cancellationToken).ConfigureAwait(false);

            return new GroupMemberChangeResult(GroupMemberChangeStatus.NoSuchAccount);
        }

        var outcome = await Groups.RemoveMemberAsync(realm, name, resolved, cancellationToken).ConfigureAwait(false);
        var status = Map(outcome.Status);

        await RecordAsync(actor, "group.member.remove", realm, subject, name,
            status is GroupMemberChangeStatus.Removed or GroupMemberChangeStatus.NotMember
                ? AdminAuditOutcome.Succeeded
                : AdminAuditOutcome.Refused,
            MemberDetail(kind, reference) + " " + StatusDetail(status), cancellationToken).ConfigureAwait(false);

        return new GroupMemberChangeResult(status);
    }

    /// <summary>The stored member a handle or group name names, and the account's subject when it is one.</summary>
    /// <returns>A null member when <paramref name="kind"/> is a user and no account has that handle.</returns>
    private async Task<(GroupMember? Member, SubjectId? Subject)> ResolveMemberAsync(
        RealmId realm, GroupMemberKind kind, string reference, CancellationToken cancellationToken)
    {
        switch (kind)
        {
            case GroupMemberKind.User:
                var account = await users.FindByUsernameAsync(realm, reference, cancellationToken)
                    .ConfigureAwait(false);

                return account is null ? (null, null) : (GroupMember.User(account.Subject), account.Subject);

            case GroupMemberKind.Group:
                return (GroupMember.Group(reference), null);

            default:
                throw new ArgumentException($"`{kind}` is not a member kind.", nameof(kind));
        }
    }

    private static GroupMemberChangeStatus Map(GroupMembershipStatus status) => status switch
    {
        GroupMembershipStatus.Added => GroupMemberChangeStatus.Added,
        GroupMembershipStatus.AlreadyMember => GroupMemberChangeStatus.AlreadyMember,
        GroupMembershipStatus.Removed => GroupMemberChangeStatus.Removed,
        GroupMembershipStatus.NotMember => GroupMemberChangeStatus.NotMember,
        GroupMembershipStatus.NoSuchGroup => GroupMemberChangeStatus.NoSuchGroup,
        GroupMembershipStatus.NoSuchMemberGroup => GroupMemberChangeStatus.NoSuchMemberGroup,
        GroupMembershipStatus.Cycle => GroupMemberChangeStatus.Cycle,
        _ => throw new InvalidOperationException($"The group store answered `{status}`, which no store may."),
    };

    /// <summary>A member as one audit detail, in the words the admin API uses.</summary>
    private static string MemberDetail(GroupMemberKind kind, string reference) =>
        (kind is GroupMemberKind.Group ? "group=" : "user=") + reference;

    private static string StatusDetail(GroupMemberChangeStatus status) => status switch
    {
        GroupMemberChangeStatus.Added => "added",
        GroupMemberChangeStatus.AlreadyMember => "already_member",
        GroupMemberChangeStatus.Removed => "removed",
        GroupMemberChangeStatus.NotMember => "not_member",
        GroupMemberChangeStatus.NoSuchGroup => "no_such_group",
        GroupMemberChangeStatus.NoSuchAccount => "no_such_account",
        GroupMemberChangeStatus.NoSuchMemberGroup => "no_such_member_group",
        GroupMemberChangeStatus.Cycle => "cycle",
        _ => "unknown",
    };

    /// <summary>
    /// Give an account a service account: a client that acts as it, with its own secret.
    /// </summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose account the client will act as.</param>
    /// <param name="scopes">Exactly what its tokens will carry.</param>
    /// <param name="cancellationToken">Cancels the writes.</param>
    /// <remarks>
    /// <para>
    /// <b>Scopes are a parameter and cannot be derived.</b> A role holds <i>permissions</i> -
    /// <c>docs_read</c>, in the resource server's vocabulary - and a token carries <i>scopes</i>,
    /// <c>docs:read</c>, in OAuth's. Nothing maps one to the other, and inventing a mapping here would
    /// be this library guessing at a vocabulary that belongs to somebody else's resource server.
    /// So the caller names them, and whoever presses the button sees what they are granting.
    /// </para>
    /// <para>
    /// <b>An account that is not marked a service is refused its first client</b> with
    /// <see cref="AdministrationStatus.NotAService"/>, audited as a refused <c>client.create</c>.
    /// Rotating a client that already exists is not refused, whatever its owner's kind is now: the
    /// refusal is about issuing a credential nobody can provision correctly, and refusing the
    /// rotation would leave a leaked secret with no remedy but deleting the client.
    /// </para>
    /// <para>
    /// <b>Calling it again rotates the secret rather than refusing.</b> The plaintext exists once,
    /// so "I lost it" has to have an answer, and the honest one is a new secret rather than an
    /// escrowed copy. The client id and the owner are unchanged, and the audit line says
    /// <c>client.rotate</c> so the two are not one event in the log. <b>The scopes are whatever
    /// this call names</b>: a caller that means only to rotate sends the ones the client already
    /// holds, and one that means only to change them uses
    /// <see cref="SetServiceAccountScopesAsync"/>, which leaves the credential alone. This
    /// sentence used to say the scopes were unchanged, which was true of no caller that sent
    /// different ones.
    /// </para>
    /// <para>
    /// <b>The owner's roles are the ceiling on what the token can do.</b> Nothing here checks it,
    /// because there is nothing to check against yet - roles move after a service account is made.
    /// <c>ClientCredentialsGrant</c> applies it at every token request instead, refusing to issue
    /// when the owner is not entitled to a scope the client holds.
    ///
    /// This paragraph used to say the ceiling was applied "when the token is used, by whatever
    /// reads its roles". Nothing did: <c>AdminAuthorization</c> deliberately reads only the scope,
    /// which is the correct division, and this grant took scope straight off the client record -
    /// so the ceiling was a sentence true of nowhere, and a service account owned by an account
    /// with no administrative role could rewrite the whole directory.
    ///
    /// What it means for a caller is unchanged: pointing this at an account that holds every role
    /// creates a credential with that reach, and the surface offering it should say so.
    /// </para>
    /// </remarks>
    public async Task<ServiceAccountResult> CreateServiceAccountAsync(
        Actor actor,
        RealmId realm,
        string handle,
        IReadOnlyList<string> scopes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(scopes);

        var account = await users.FindByUsernameAsync(realm, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            await RecordAsync(actor, "client.create", realm, null, handle,
                AdminAuditOutcome.Refused, "no such account", cancellationToken).ConfigureAwait(false);

            return new ServiceAccountResult(AdministrationStatus.NoSuchAccount);
        }

        // Refused rather than issued with nothing, because the grant refuses an empty scope set at
        // the token endpoint - so this would otherwise mint a credential that can never obtain a
        // token, and the operator would find out at the service's first run rather than here.
        if (!ScopeSet.TryParse(string.Join(' ', scopes), out var parsed, out var scopeError)
            || parsed.IsEmpty)
        {
            await RecordAsync(actor, "client.create", realm, account.Subject, handle,
                AdminAuditOutcome.Refused, scopeError ?? "no scopes", cancellationToken)
                .ConfigureAwait(false);

            throw new ArgumentException(
                paramName: nameof(scopes),
                message: "A service account is issued exactly the scopes named here and nothing "
                    + "widens them, so it needs at least one. " + (scopeError ?? string.Empty));
        }

        var existing = await Clients.FindByOwnerAsync(account.Subject, cancellationToken)
            .ConfigureAwait(false);

        if (existing is null && account.Kind is not AccountKind.Service)
        {
            await RecordAsync(actor, "client.create", realm, account.Subject, handle,
                AdminAuditOutcome.Refused, "not_service " + KindDetail(account.Kind), cancellationToken)
                .ConfigureAwait(false);

            return new ServiceAccountResult(AdministrationStatus.NotAService);
        }

        // Derived from the handle rather than random, so the id a person reads in a config file
        // says whose account it acts as. Reused on rotation, because the id is what a deployed
        // service is configured with and changing it would make rotating a secret a redeploy.
        var clientId = ClientIdentifier.ForPreRegistered(existing?.ClientId.Value ?? $"svc-{handle}");

        var secret = OpaqueSecret.Generate(TokenPurpose.ClientSecret);

        await Clients.StoreAsync(
            new ClientRecord
            {
                ClientId = clientId,
                ClientType = ClientType.Confidential,
                TokenEndpointAuthMethod = ClientAuthMethod.ClientSecretBasic,

                // None, and that is what makes it a service account rather than a client somebody
                // authorizes: it never reaches /authorize, so a redirect URI would be a promise
                // nothing keeps.
                RedirectUris = [],
                GrantTypes = ["client_credentials"],
                ResponseTypes = ["code"],
                ClientName = existing?.ClientName ?? $"Service account for {handle}",
                AllowedScopes = parsed,
                Owner = account.Subject,
            },
            Sha256Hash.Of(secret),
            cancellationToken).ConfigureAwait(false);

        await RecordAsync(actor, existing is null ? "client.create" : "client.rotate", realm,
            account.Subject, handle, AdminAuditOutcome.Succeeded,
            $"client_id={clientId.Value} scopes={parsed.ToWireString()}", cancellationToken)
            .ConfigureAwait(false);

        return new ServiceAccountResult(AdministrationStatus.Ok, clientId.Value, secret.Wire);
    }

    /// <summary>Stop or restart an account's service account.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose service account.</param>
    /// <param name="enabled">Whether it may obtain tokens.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// <b>Not revocation.</b> It stops new tokens being issued; one already out lives until it
    /// expires. A service account holds no refresh token, so that window is one access-token
    /// lifetime and nothing can extend it - but it is not zero, and a caller telling somebody "this
    /// is off now" is telling them something that becomes true shortly.
    /// </remarks>
    public async Task<ServiceAccountResult> SetServiceAccountEnabledAsync(
        Actor actor, RealmId realm, string handle, bool enabled, CancellationToken cancellationToken)
    {
        var (account, client) = await FindServiceAccountAsync(realm, handle, cancellationToken)
            .ConfigureAwait(false);

        var action = enabled ? "client.enable" : "client.disable";

        if (client is null)
        {
            await RecordAsync(actor, action, realm, account?.Subject, handle,
                AdminAuditOutcome.Refused, "no service account", cancellationToken)
                .ConfigureAwait(false);

            return new ServiceAccountResult(AdministrationStatus.NoSuchAccount);
        }

        await Clients.SetEnabledAsync(client.ClientId, enabled, cancellationToken).ConfigureAwait(false);

        await RecordAsync(actor, action, realm, account!.Subject, handle,
            AdminAuditOutcome.Succeeded, $"client_id={client.ClientId.Value}", cancellationToken)
            .ConfigureAwait(false);

        return new ServiceAccountResult(AdministrationStatus.Ok, client.ClientId.Value);
    }

    /// <summary>
    /// Change what an account's service account may ask for, without issuing it again.
    /// </summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose service account.</param>
    /// <param name="scopes">The whole new set, replacing the one it holds.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// <para>
    /// <b>The client id and the secret are untouched, and that is the point of it.</b> The only
    /// way to change a service account's scopes used to be
    /// <see cref="CreateServiceAccountAsync"/> a second time, which stores the scopes it is
    /// handed and mints a new secret - so giving a running service one more scope meant
    /// reconfiguring it with a new credential, for a change that was not about the credential.
    /// </para>
    /// <para>
    /// The client is stored again with a <see langword="null"/> digest, which
    /// <see cref="IClientStore.StoreAsync"/> defines as "unchanged" on a client that exists. Its
    /// enabled flag rides on the record that was read, so a service account somebody stopped is
    /// still stopped afterwards.
    /// </para>
    /// <para>
    /// <b>Not revocation, in either direction.</b> A token already issued carries the scopes it
    /// was issued with until it expires, so narrowing takes effect one access-token lifetime
    /// later at most, and widening takes effect at the next token request. The owner's roles are
    /// still the ceiling, applied by <c>ClientCredentialsGrant</c> at every request: this can
    /// name a scope the owner may not hold, and the token endpoint will refuse it there.
    /// </para>
    /// <para>
    /// <b>The same refusal creation makes for an empty set</b>, for the same reason, and it is
    /// thrown before anything is stored.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">
    /// <paramref name="scopes"/> is empty or does not parse as a scope set.
    /// </exception>
    public async Task<ServiceAccountResult> SetServiceAccountScopesAsync(
        Actor actor,
        RealmId realm,
        string handle,
        IReadOnlyList<string> scopes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(scopes);

        var (account, client) = await FindServiceAccountAsync(realm, handle, cancellationToken)
            .ConfigureAwait(false);

        if (client is null)
        {
            await RecordAsync(actor, "client.scopes", realm, account?.Subject, handle,
                AdminAuditOutcome.Refused, "no service account", cancellationToken)
                .ConfigureAwait(false);

            return new ServiceAccountResult(AdministrationStatus.NoSuchAccount);
        }

        if (!ScopeSet.TryParse(string.Join(' ', scopes), out var parsed, out var scopeError)
            || parsed.IsEmpty)
        {
            await RecordAsync(actor, "client.scopes", realm, account!.Subject, handle,
                AdminAuditOutcome.Refused, scopeError ?? "no scopes", cancellationToken)
                .ConfigureAwait(false);

            throw new ArgumentException(
                paramName: nameof(scopes),
                message: "A service account is issued exactly the scopes named here and nothing "
                    + "widens them, so it needs at least one. To stop it obtaining tokens, disable "
                    + "it instead. " + (scopeError ?? string.Empty));
        }

        await Clients.StoreAsync(client with { AllowedScopes = parsed }, secretHash: null, cancellationToken)
            .ConfigureAwait(false);

        // Both sets, because the question asked of this line afterwards is "what could it do
        // before", and the previous value is not recoverable from anywhere else once it is
        // overwritten.
        await RecordAsync(actor, "client.scopes", realm, account!.Subject, handle,
            AdminAuditOutcome.Succeeded,
            $"client_id={client.ClientId.Value} scopes={parsed.ToWireString()} "
            + $"was={client.AllowedScopes.ToWireString()}",
            cancellationToken).ConfigureAwait(false);

        return new ServiceAccountResult(AdministrationStatus.Ok, client.ClientId.Value);
    }

    /// <summary>Remove an account's service account entirely.</summary>
    /// <param name="actor">Who is doing this.</param>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose service account.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <remarks>
    /// Deleting is not the same as disabling and both are offered: disabling keeps the id and the
    /// secret so the service can be turned back on without being reconfigured, and deleting means
    /// the credential is gone and a new one will have a new secret. Tokens already issued outlive
    /// either, for the same reason.
    /// </remarks>
    public async Task<ServiceAccountResult> DeleteServiceAccountAsync(
        Actor actor, RealmId realm, string handle, CancellationToken cancellationToken)
    {
        var (account, client) = await FindServiceAccountAsync(realm, handle, cancellationToken)
            .ConfigureAwait(false);

        if (client is null)
        {
            await RecordAsync(actor, "client.delete", realm, account?.Subject, handle,
                AdminAuditOutcome.Refused, "no service account", cancellationToken)
                .ConfigureAwait(false);

            return new ServiceAccountResult(AdministrationStatus.NoSuchAccount);
        }

        await Clients.DeleteAsync(client.ClientId, cancellationToken).ConfigureAwait(false);

        await RecordAsync(actor, "client.delete", realm, account!.Subject, handle,
            AdminAuditOutcome.Succeeded, $"client_id={client.ClientId.Value}", cancellationToken)
            .ConfigureAwait(false);

        return new ServiceAccountResult(AdministrationStatus.Ok, client.ClientId.Value);
    }

    /// <summary>The service accounts among one page of accounts, oldest account first.</summary>
    /// <param name="realm">Which directory.</param>
    /// <param name="after">The last subject of the previous page, or null for the first.</param>
    /// <param name="limit">How many accounts to walk, clamped to 1 to 200.</param>
    /// <param name="cancellationToken">Cancels the reads.</param>
    /// <returns>What was found, how many accounts were walked, and where to resume.</returns>
    /// <remarks>
    /// <para>
    /// <b>It walks accounts, and says how many.</b> No <see cref="IClientStore"/> can list clients by
    /// owner across a directory, so this reads one keyset page of accounts and asks the client store
    /// for each one's service account. An empty result with a cursor is "none among these", not
    /// "none" - which is why the count and the cursor are part of the answer rather than left out.
    /// </para>
    /// <para>
    /// One implementation for every caller (<c>S-53</c>): the HTTP listing and the MCP tool both call
    /// this. Before it existed the admin UI did the same walk over HTTP, one request per account. A
    /// listing query on the client store would make it one read; that is a change to every storage
    /// package and has not been made.
    /// </para>
    /// </remarks>
    public async Task<ServiceAccountPage> ListServiceAccountsAsync(
        RealmId realm, SubjectId? after, int limit, CancellationToken cancellationToken)
    {
        var size = Math.Clamp(limit, 1, 200);

        var accounts = await users.ListAsync(realm, after, size, cancellationToken).ConfigureAwait(false);

        var found = new List<ServiceAccountListing>();

        foreach (var account in accounts)
        {
            if (await Clients.FindByOwnerAsync(account.Subject, cancellationToken).ConfigureAwait(false) is { } client)
            {
                found.Add(new ServiceAccountListing(account, client));
            }
        }

        // The same cursor rule as the account listing: a full page might have a successor.
        return new ServiceAccountPage(found, accounts.Count, accounts.Count == size ? accounts[^1].Subject : null);
    }

    /// <summary>The service account acting as this handle, and the account itself.</summary>
    /// <param name="realm">Which directory.</param>
    /// <param name="handle">Whose.</param>
    /// <param name="cancellationToken">Cancels the reads.</param>
    /// <remarks>
    /// Public because the surfaces that offer the checkbox need to render its current state, and
    /// asking "does this person have one" through a create call would be a strange way to find out.
    /// </remarks>
    public async Task<(UserAccount? Account, ClientRecord? Client)> FindServiceAccountAsync(
        RealmId realm, string handle, CancellationToken cancellationToken)
    {
        var account = await users.FindByUsernameAsync(realm, handle, cancellationToken)
            .ConfigureAwait(false);

        if (account is null)
        {
            return (null, null);
        }

        return (account, await Clients.FindByOwnerAsync(account.Subject, cancellationToken)
            .ConfigureAwait(false));
    }

    /// <summary>The client store, or a failure naming what was not registered.</summary>
    private IClientStore Clients =>
        clients ?? throw new InvalidOperationException(
            "No IClientStore is registered, so this deployment cannot hold service accounts. "
            + "AddBoltwayInMemoryStores and AddBoltwayEntityFrameworkStores both register "
            + "one; a custom storage package has to as well.");

    /// <summary>The role store, or a failure naming what was not registered.</summary>
    private IRoleStore Roles =>
        roles ?? throw new InvalidOperationException(
            "No IRoleStore is registered, so this deployment cannot define or assign roles. "
            + "AddBoltwayInMemoryStores and AddBoltwayEntityFrameworkStores both register "
            + "one; a custom storage package has to as well.");

    /// <summary>The group store, or a failure naming what was not registered.</summary>
    private IGroupStore Groups =>
        groups ?? throw new InvalidOperationException(
            "No IGroupStore is registered, so this deployment cannot define groups or change their "
            + "members. AddBoltwayInMemoryStores and AddBoltwayEntityFrameworkStores both register "
            + "one; a custom storage package has to as well.");

    /// <summary>A kind as one audit detail, in the words the admin API uses.</summary>
    private static string KindDetail(AccountKind kind) =>
        "kind=" + (kind is AccountKind.Service ? "service" : "person");

    /// <summary>A role as one audit line.</summary>
    private static string Detail(RoleDefinition role) =>
        $"name={role.Name} permissions={string.Join(' ', role.Permissions.Order(StringComparer.Ordinal))}";

    /// <summary>
    /// Append one audit entry, if this deployment keeps them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>After the change, not inside it, and that window is real.</b> Every relational store here
    /// creates its own <c>DbContext</c> per call, so two of them cannot presently share a
    /// transaction; a process that dies between the write and this line leaves a change with no
    /// entry. <see cref="IAdminAuditStore.RecordAsync"/> says what closing it would cost and why it
    /// was not done in a hurry.
    /// </para>
    /// <para>
    /// <b>A refused action is recorded too.</b> A handle that matched nobody is somebody trying, and
    /// a log holding only successes cannot tell "nobody tried" from "everybody was stopped".
    /// </para>
    /// </remarks>
    private Task RecordAsync(
        Actor actor,
        string action,
        RealmId realm,
        SubjectId? target,
        string handle,
        AdminAuditOutcome outcome,
        string? detail,
        CancellationToken cancellationToken)
    {
        if (audit is null)
        {
            return Task.CompletedTask;
        }

        return audit.RecordAsync(
            new AdminAuditEntry(
                _clock.GetUtcNow(),
                actor.Kind is ActorKind.Cli ? "cli" : "client",
                actor.Subject,
                actor.Client,
                action,
                realm.OrDefault,
                target,
                handle,
                outcome,
                actor.CorrelationId)
            {
                Detail = detail,
            },
            cancellationToken);
    }

    /// <summary>
    /// A password nobody chose.
    /// </summary>
    /// <remarks>
    /// <see cref="RandomNumberGenerator"/> rather than <c>Random</c> or <c>Guid.NewGuid()</c>, which
    /// is <c>N-16</c>'s rule about every secret this server mints. Base64 rather than a word list,
    /// because a word list is a dependency and a locale decision on a value nobody reads aloud.
    /// </remarks>
    private static string NewPassword() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(PasswordBytes));
}
