using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Boltway.Broker.GitHub;
using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using Boltway.Broker.WebAuthn;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.Approvals;

/// <summary>A passkey assertion as the page posts it, each part base64url.</summary>
internal sealed record AssertionInput(string? CredentialId, string? ClientDataJson, string? AuthenticatorData, string? Signature);

/// <summary>A passkey registration as the page posts it, each part base64url.</summary>
internal sealed record RegistrationInput(string? ClientDataJson, string? AttestationObject);

/// <summary>What the page hands <c>navigator.credentials.get</c>.</summary>
internal sealed record AssertionOptions(string Challenge, string RpId, IReadOnlyList<string> AllowCredentials, long TimeoutMs);

/// <summary>What the page hands <c>navigator.credentials.create</c>.</summary>
internal sealed record CreationOptions(string Challenge, string RpId, string UserId, string UserName, IReadOnlyList<string> ExcludeCredentials, long TimeoutMs);

/// <summary>
/// Approvals (S-80) and passkey enrolment (S-81): holding a request, the challenge for it, the
/// signature that approves it, and adding a passkey. Decision record section 4.5.
/// </summary>
/// <remarks>
/// <para>
/// <b>Every refusal is its own code</b> (S-83), in the order the record lists the checks: the request
/// exists, is unexpired and undecided; the person signed in is one the rule names; the challenge was
/// issued for this request's hash, is unspent and at most three minutes old; the client data's type
/// and origin, the authenticator data's RP ID hash and its UP and UV flags; the passkey belongs to the
/// person signed in; the signature; the counter. Only then does the request become approved.
/// </para>
/// <para>
/// <b>A challenge answers once, whatever the answer.</b> It is spent before the signature is
/// checked, by compare-and-set on the request, so two answers racing for one challenge cannot both
/// be checked, and an answer that failed cannot be retried: the page asks for a new challenge.
/// </para>
/// <para>
/// <b>Nothing here mints.</b> An approved request is minted when the client that asked collects it,
/// through <see cref="GitHubTokenIssuer"/>, the broker's one mint path.
/// </para>
/// </remarks>
internal sealed partial class ApprovalService
{
    private readonly ApprovalSettings _settings;
    private readonly IApprovalStore _approvals;
    private readonly IApprovalNotifier _notifier;
    private readonly IPasskeyStore _passkeys;
    private readonly IBrokerRuleSource _rules;
    private readonly TimeProvider _time;
    private readonly ILogger<ApprovalService> _logger;

    public ApprovalService(
        ApprovalSettings settings,
        IApprovalStore approvals,
        IApprovalNotifier notifier,
        IPasskeyStore passkeys,
        IBrokerRuleSource rules,
        TimeProvider time,
        ILogger<ApprovalService> logger)
    {
        _settings = settings;
        _approvals = approvals;
        _notifier = notifier;
        _passkeys = passkeys;
        _rules = rules;
        _time = time;
        _logger = logger;
    }

    internal ApprovalSettings Settings => _settings;

    // ---- Holding a request ----------------------------------------------------------------------

    /// <summary>Hold a request an <c>approve</c> rule decided, and tell its approvers.</summary>
    internal async Task<(PendingApproval? Held, BrokerRefusal? Refusal)> HoldAsync(BrokerDecision decision, CancellationToken cancellationToken)
    {
        var rule = _rules.Rules.Rules.FirstOrDefault(r => string.Equals(r.Id, decision.RuleId, StringComparison.Ordinal));

        // A replaced rule source can hand over an approve rule nobody is named on; held, it could
        // only expire.
        if (rule is null || rule.Approvers.IsEmpty)
        {
            return (null, new BrokerRefusal(
                StatusCodes.Status403Forbidden,
                "approval_without_approvers",
                $"Rule '{decision.RuleId}' requires a person to approve this request and names nobody who may, so nothing was held.",
                decision.RuleId));
        }

        var now = _time.GetUtcNow();

        if (await _approvals.CountOpenAsync(decision.ClientId, now, cancellationToken).ConfigureAwait(false) >= _settings.MaxPendingPerClient)
        {
            Log.Approval(_logger, LogLevel.Warning, "-", "refused", "too_many_pending_approvals", decision.ClientId, rule.Id, "-",
                decision.Request.RepositoriesForLog(), decision.Request.PermissionsForLog());

            return (null, new BrokerRefusal(
                StatusCodes.Status429TooManyRequests,
                "too_many_pending_approvals",
                $"Client '{decision.ClientId}' already has {_settings.MaxPendingPerClient} requests waiting for a person. Collect or let them expire first.",
                rule.Id,
                RetryAfterSeconds: 60));
        }

        var id = WebAuthnEncoding.Encode(RandomNumberGenerator.GetBytes(16));
        var expiresAt = TruncateToSeconds(now + _settings.Lifetime);

        var held = new PendingApproval
        {
            Id = id,
            ClientId = decision.ClientId,
            RuleId = rule.Id,
            Approvers = rule.Approvers,
            Request = decision.Request,
            RequestHash = [.. ApprovalRequestHash.Compute(id, decision.ClientId, rule.Id, decision.Request, expiresAt)],
            CreatedAt = now,
            ExpiresAt = expiresAt,
        };

        await _approvals.AddAsync(held, cancellationToken).ConfigureAwait(false);

        Log.Approval(_logger, LogLevel.Warning, id, "held", "approval_required", decision.ClientId, rule.Id, "-",
            decision.Request.RepositoriesForLog(), decision.Request.PermissionsForLog());

        try
        {
            await _notifier.NotifyAsync(
                new ApprovalNotice(
                    id,
                    _settings.ApprovalUrl(id),
                    held.ClientId,
                    held.RuleId,
                    held.Approvers,
                    held.Request.Repositories,
                    held.Request.Permissions.ToImmutableSortedDictionary(p => p.Key, p => PermissionLevels.Name(p.Value), StringComparer.Ordinal),
                    expiresAt),
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // The type only: a notifier's message is somebody else's text.
            Log.NotifierFailed(_logger, id, e.GetType().Name);
        }

        return (held, null);
    }

    // ---- The approver's page --------------------------------------------------------------------

    /// <summary>The request, when the signed-in person may approve it now.</summary>
    internal async Task<(PendingApproval? Approval, BrokerRefusal? Refusal)> ForApproverAsync(
        string approvalId, ApproverSession session, CancellationToken cancellationToken)
    {
        var approval = await _approvals.FindAsync(approvalId, cancellationToken).ConfigureAwait(false);

        if (approval is null)
        {
            return (null, Unknown());
        }

        if (approval.IsExpired(_time.GetUtcNow()))
        {
            return (approval, Expired(approval));
        }

        if (!approval.Approvers.Contains(session.Subject))
        {
            return (approval, NotNamed(approval));
        }

        if (approval.State is not ApprovalState.Pending)
        {
            return (approval, Decided(approval));
        }

        return (approval, null);
    }

    /// <summary>Issue the one challenge for a request, replacing any earlier one.</summary>
    internal async Task<(AssertionOptions? Options, BrokerRefusal? Refusal)> ChallengeAsync(
        string approvalId, ApproverSession session, CancellationToken cancellationToken)
    {
        var (approval, refusal) = await ForApproverAsync(approvalId, session, cancellationToken).ConfigureAwait(false);

        if (refusal is not null)
        {
            return (null, refusal);
        }

        var challenge = ApprovalRequestHash.NewChallenge(approval!.RequestHash.AsSpan());
        var next = approval.Next() with { Challenge = WebAuthnEncoding.Encode(challenge), ChallengeIssuedAt = _time.GetUtcNow() };

        if (!await _approvals.ReplaceAsync(approval, next, cancellationToken).ConfigureAwait(false))
        {
            return (null, new BrokerRefusal(StatusCodes.Status409Conflict, "approval_changed", "The request changed while the challenge was issued. Try again."));
        }

        var mine = await _passkeys.ForSubjectAsync(session.Subject, cancellationToken).ConfigureAwait(false);

        return (new AssertionOptions(
            next.Challenge!, _settings.RelyingPartyId, [.. mine.Select(c => c.CredentialId)], (long)_settings.ChallengeLifetime.TotalMilliseconds), null);
    }

    /// <summary>Approve a request with a passkey assertion over its challenge.</summary>
    internal async Task<BrokerRefusal?> ApproveAsync(
        string approvalId, ApproverSession session, AssertionInput input, CancellationToken cancellationToken)
    {
        var approval = await _approvals.FindAsync(approvalId, cancellationToken).ConfigureAwait(false);

        if (approval is null)
        {
            return Unknown();
        }

        var now = _time.GetUtcNow();

        if (approval.IsExpired(now))
        {
            return Refused(approval, session, Expired(approval));
        }

        if (!approval.Approvers.Contains(session.Subject))
        {
            return Refused(approval, session, NotNamed(approval));
        }

        if (!WebAuthnEncoding.TryDecode(input.ClientDataJson, out var clientDataJson)
            || CollectedClientData.TryParse(clientDataJson, out var clientData) is not WebAuthnFailure.None)
        {
            return Refused(approval, session, Malformed());
        }

        var answered = WebAuthnEncoding.Encode(clientData!.Challenge.Span);

        // The hash half first: a signature over another request is named as that, whatever else is
        // wrong with it.
        if (!ApprovalRequestHash.IsFor(clientData.Challenge.Span, approval.RequestHash.AsSpan()))
        {
            return Refused(approval, session, Refusal(
                "request_mismatch",
                "The passkey signed a challenge for a different request than this one, so it approves nothing here."));
        }

        if (approval.SpentChallenges.Contains(answered))
        {
            return Refused(approval, session, Refusal(
                "challenge_used",
                "This challenge was already answered. A signature approves once; ask the page for a new challenge."));
        }

        if (approval.State is not ApprovalState.Pending)
        {
            return Refused(approval, session, Decided(approval));
        }

        if (approval.Challenge is null || !string.Equals(approval.Challenge, answered, StringComparison.Ordinal))
        {
            return Refused(approval, session, Refusal(
                "challenge_missing",
                "The broker has no outstanding challenge matching this answer. Ask the page for a new challenge."));
        }

        // Spent now, before anything is verified, so this challenge answers once whatever comes next.
        var spent = approval.Next() with { Challenge = null, ChallengeIssuedAt = null, SpentChallenges = approval.SpentChallenges.Add(answered) };

        if (!await _approvals.ReplaceAsync(approval, spent, cancellationToken).ConfigureAwait(false))
        {
            return Refused(approval, session, Refusal(
                "challenge_used",
                "This challenge was answered at the same moment by another request. A signature approves once."));
        }

        if (approval.ChallengeIssuedAt is not { } issuedAt || now - issuedAt > _settings.ChallengeLifetime)
        {
            return Refused(approval, session, Refusal(
                "challenge_expired",
                $"The challenge was issued more than {_settings.ChallengeLifetime.TotalMinutes.ToString(CultureInfo.InvariantCulture)} minutes ago. Ask the page for a new one."));
        }

        // The challenge the broker issued, from its own record, not the one the client data carries:
        // equal after the check above, and passed this way so the verifier's own comparison is a
        // second check rather than the client's value compared with itself.
        if (!WebAuthnEncoding.TryDecode(approval.Challenge, out var issued))
        {
            return Refused(approval, session, Refusal(
                "challenge_missing",
                "The broker has no outstanding challenge matching this answer. Ask the page for a new challenge."));
        }

        var (passkey, failure) = await VerifyPasskeyAsync(session, input, clientDataJson, issued, cancellationToken).ConfigureAwait(false);

        if (failure is not null)
        {
            return Refused(approval, session, failure);
        }

        var approved = spent.Next() with
        {
            State = ApprovalState.Approved,
            ApprovedBy = session.Subject,
            ApprovedWith = passkey!.CredentialId,
            ApprovedAt = now,
        };

        if (!await _approvals.ReplaceAsync(spent, approved, cancellationToken).ConfigureAwait(false))
        {
            return Refused(approval, session, Refusal("approval_changed", "The request changed while it was being approved, and is not approved."));
        }

        Log.Approval(_logger, LogLevel.Warning, approval.Id, "approved", "approved", approval.ClientId, approval.RuleId, session.Subject,
            approval.Request.RepositoriesForLog(), approval.Request.PermissionsForLog());

        return null;
    }

    // ---- Collecting -----------------------------------------------------------------------------

    /// <summary>
    /// Start a collection: the approved request, claimed for this one collection, or why not. A
    /// pending request answers <c>202</c>.
    /// </summary>
    internal async Task<(PendingApproval? Claimed, PendingApproval? Waiting, BrokerRefusal? Refusal)> ClaimAsync(
        string clientId, string approvalId, CancellationToken cancellationToken)
    {
        var approval = await _approvals.FindAsync(approvalId, cancellationToken).ConfigureAwait(false);

        if (approval is null)
        {
            return (null, null, Unknown());
        }

        // Before anything else about the request: another client learns nothing of its state.
        if (!string.Equals(approval.ClientId, clientId, StringComparison.Ordinal))
        {
            Log.Approval(_logger, LogLevel.Warning, approval.Id, "refused", "approval_of_another_client", clientId, approval.RuleId, "-",
                approval.Request.RepositoriesForLog(), approval.Request.PermissionsForLog());

            return (null, null, Refusal(
                "approval_of_another_client",
                "This approval belongs to another client. Only the client that asked can collect what it approves."));
        }

        if (approval.State is ApprovalState.Collected)
        {
            return (null, null, new BrokerRefusal(
                StatusCodes.Status410Gone, "already_collected", "This approval was already collected. An approval mints once.", approval.RuleId));
        }

        if (approval.IsExpired(_time.GetUtcNow()))
        {
            if (approval.State is ApprovalState.Pending or ApprovalState.Approved)
            {
                Log.Approval(_logger, LogLevel.Warning, approval.Id, "expired", "approval_expired", clientId, approval.RuleId, approval.ApprovedBy ?? "-",
                    approval.Request.RepositoriesForLog(), approval.Request.PermissionsForLog());
            }

            return (null, null, Expired(approval));
        }

        switch (approval.State)
        {
            case ApprovalState.Pending:
                return (null, approval, null);

            case ApprovalState.Collecting:
                return (null, null, new BrokerRefusal(
                    StatusCodes.Status409Conflict, "collection_in_progress", "This approval is being collected by another call now.", approval.RuleId));
        }

        var claimed = approval.Next() with { State = ApprovalState.Collecting };

        if (!await _approvals.ReplaceAsync(approval, claimed, cancellationToken).ConfigureAwait(false))
        {
            return (null, null, new BrokerRefusal(
                StatusCodes.Status409Conflict, "collection_in_progress", "This approval is being collected by another call now.", approval.RuleId));
        }

        return (claimed, null, null);
    }

    /// <summary>
    /// End a collection: collected after a mint, or back to approved after a mint that failed or did
    /// not finish, so the client can try again until the request expires. The caller runs it in a
    /// <c>finally</c>, whatever the mint did.
    /// </summary>
    internal async Task FinishAsync(PendingApproval claimed, bool minted)
    {
        var next = claimed.Next() with { State = minted ? ApprovalState.Collected : ApprovalState.Approved };

        // CancellationToken.None: this runs after a client hung up as well, and a release that obeyed
        // the hang-up would leave the request claimed, or a token minted that the request still says
        // nobody collected.
        await _approvals.ReplaceAsync(claimed, next, CancellationToken.None).ConfigureAwait(false);

        if (minted)
        {
            var repositories = claimed.Request.RepositoriesForLog();
            var permissions = claimed.Request.PermissionsForLog();
            Log.Approval(_logger, LogLevel.Information, claimed.Id, "collected", "minted", claimed.ClientId, claimed.RuleId, claimed.ApprovedBy ?? "-",
                repositories, permissions);
        }
    }

    // ---- Adding a passkey (S-81) ----------------------------------------------------------------

    /// <summary>
    /// The first step of adding a passkey: with an invitation from the host, the creation options;
    /// otherwise an assertion from a passkey the person already has, and with none, a refusal.
    /// </summary>
    internal async Task<(string? Step, object? Options, BrokerRefusal? Refusal)> BeginEnrolmentAsync(
        ApproverSession session, string? invitation, CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow();

        if (!string.IsNullOrEmpty(invitation))
        {
            var hash = InvitationHash(invitation);
            var found = await _passkeys.FindInvitationAsync(hash, cancellationToken).ConfigureAwait(false);

            if (found is null)
            {
                return (null, null, Refusal("invitation_unknown", "This enrolment link is unknown or was already used. Ask the operator for a new one."));
            }

            if (now >= found.ExpiresAt)
            {
                return (null, null, Refusal("invitation_expired", "This enrolment link has expired. Ask the operator for a new one."));
            }

            // A link that leaked enrols nobody but the person it was made for.
            if (!string.Equals(found.Subject, session.Subject, StringComparison.Ordinal))
            {
                return (null, null, Refusal("invitation_of_another_person", "This enrolment link was made for another person than the one signed in."));
            }

            return ("create", await CreationAsync(session, hash, cancellationToken).ConfigureAwait(false), null);
        }

        var existing = await _passkeys.ForSubjectAsync(session.Subject, cancellationToken).ConfigureAwait(false);

        // S-81: no web enrolment for a person with no passkey. A session alone is what a process
        // acting as the person could hold, and it must not be able to enrol its own authenticator.
        if (existing.Count == 0)
        {
            return (null, null, Refusal(
                "no_existing_passkey",
                "You have no passkey here yet. A first passkey is added only with an enrolment link the operator makes on the broker's host."));
        }

        var challenge = RandomNumberGenerator.GetBytes(32);
        session.Begin(new Ceremony(CeremonyPurpose.StepUp, challenge, now, null));

        return ("assert", new AssertionOptions(
            WebAuthnEncoding.Encode(challenge), _settings.RelyingPartyId, [.. existing.Select(c => c.CredentialId)],
            (long)_settings.ChallengeLifetime.TotalMilliseconds), null);
    }

    /// <summary>The second step without an invitation: the assertion from an existing passkey, then the creation options.</summary>
    internal async Task<(object? Options, BrokerRefusal? Refusal)> StepUpAsync(
        ApproverSession session, AssertionInput input, CancellationToken cancellationToken)
    {
        if (TakeCeremony(session, CeremonyPurpose.StepUp) is not { } ceremony)
        {
            return (null, CeremonyMissing());
        }

        if (_time.GetUtcNow() - ceremony.IssuedAt > _settings.ChallengeLifetime)
        {
            return (null, Refusal("challenge_expired", "The challenge is too old. Start again."));
        }

        if (!WebAuthnEncoding.TryDecode(input.ClientDataJson, out var clientDataJson))
        {
            return (null, Malformed());
        }

        var (_, failure) = await VerifyPasskeyAsync(session, input, clientDataJson, ceremony.Challenge, cancellationToken).ConfigureAwait(false);

        if (failure is not null)
        {
            return (null, failure);
        }

        return (await CreationAsync(session, null, cancellationToken).ConfigureAwait(false), null);
    }

    /// <summary>The last step: the registration, verified and stored for the signed-in person.</summary>
    internal async Task<(string? CredentialId, BrokerRefusal? Refusal)> EnrolAsync(
        ApproverSession session, RegistrationInput input, CancellationToken cancellationToken)
    {
        if (TakeCeremony(session, CeremonyPurpose.Create) is not { } ceremony)
        {
            return (null, CeremonyMissing());
        }

        var now = _time.GetUtcNow();

        if (now - ceremony.IssuedAt > _settings.ChallengeLifetime)
        {
            return (null, Refusal("challenge_expired", "The challenge is too old. Start again."));
        }

        if (!WebAuthnEncoding.TryDecode(input.ClientDataJson, out var clientDataJson)
            || !WebAuthnEncoding.TryDecode(input.AttestationObject, out var attestationObject))
        {
            return (null, Malformed());
        }

        var failure = WebAuthnVerifier.VerifyRegistration(
            new WebAuthnExpectation(_settings.Origin, _settings.RelyingPartyId, ceremony.Challenge),
            clientDataJson,
            attestationObject,
            out var registered);

        if (failure is not WebAuthnFailure.None)
        {
            return (null, WebAuthnRefusal(failure));
        }

        if (ceremony.InvitationHash is { } hash)
        {
            if (await _passkeys.TakeInvitationAsync(hash, cancellationToken).ConfigureAwait(false) is not { } taken)
            {
                return (null, Refusal("invitation_unknown", "This enrolment link was used while this passkey was being made. Ask the operator for a new one."));
            }

            // Again here, on the invitation just spent: the check when the enrolment began was up to
            // three minutes ago, and a link must not enrol anybody after the moment it says it stops.
            if (now >= taken.ExpiresAt)
            {
                return (null, Refusal("invitation_expired", "This enrolment link expired while the passkey was being made. Ask the operator for a new one."));
            }
        }

        var credential = new PasskeyCredential(
            WebAuthnEncoding.Encode(registered!.CredentialId.Span),
            session.Subject,
            WebAuthnEncoding.Encode(registered.PublicKey.Cose.Span),
            registered.SignCount,
            now);

        if (!await _passkeys.AddAsync(credential, cancellationToken).ConfigureAwait(false))
        {
            return (null, new BrokerRefusal(StatusCodes.Status409Conflict, "credential_already_enrolled", "This passkey is already enrolled."));
        }

        Log.Enrolled(_logger, credential.CredentialId, session.Subject, ceremony.InvitationHash is null ? "existing_passkey" : "host_invitation");
        return (credential.CredentialId, null);
    }

    /// <summary>The SHA-256 of an invitation code, as the store keeps it.</summary>
    internal static string InvitationHash(string code) => EnrolmentInvitation.HashOf(code);

    // ---- Shared ---------------------------------------------------------------------------------

    /// <summary>
    /// The checks every assertion from an enrolled passkey shares: the passkey exists and is the signed-in
    /// person's, the WebAuthn checks and the signature, then the counter.
    /// </summary>
    private async Task<(PasskeyCredential? Passkey, BrokerRefusal? Refusal)> VerifyPasskeyAsync(
        ApproverSession session,
        AssertionInput input,
        byte[] clientDataJson,
        ReadOnlyMemory<byte> challenge,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(input.CredentialId)
            || !WebAuthnEncoding.TryDecode(input.AuthenticatorData, out var authenticatorData)
            || !WebAuthnEncoding.TryDecode(input.Signature, out var signature))
        {
            return (null, Malformed());
        }

        var passkey = await _passkeys.FindAsync(input.CredentialId, cancellationToken).ConfigureAwait(false);

        if (passkey is null)
        {
            return (null, Refusal("credential_unknown", "This passkey is not enrolled here."));
        }

        // The passkey must be the signed-in person's own: the rule names a person, and a passkey
        // enrolled to somebody else is somebody else saying yes.
        if (!string.Equals(passkey.Subject, session.Subject, StringComparison.Ordinal))
        {
            return (null, Refusal("credential_of_another_person", "This passkey is enrolled to another person than the one signed in."));
        }

        if (!WebAuthnEncoding.TryDecode(passkey.PublicKey, out var cose)
            || PasskeyPublicKey.TryParse(cose, out var key) is not WebAuthnFailure.None)
        {
            return (null, Refusal("credential_unusable", "The enrolled passkey's stored key cannot be read. Its operator should remove it."));
        }

        var failure = WebAuthnVerifier.VerifyAssertion(
            new WebAuthnExpectation(_settings.Origin, _settings.RelyingPartyId, challenge),
            key!,
            clientDataJson,
            authenticatorData,
            signature,
            out var data);

        if (failure is not WebAuthnFailure.None)
        {
            return (null, WebAuthnRefusal(failure));
        }

        // WebAuthn section 6.1.1: a counter of zero on both sides is an authenticator that keeps
        // none, as synced passkeys do; otherwise it must have moved forward, or this is a copy.
        var counter = data!.SignCount;

        if ((counter != 0 || passkey.SignCount != 0) && counter <= passkey.SignCount)
        {
            return (null, Refusal("counter_not_advanced", "The passkey's signature counter did not move forward, which is what a cloned authenticator looks like."));
        }

        if (counter != passkey.SignCount
            && !await _passkeys.AdvanceCounterAsync(passkey.CredentialId, passkey.SignCount, counter, cancellationToken).ConfigureAwait(false))
        {
            return (null, Refusal("counter_not_advanced", "Another signature from this passkey was counted at the same moment."));
        }

        return (passkey, null);
    }

    private async Task<CreationOptions> CreationAsync(ApproverSession session, string? invitationHash, CancellationToken cancellationToken)
    {
        var challenge = RandomNumberGenerator.GetBytes(32);
        session.Begin(new Ceremony(CeremonyPurpose.Create, challenge, _time.GetUtcNow(), invitationHash));

        var existing = await _passkeys.ForSubjectAsync(session.Subject, cancellationToken).ConfigureAwait(false);

        // The user handle is a hash of the subject rather than the subject: WebAuthn asks for no
        // personal data there, and authenticators keep it.
        var userId = SHA256.HashData(Encoding.UTF8.GetBytes("boltway-broker-approver:" + session.Subject));

        return new CreationOptions(
            WebAuthnEncoding.Encode(challenge),
            _settings.RelyingPartyId,
            WebAuthnEncoding.Encode(userId),
            session.Subject,
            [.. existing.Select(c => c.CredentialId)],
            (long)_settings.ChallengeLifetime.TotalMilliseconds);
    }

    private static Ceremony? TakeCeremony(ApproverSession session, CeremonyPurpose purpose) =>
        session.Take() is { } ceremony && ceremony.Purpose == purpose ? ceremony : null;

    private BrokerRefusal? Refused(PendingApproval approval, ApproverSession session, BrokerRefusal refusal)
    {
        Log.Approval(_logger, LogLevel.Warning, approval.Id, "refused", refusal.Code, approval.ClientId, approval.RuleId, session.Subject,
            approval.Request.RepositoriesForLog(), approval.Request.PermissionsForLog());
        return refusal;
    }

    private static DateTimeOffset TruncateToSeconds(DateTimeOffset value) =>
        new(value.Ticks - (value.Ticks % TimeSpan.TicksPerSecond), value.Offset);

    internal static BrokerRefusal Refusal(string code, string description) => new(StatusCodes.Status403Forbidden, code, description);

    private static BrokerRefusal Unknown() =>
        new(StatusCodes.Status404NotFound, "approval_unknown", "No approval has this id. It may have expired an hour or more ago, or the broker restarted.");

    private static BrokerRefusal Expired(PendingApproval approval) =>
        new(StatusCodes.Status410Gone, "approval_expired", "This request expired before it was approved and collected, and nothing was minted. Ask again.", approval.RuleId);

    private static BrokerRefusal Decided(PendingApproval approval) =>
        new(StatusCodes.Status409Conflict, "approval_decided", "This request was already approved.", approval.RuleId);

    private static BrokerRefusal NotNamed(PendingApproval approval) =>
        new(StatusCodes.Status403Forbidden, "approver_not_named", $"The person signed in is not one rule '{approval.RuleId}' names as an approver.", approval.RuleId);

    private static BrokerRefusal Malformed() =>
        new(StatusCodes.Status400BadRequest, "webauthn_malformed", WebAuthnFailures.Describe(WebAuthnFailure.Malformed));

    private static BrokerRefusal CeremonyMissing() =>
        Refusal("ceremony_missing", "This step was not started, or was already answered. Start again.");

    private static BrokerRefusal WebAuthnRefusal(WebAuthnFailure failure) =>
        failure is WebAuthnFailure.Malformed ? Malformed() : Refusal(WebAuthnFailures.Code(failure), WebAuthnFailures.Describe(failure));

    private static partial class Log
    {
        /// <summary>
        /// The approval line (S-79): one per change to a held request and one per refusal, naming the
        /// approval, the client, the rule and the approver, never a challenge, a signature or a token.
        /// </summary>
        [LoggerMessage(
            EventId = 303,
            EventName = "BrokerApproval",
            Message = "Broker approval {ApprovalId} {ApprovalOutcome} ({ReasonCode}) for client {ClientId} by rule {RuleId}; "
                + "approver {Approver}; requested repositories {Repositories}, permissions {Permissions}.")]
        internal static partial void Approval(
            ILogger logger,
            LogLevel level,
            string approvalId,
            string approvalOutcome,
            string reasonCode,
            string clientId,
            string ruleId,
            string approver,
            string repositories,
            string permissions);

        [LoggerMessage(
            EventId = 304,
            EventName = "BrokerPasskeyEnrolled",
            Level = LogLevel.Warning,
            Message = "Passkey {CredentialId} enrolled for subject {Subject} through {EnrolledThrough}.")]
        internal static partial void Enrolled(ILogger logger, string credentialId, string subject, string enrolledThrough);

        // Not 307 or 308: those are the method-preserving redirect statuses, which
        // No_redirect_preserves_the_request_method finds as integers in IL wherever they appear.
        [LoggerMessage(
            EventId = 309,
            EventName = "BrokerApprovalNotifierFailed",
            Level = LogLevel.Error,
            Message = "The approval notifier failed for approval {ApprovalId} ({ExceptionType}); the request is still held.")]
        internal static partial void NotifierFailed(ILogger logger, string approvalId, string exceptionType);
    }
}
