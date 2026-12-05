using System.Net;
using System.Text.Json;
using Boltway.Broker.Approvals;
using Boltway.Broker.Secrets;
using Boltway.Broker.WebAuthn;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.Broker.Tests;

/// <summary>
/// S-80: a request an <c>approve</c> rule holds is minted only after a person the rule names signs
/// exactly that request with a passkey, once, for the client that asked. Every refusal has its own
/// code and a control beside it.
/// </summary>
/// <remarks>
/// <para>
/// <b>Measured with software passkeys, not devices.</b> <see cref="SoftwareAuthenticator"/> builds the
/// bytes WebAuthn specifies; no phone, security key or browser is in this suite. What the suite
/// proves is that the broker's checks refuse what they must and accept what they should, against
/// those layouts. A real device run is recorded separately, by whoever does it.
/// </para>
/// <para>
/// The approver signs in through the host's real sign-in code; the authorization server at the other
/// end is scripted (<see cref="BrokerHostFixture.SignInAsync"/>) and checks the PKCE verifier the way
/// a server would, and the ID token is minted by the same <c>JwtTokenMinter</c> the server uses.
/// </para>
/// </remarks>
public sealed class ApprovalTests : IAsyncLifetime
{
    internal const string Rules = """
        { "rules": [
          { "id": "client-a-reads", "client_id": "client-a", "effect": "allow",
            "repositories": ["service-a"], "permissions": { "contents": "read" } },
          { "id": "client-a-admin-needs-a-person", "client_id": "client-a", "effect": "approve",
            "repositories": ["service-a", "service-b"], "permissions": { "administration": "write" },
            "approvers": ["approver-1", "approver-2"] }
        ] }
        """;

    internal const string AskAdmin = """{"repositories":["service-a"],"permissions":{"administration":"write"}}""";

    private const string AskAdminOnB = """{"repositories":["service-b"],"permissions":{"administration":"write"}}""";

    private readonly ManualTime _time = new();
    private FakeGitHub _gitHub = null!;
    private BrokerHostFixture _broker = null!;

    public async Task InitializeAsync()
    {
        _gitHub = await FakeGitHub.StartAsync();
        _broker = await BrokerHostFixture.StartAsync(
            Rules, before: services => services.AddSingleton<TimeProvider>(_time), gitHub: _gitHub, approvals: true);
    }

    public async Task DisposeAsync()
    {
        await _broker.DisposeAsync();
        await _gitHub.DisposeAsync();
    }

    // ---- The good path ---------------------------------------------------------------------------

    [Fact]
    public async Task S80_good_path_a_named_approver_signs_and_the_client_collects_exactly_the_stored_request_once()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);

        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);

        // The page shows exactly what is asked.
        using (var page = await browser.SendAsync(HttpMethod.Get, "/approve/" + id))
        {
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            Assert.Equal("no-store", page.Headers.CacheControl?.ToString());
            Assert.Contains("frame-ancestors 'none'", string.Join(" ", page.Headers.GetValues("Content-Security-Policy")), StringComparison.Ordinal);

            var html = await page.Content.ReadAsStringAsync();
            Assert.Contains("<code>service-a</code>", html, StringComparison.Ordinal);
            Assert.Contains("<code>administration</code>: <code>write</code>", html, StringComparison.Ordinal);
            Assert.Contains("<code>client-a</code>", html, StringComparison.Ordinal);
            Assert.DoesNotContain("service-b", html, StringComparison.Ordinal);
        }

        var challenge = await ChallengeAsync(browser, id);
        var (status, body) = await browser.PostAsync("/approve/" + id, passkey.Assert(challenge));
        Assert.True(status == HttpStatusCode.OK, body.GetRawText());

        Assert.Empty(_gitHub.Requests);

        using var collected = await CollectAsync(id);
        Assert.Equal(HttpStatusCode.OK, collected.StatusCode);
        var token = JsonDocument.Parse(await collected.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal(FakeGitHub.TokenMarker, token.GetProperty("token").GetString());

        // Exactly the stored request reached GitHub, once.
        var minted = Assert.Single(_gitHub.Requests);
        Assert.Equal("""{"repositories":["service-a"],"permissions":{"administration":"write"}}""", minted.Body);

        var mintLine = Assert.Single(_broker.Logs.Events, e => e.EventId.Id == 301);
        Assert.Equal(id, mintLine.Property("ApprovalId"));
        Assert.Equal("client-a-admin-needs-a-person", mintLine.Property("RuleId"));

        // A second pickup is refused, and GitHub is not asked again.
        using var again = await CollectAsync(id);
        Assert.Equal(HttpStatusCode.Gone, again.StatusCode);
        Assert.Equal("already_collected", await ErrorAsync(again));
        Assert.Single(_gitHub.Requests);
    }

    [Fact]
    public async Task S80_good_path_with_an_RS256_passkey()
    {
        using var passkey = await EnrolAsync("approver-2", SoftwareAuthenticator.Rs256(counter: 3));
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-2", "/approve/" + id);

        var (status, body) = await browser.PostAsync("/approve/" + id, passkey.Assert(await ChallengeAsync(browser, id)));
        Assert.True(status == HttpStatusCode.OK, body.GetRawText());

        using var collected = await CollectAsync(id);
        Assert.Equal(HttpStatusCode.OK, collected.StatusCode);
        Assert.Single(_gitHub.Requests);

        // The counter moved to what the authenticator said.
        var stored = await _broker.Services.GetRequiredService<IPasskeyStore>().FindAsync(passkey.Id, CancellationToken.None);
        Assert.Equal(4u, stored!.SignCount);
    }

    [Fact]
    public async Task S80_waiting_a_request_nobody_signed_answers_202_and_mints_nothing()
    {
        var id = await HoldAsync(AskAdmin);

        using var response = await CollectAsync(id);

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal("pending", body.GetProperty("status").GetString());
        Assert.Equal(id, body.GetProperty("approval_id").GetString());
        Assert.Empty(_gitHub.Requests);
    }

    // ---- A pickup that does not finish ------------------------------------------------------------

    [Fact]
    public async Task S80_a_pickup_the_client_abandons_mid_mint_leaves_the_request_approved_and_a_retry_mints_it()
    {
        var secrets = new StallingSecretSource(StallingSecretSource.First.WaitsForCancellation);
        var store = new WatchedApprovalStore();
        await using var broker = await StartWithAsync(secrets, store);

        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256(), broker);
        var id = await ApproveAsync(broker, "approver-1", passkey);

        // The client hangs up while the broker reads its App key for the mint.
        using (var hangUp = new CancellationTokenSource())
        {
            var pickup = CollectAsync(id, broker: broker, cancellationToken: hangUp.Token);
            await secrets.Entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
            await hangUp.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pickup);
        }

        // The collection ends, back to approved, on the broker's side of the hang-up.
        Assert.Equal(ApprovalState.Approved, await store.Released.Task.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.Empty(_gitHub.Requests);

        using var retry = await CollectAsync(id, broker: broker);
        Assert.True(retry.StatusCode == HttpStatusCode.OK, await retry.Content.ReadAsStringAsync());
        Assert.Single(_gitHub.Requests);
    }

    [Fact]
    public async Task S80_a_secret_source_that_throws_through_the_mint_leaves_the_request_approved_and_a_retry_mints_it()
    {
        // A cancellation the client did not ask for: a secret source's own timeout, as an HTTP client
        // raises it. The signer passes cancellations through rather than calling them unavailable.
        var secrets = new StallingSecretSource(StallingSecretSource.First.ThrowsItsOwnTimeout);
        var store = new WatchedApprovalStore();
        await using var broker = await StartWithAsync(secrets, store);

        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256(), broker);
        var id = await ApproveAsync(broker, "approver-1", passkey);

        var failed = await Record.ExceptionAsync(async () =>
        {
            using var first = await CollectAsync(id, broker: broker);
            Assert.NotEqual(HttpStatusCode.OK, first.StatusCode);
        });

        Assert.True(failed is null or OperationCanceledException, failed?.ToString());
        Assert.Equal(ApprovalState.Approved, await store.Released.Task.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.Empty(_gitHub.Requests);

        using var retry = await CollectAsync(id, broker: broker);
        Assert.True(retry.StatusCode == HttpStatusCode.OK, await retry.Content.ReadAsStringAsync());
        Assert.Single(_gitHub.Requests);

        using var again = await CollectAsync(id, broker: broker);
        Assert.Equal("already_collected", await ErrorAsync(again));
    }

    // ---- The challenge the verifier checks -------------------------------------------------------

    [Fact]
    public async Task S80_an_assertion_over_a_challenge_the_broker_did_not_issue_approves_nothing()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);

        // This request's hash, behind random bytes the broker never issued: the shape of a real
        // challenge for this request, and not the one outstanding.
        Assert.True(WebAuthnEncoding.TryDecode(await ChallengeAsync(browser, id), out var issued));
        var forged = (byte[])issued.Clone();
        System.Security.Cryptography.RandomNumberGenerator.Fill(forged.AsSpan(0, 16));

        var (status, body) = await browser.PostAsync("/approve/" + id, passkey.Assert(WebAuthnEncoding.Encode(forged)));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Contains(body.GetProperty("error").GetString(), (string[])["challenge_missing", "challenge_mismatch"]);
        await AssertStillPendingAsync(id);
    }

    // ---- Refusals: no signature ------------------------------------------------------------------

    [Fact]
    public async Task S80_no_signature_the_request_expires_and_nothing_is_minted()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);

        _time.Advance(TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(1));

        using var collected = await CollectAsync(id);
        Assert.Equal(HttpStatusCode.Gone, collected.StatusCode);
        Assert.Equal("approval_expired", await ErrorAsync(collected));

        // Too late to sign, too, for an approver who signs in now.
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);
        var (status, body) = await browser.PostAsync("/approve/" + id + "/options");
        Assert.Equal(HttpStatusCode.Gone, status);
        Assert.Equal("approval_expired", body.GetProperty("error").GetString());

        Assert.Empty(_gitHub.Requests);
        Assert.DoesNotContain(_broker.Logs.Events, e => e.EventId.Id == 301);
    }

    [Fact]
    public async Task S80_control_an_approved_request_collected_inside_its_lifetime_is_minted()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/approve/" + id, passkey.Assert(await ChallengeAsync(browser, id)))).Status);

        _time.Advance(TimeSpan.FromMinutes(9));

        using var collected = await CollectAsync(id);
        Assert.Equal(HttpStatusCode.OK, collected.StatusCode);
    }

    // ---- Refusals: the signature -----------------------------------------------------------------

    [Fact]
    public async Task S80_a_signature_over_a_different_request_is_refused_as_request_mismatch()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var asked = await HoldAsync(AskAdmin);
        var other = await HoldAsync(AskAdminOnB);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + asked);

        // Both requests have a challenge outstanding; the passkey signs the other one's.
        await ChallengeAsync(browser, asked);
        var otherChallenge = await ChallengeAsync(browser, other);

        var (status, body) = await browser.PostAsync("/approve/" + asked, passkey.Assert(otherChallenge));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("request_mismatch", body.GetProperty("error").GetString());
        await AssertStillPendingAsync(asked);
    }

    [Fact]
    public async Task S80_a_replayed_assertion_is_refused_as_challenge_used()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);

        // The first answer fails for its own reason (UV missing) and spends the challenge.
        var challenge = await ChallengeAsync(browser, id);
        var first = await browser.PostAsync("/approve/" + id, passkey.Assert(challenge, flags: 0x01));
        Assert.Equal("user_verification_missing", first.Body.GetProperty("error").GetString());

        // The same challenge, now answered correctly, is still spent.
        var (status, body) = await browser.PostAsync("/approve/" + id, passkey.Assert(challenge));
        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("challenge_used", body.GetProperty("error").GetString());
        await AssertStillPendingAsync(id);
    }

    [Fact]
    public async Task S80_a_replayed_assertion_after_approval_is_refused_and_mints_nothing_more()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);

        var assertion = passkey.Assert(await ChallengeAsync(browser, id));
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/approve/" + id, assertion)).Status);

        var (status, body) = await browser.PostAsync("/approve/" + id, assertion);
        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("challenge_used", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task S80_another_persons_passkey_is_refused_as_credential_of_another_person()
    {
        using var mine = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        using var theirs = await EnrolAsync("approver-2", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);

        // approver-2 is named on the rule too: the passkey is somebody who may approve, but not the
        // person signed in, and a person approves with their own.
        var (status, body) = await browser.PostAsync("/approve/" + id, theirs.Assert(await ChallengeAsync(browser, id)));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("credential_of_another_person", body.GetProperty("error").GetString());
        await AssertStillPendingAsync(id);
    }

    [Fact]
    public async Task S80_a_person_the_rule_does_not_name_is_refused_as_approver_not_named()
    {
        using var passkey = await EnrolAsync("outsider-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("outsider-1", "/approve/" + id);

        using (var page = await browser.SendAsync(HttpMethod.Get, "/approve/" + id))
        {
            Assert.Equal(HttpStatusCode.Forbidden, page.StatusCode);
            Assert.Contains("approver_not_named", await page.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }

        var (status, body) = await browser.PostAsync("/approve/" + id + "/options");
        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("approver_not_named", body.GetProperty("error").GetString());
        await AssertStillPendingAsync(id);
    }

    [Fact]
    public async Task S80_an_unknown_passkey_is_refused_as_credential_unknown()
    {
        using var enrolled = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        using var stranger = SoftwareAuthenticator.Es256();
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);

        var (status, body) = await browser.PostAsync("/approve/" + id, stranger.Assert(await ChallengeAsync(browser, id)));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("credential_unknown", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task S80_a_counter_that_did_not_advance_is_refused_as_counter_not_advanced()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256(counter: 5));
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);

        // The next assertion carries 5 again: what a copy of the authenticator would send.
        passkey.Counter = 4;
        var (status, body) = await browser.PostAsync("/approve/" + id, passkey.Assert(await ChallengeAsync(browser, id)));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("counter_not_advanced", body.GetProperty("error").GetString());
        await AssertStillPendingAsync(id);
    }

    [Fact]
    public async Task S80_control_a_counter_of_zero_on_both_sides_is_a_passkey_that_keeps_none()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256(counter: 0));
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);

        var (status, _) = await browser.PostAsync("/approve/" + id, passkey.Assert(await ChallengeAsync(browser, id)));

        Assert.Equal(HttpStatusCode.OK, status);
    }

    [Theory]
    [InlineData("origin", "https://broker.example.net", "origin_mismatch")]
    [InlineData("cross_origin", "true", "origin_mismatch")]
    [InlineData("rp_id", "example.com", "rp_id_mismatch")]
    [InlineData("flags", "4", "user_presence_missing")]
    [InlineData("flags", "1", "user_verification_missing")]
    [InlineData("type", "webauthn.create", "client_data_type")]
    public async Task S80_each_WebAuthn_check_refuses_with_its_own_code(string what, string value, string code)
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);
        var challenge = await ChallengeAsync(browser, id);

        var assertion = what switch
        {
            "origin" => passkey.Assert(challenge, origin: value),
            "cross_origin" => passkey.Assert(challenge, crossOrigin: true),
            "rp_id" => passkey.Assert(challenge, rpId: value),
            "flags" => passkey.Assert(challenge, flags: byte.Parse(value, System.Globalization.CultureInfo.InvariantCulture)),
            _ => passkey.Assert(challenge, type: value),
        };

        var (status, body) = await browser.PostAsync("/approve/" + id, assertion);

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal(code, body.GetProperty("error").GetString());
        await AssertStillPendingAsync(id);
    }

    [Fact]
    public async Task S80_a_signature_by_another_key_is_refused_as_signature_invalid()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        using var forger = SoftwareAuthenticator.Es256();
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);

        // The enrolled credential's id, signed by a different key.
        var (status, body) = await browser.PostAsync("/approve/" + id, forger.Assert(await ChallengeAsync(browser, id), credentialId: passkey.Id));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("signature_invalid", body.GetProperty("error").GetString());
        await AssertStillPendingAsync(id);
    }

    [Fact]
    public async Task S80_a_challenge_older_than_three_minutes_is_refused_as_challenge_expired()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);
        var challenge = await ChallengeAsync(browser, id);

        _time.Advance(TimeSpan.FromMinutes(3) + TimeSpan.FromSeconds(1));

        var (status, body) = await browser.PostAsync("/approve/" + id, passkey.Assert(challenge));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("challenge_expired", body.GetProperty("error").GetString());
        await AssertStillPendingAsync(id);
    }

    [Fact]
    public async Task S80_control_a_challenge_answered_inside_three_minutes_is_accepted()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);
        var challenge = await ChallengeAsync(browser, id);

        _time.Advance(TimeSpan.FromMinutes(2) + TimeSpan.FromSeconds(59));

        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/approve/" + id, passkey.Assert(challenge))).Status);
    }

    [Fact]
    public async Task S80_the_challenge_carries_the_requests_hash()
    {
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);

        Assert.True(WebAuthnEncoding.TryDecode(await ChallengeAsync(browser, id), out var first));
        Assert.True(WebAuthnEncoding.TryDecode(await ChallengeAsync(browser, id), out var second));

        Assert.Equal(ApprovalRequestHash.ChallengeLength, first.Length);

        // A fresh random half each time, the same request hash in the other.
        Assert.NotEqual(first[..16], second[..16]);
        Assert.Equal(first[16..], second[16..]);
    }

    // ---- Refusals: the collection ----------------------------------------------------------------

    [Fact]
    public async Task S80_a_different_client_picking_up_is_refused_and_the_asker_still_can()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/approve/" + id, passkey.Assert(await ChallengeAsync(browser, id)))).Status);

        using var other = await CollectAsync(id, "client-b");
        Assert.Equal(HttpStatusCode.Forbidden, other.StatusCode);
        Assert.Equal("approval_of_another_client", await ErrorAsync(other));
        Assert.Empty(_gitHub.Requests);

        using var asker = await CollectAsync(id);
        Assert.Equal(HttpStatusCode.OK, asker.StatusCode);
        Assert.Single(_gitHub.Requests);
    }

    [Fact]
    public async Task S80_an_unknown_approval_id_is_refused_as_approval_unknown()
    {
        using var response = await CollectAsync("AAAAAAAAAAAAAAAAAAAAAA");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("approval_unknown", await ErrorAsync(response));
    }

    [Fact]
    public async Task S80_the_collection_route_needs_a_token()
    {
        var id = await HoldAsync(AskAdmin);

        using var response = await _broker.SendAsync(HttpMethod.Post, $"/v1/approvals/{id}/token");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // ---- A text answer is never an approval -------------------------------------------------------

    [Theory]
    [InlineData("""{"approve":true}""")]
    [InlineData("""{"answer":"yes"}""")]
    [InlineData("\"yes\"")]
    [InlineData("yes")]
    [InlineData("{}")]
    public async Task S81_a_text_answer_is_never_an_approval(string answer)
    {
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);
        await ChallengeAsync(browser, id);

        var (status, body) = await browser.PostAsync("/approve/" + id, answer);

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("webauthn_malformed", body.GetProperty("error").GetString());
        await AssertStillPendingAsync(id);
    }

    [Fact]
    public async Task S80_a_call_from_another_origin_is_refused_as_cross_origin_request()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);
        var challenge = await ChallengeAsync(browser, id);

        var elsewhere = await browser.PostAsync("/approve/" + id, passkey.Assert(challenge), origin: "https://elsewhere.example.net");
        var none = await browser.PostAsync("/approve/" + id, passkey.Assert(challenge), origin: null);

        Assert.Equal("cross_origin_request", elsewhere.Body.GetProperty("error").GetString());
        Assert.Equal("cross_origin_request", none.Body.GetProperty("error").GetString());
        await AssertStillPendingAsync(id);

        // Control: the same answer from the broker's own page is accepted.
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/approve/" + id, passkey.Assert(challenge))).Status);
    }

    [Fact]
    public async Task S80_without_a_sign_in_the_page_sends_the_browser_to_the_authorization_server_and_a_post_is_refused()
    {
        var id = await HoldAsync(AskAdmin);
        var browser = new BrokerHostFixture.Browser(_broker);

        using var page = await browser.SendAsync(HttpMethod.Get, "/approve/" + id);
        Assert.Equal(HttpStatusCode.Redirect, page.StatusCode);

        var location = page.Headers.Location!.ToString();
        Assert.StartsWith(BrokerHostFixture.Issuer + "/authorize?", location, StringComparison.Ordinal);
        Assert.Contains("client_id=" + BrokerHostFixture.SignInClient, location, StringComparison.Ordinal);
        Assert.Contains("code_challenge_method=S256", location, StringComparison.Ordinal);
        Assert.Contains("redirect_uri=" + Uri.EscapeDataString(BrokerHostFixture.Resource + "/sign-in/callback"), location, StringComparison.Ordinal);

        var (status, body) = await browser.PostAsync("/approve/" + id + "/options");
        Assert.Equal(HttpStatusCode.Unauthorized, status);
        Assert.Equal("not_signed_in", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task S80_a_sign_in_finished_in_another_browser_signs_nobody_in()
    {
        var id = await HoldAsync(AskAdmin);
        var started = new BrokerHostFixture.Browser(_broker);
        using var page = await started.SendAsync(HttpMethod.Get, "/approve/" + id);
        var location = page.Headers.Location!.ToString();
        var state = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["state"].ToString();

        // A link with the state, opened in a browser that did not start the sign-in.
        var victim = new BrokerHostFixture.Browser(_broker);
        using var callback = await victim.SendAsync(HttpMethod.Get, $"/sign-in/callback?state={Uri.EscapeDataString(state)}&code=anything");

        Assert.Equal(HttpStatusCode.BadRequest, callback.StatusCode);
        Assert.Contains("sign_in_binding_mismatch", await callback.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.DoesNotContain(ApproverSignInCookie, victim.Cookies.Keys);
        Assert.Empty(_broker.TokenRequests);
    }

    [Theory]
    [InlineData(nameof(IdTokenFault.Nonce), "sign_in_nonce_mismatch")]
    [InlineData(nameof(IdTokenFault.Audience), "sign_in_audience_mismatch")]
    [InlineData(nameof(IdTokenFault.Issuer), "sign_in_issuer_mismatch")]
    [InlineData(nameof(IdTokenFault.Signature), "sign_in_signature_invalid")]
    [InlineData(nameof(IdTokenFault.Expired), "sign_in_token_expired")]
    [InlineData(nameof(IdTokenFault.Type), "sign_in_token_type_invalid")]
    public async Task S80_an_ID_token_that_fails_one_check_signs_nobody_in_and_names_that_check(string fault, string code)
    {
        var id = await HoldAsync(AskAdmin);

        var (browser, callback) = await _broker.TrySignInAsync("approver-1", "/approve/" + id, Enum.Parse<IdTokenFault>(fault));

        using (callback)
        {
            Assert.Equal(HttpStatusCode.BadRequest, callback.StatusCode);
            Assert.Contains($"<code>{code}</code>", await callback.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }

        Assert.DoesNotContain(ApproverSignInCookie, browser.Cookies.Keys);
        Assert.Contains(_broker.Logs.Events, e => e.EventId.Id == 306 && e.Property("SignInOutcome") == code);

        // Not signed in: the page sends the browser to the authorization server again.
        using var page = await browser.SendAsync(HttpMethod.Get, "/approve/" + id);
        Assert.Equal(HttpStatusCode.Redirect, page.StatusCode);
    }

    [Theory]
    [InlineData(nameof(IdTokenFault.None))]
    [InlineData(nameof(IdTokenFault.Unchanged))]
    public async Task S80_control_an_ID_token_right_in_every_field_signs_the_person_in(string fault)
    {
        var id = await HoldAsync(AskAdmin);

        var (browser, callback) = await _broker.TrySignInAsync("approver-1", "/approve/" + id, Enum.Parse<IdTokenFault>(fault));

        using (callback)
        {
            Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
            Assert.Equal("/approve/" + id, callback.Headers.Location!.ToString());
        }

        Assert.Contains(ApproverSignInCookie, browser.Cookies.Keys);

        using var page = await browser.SendAsync(HttpMethod.Get, "/approve/" + id);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
    }

    [Fact]
    public async Task S80_a_sign_in_state_answers_once()
    {
        var id = await HoldAsync(AskAdmin);
        var browser = new BrokerHostFixture.Browser(_broker);

        using var start = await browser.SendAsync(HttpMethod.Get, "/approve/" + id);
        var location = start.Headers.Location!.ToString();
        var state = Uri.EscapeDataString(BrokerHostFixture.AuthorizeQuery(location)["state"].ToString());
        var binding = browser.Cookies[SignInBindingCookie];

        // Control: the first answer with this state signs the person in.
        using (var first = await browser.SendAsync(HttpMethod.Get, $"/sign-in/callback?state={state}&code={_broker.Authorize(location, "approver-1")}"))
        {
            Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        }

        // The same state again, from the same browser with its binding cookie put back and a code the
        // authorization server would redeem: only the state is spent, and that alone refuses it.
        browser.Cookies.Remove(ApproverSignInCookie);
        browser.Cookies[SignInBindingCookie] = binding;

        using var second = await browser.SendAsync(HttpMethod.Get, $"/sign-in/callback?state={state}&code={_broker.Authorize(location, "approver-2")}");

        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
        Assert.Contains("<code>sign_in_state_unknown</code>", await second.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.DoesNotContain(ApproverSignInCookie, browser.Cookies.Keys);
        Assert.Single(_broker.TokenRequests);
    }

    // ---- The MCP door ----------------------------------------------------------------------------

    [Fact]
    public async Task S84_the_tools_hold_and_collect_the_same_way_once()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());

        var held = await _broker.CallToolAsync("github_token", AskAdmin);
        Assert.True(IsError(held));
        var text = Text(held);
        Assert.Contains("ToolError [approval_required]: ", text, StringComparison.Ordinal);

        var id = text[(text.IndexOf("approval_id: ", StringComparison.Ordinal) + "approval_id: ".Length)..][..22];

        var pending = await _broker.CallToolAsync("approval_status", $$"""{"approval_id":"{{id}}"}""");
        Assert.False(IsError(pending), Text(pending));
        var pendingResult = pending.GetProperty("result").GetProperty("structuredContent");
        Assert.Equal("pending", pendingResult.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, pendingResult.GetProperty("token").ValueKind);

        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/approve/" + id, passkey.Assert(await ChallengeAsync(browser, id)))).Status);

        var other = await _broker.CallToolAsync("approval_status", $$"""{"approval_id":"{{id}}"}""", clientId: "client-b");
        Assert.Contains("ToolError [approval_of_another_client]: ", Text(other), StringComparison.Ordinal);

        var minted = await _broker.CallToolAsync("approval_status", $$"""{"approval_id":"{{id}}"}""");
        Assert.False(IsError(minted), Text(minted));
        var mintedResult = minted.GetProperty("result").GetProperty("structuredContent");
        Assert.Equal("minted", mintedResult.GetProperty("status").GetString());
        Assert.Equal(FakeGitHub.TokenMarker, mintedResult.GetProperty("token").GetProperty("token").GetString());

        var again = await _broker.CallToolAsync("approval_status", $$"""{"approval_id":"{{id}}"}""");
        Assert.Contains("ToolError [already_collected]: ", Text(again), StringComparison.Ordinal);

        Assert.Single(_gitHub.Requests);
    }

    // ---- S-77: nothing secret in a log line ------------------------------------------------------

    [Fact]
    public async Task S77_no_token_challenge_signature_cookie_or_code_reaches_a_log_line()
    {
        using var passkey = await EnrolAsync("approver-1", SoftwareAuthenticator.Es256());
        var id = await HoldAsync(AskAdmin);
        var browser = await _broker.SignInAsync("approver-1", "/approve/" + id);
        var challenge = await ChallengeAsync(browser, id);
        var assertion = passkey.Assert(challenge);
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/approve/" + id, assertion)).Status);
        using var collected = await CollectAsync(id);
        Assert.Equal(HttpStatusCode.OK, collected.StatusCode);

        var signature = JsonDocument.Parse(assertion).RootElement.GetProperty("signature").GetString()!;
        var clientData = JsonDocument.Parse(assertion).RootElement.GetProperty("client_data_json").GetString()!;

        string[] secrets =
        [
            FakeGitHub.TokenMarker,
            challenge,
            signature,
            clientData,
            .. browser.Cookies.Values,
            .. _broker.TokenRequests.SelectMany(r => r.Fields).Where(f => f.Key is "code" or "code_verifier").Select(f => f.Value),
        ];

        Assert.True(secrets.Length >= 7);

        foreach (var line in _broker.Logs.Events)
        {
            foreach (var secret in secrets)
            {
                Assert.DoesNotContain(secret, line.Everything(), StringComparison.Ordinal);
            }
        }

        // Control: the lines that should be there are, naming the approval and the approver.
        var approvalLines = _broker.Logs.Events.Where(e => e.EventId.Id == 303).ToList();
        Assert.Contains(approvalLines, e => e.Property("ApprovalOutcome") == "held");
        Assert.Contains(approvalLines, e => e.Property("ApprovalOutcome") == "approved" && e.Property("Approver") == "approver-1");
        Assert.Contains(approvalLines, e => e.Property("ApprovalOutcome") == "collected");
    }

    // ---- The lock (S-82) ---------------------------------------------------------------------------

    [Fact]
    public async Task S82_locked_the_approval_page_answers_423_even_without_a_token()
    {
        await using var locked = await BrokerHostFixture.StartAsync(
            Rules, gitHub: _gitHub, approvals: true,
            settings: new Dictionary<string, string?>(StringComparer.Ordinal) { ["EMERGENCY_LOCK"] = "true" });

        var browser = new BrokerHostFixture.Browser(locked);

        using var page = await browser.SendAsync(HttpMethod.Get, "/approve/AAAAAAAAAAAAAAAAAAAAAA");
        var options = await browser.PostAsync("/passkeys/add/options");

        Assert.Equal(HttpStatusCode.Locked, page.StatusCode);
        Assert.Equal(HttpStatusCode.Locked, options.Status);
        Assert.Equal("broker_locked", options.Body.GetProperty("error").GetString());
    }

    // ---- The notifier ----------------------------------------------------------------------------

    [Fact]
    public void S80_the_notifier_has_no_read_path()
    {
        // One method, and it returns nothing a caller could read an answer from: a notifier tells a
        // person a request is waiting, and nothing it hears back can approve anything.
        var method = Assert.Single(typeof(IApprovalNotifier).GetMethods());
        Assert.Equal(nameof(IApprovalNotifier.NotifyAsync), method.Name);
        Assert.Equal(typeof(Task), method.ReturnType);
    }

    [Fact]
    public async Task S80_a_notifier_registered_first_is_told_and_one_that_throws_does_not_stop_the_hold()
    {
        var told = new RecordingNotifier(throws: true);
        await using var broker = await BrokerHostFixture.StartAsync(
            Rules, before: services => services.AddSingleton<IApprovalNotifier>(told), gitHub: _gitHub, approvals: true);

        using var response = await broker.MintAsync(AskAdmin);
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);

        var notice = Assert.Single(told.Notices);
        Assert.Equal("client-a", notice.ClientId);
        Assert.Equal(["approver-1", "approver-2"], notice.Approvers);
        Assert.StartsWith(BrokerHostFixture.Resource + "/approve/", notice.ApprovalUrl, StringComparison.Ordinal);
        Assert.Contains(broker.Logs.Events, e => e.EventId.Id == 309);
    }

    // ---- Helpers ---------------------------------------------------------------------------------

    private const string ApproverSignInCookie = "__Host-broker-approver";

    private const string SignInBindingCookie = "__Host-broker-sign-in";

    private Task<BrokerHostFixture> StartWithAsync(ISecretSource secrets, IApprovalStore store) =>
        BrokerHostFixture.StartAsync(
            Rules,
            before: services =>
            {
                services.AddSingleton(secrets);
                services.AddSingleton(store);
            },
            gitHub: _gitHub,
            approvals: true);

    /// <summary>Hold <see cref="AskAdmin"/> on <paramref name="broker"/>, and have <paramref name="approver"/> sign it.</summary>
    private static async Task<string> ApproveAsync(BrokerHostFixture broker, string approver, SoftwareAuthenticator passkey)
    {
        using var held = await broker.MintAsync(AskAdmin);
        Assert.Equal(HttpStatusCode.Accepted, held.StatusCode);
        var id = JsonDocument.Parse(await held.Content.ReadAsStringAsync()).RootElement.GetProperty("approval_id").GetString()!;

        var browser = await broker.SignInAsync(approver, "/approve/" + id);
        var (status, body) = await browser.PostAsync("/approve/" + id, passkey.Assert(await ChallengeAsync(browser, id)));
        Assert.True(status == HttpStatusCode.OK, body.GetRawText());
        return id;
    }

    private async Task<SoftwareAuthenticator> EnrolAsync(string subject, SoftwareAuthenticator authenticator, BrokerHostFixture? broker = null)
    {
        var added = await (broker ?? _broker).Services.GetRequiredService<IPasskeyStore>().AddAsync(
            new PasskeyCredential(authenticator.Id, subject, WebAuthnEncoding.Encode(authenticator.Cose()), authenticator.Counter, DateTimeOffset.UtcNow),
            CancellationToken.None);

        Assert.True(added);
        return authenticator;
    }

    private async Task<string> HoldAsync(string request)
    {
        using var response = await _broker.MintAsync(request);
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("approval_id").GetString()!;
    }

    private static async Task<string> ChallengeAsync(BrokerHostFixture.Browser browser, string id)
    {
        var (status, body) = await browser.PostAsync("/approve/" + id + "/options");
        Assert.True(status == HttpStatusCode.OK, body.GetRawText());
        Assert.Equal(SoftwareAuthenticator.RpId, body.GetProperty("rp_id").GetString());
        return body.GetProperty("challenge").GetString()!;
    }

    private async Task<HttpResponseMessage> CollectAsync(
        string id, string clientId = "client-a", BrokerHostFixture? broker = null, CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, $"/v1/approvals/{id}/token");
        request.Headers.Authorization = new("Bearer", BrokerHostFixture.Token(clientId));
        return await (broker ?? _broker).Client.SendAsync(request, cancellationToken);
    }

    private async Task AssertStillPendingAsync(string id)
    {
        using var response = await CollectAsync(id);
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Empty(_gitHub.Requests);
    }

    private static async Task<string?> ErrorAsync(HttpResponseMessage response) =>
        JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("error").GetString();

    private static bool IsError(JsonElement message) =>
        message.GetProperty("result").TryGetProperty("isError", out var isError) && isError.GetBoolean();

    private static string Text(JsonElement message) =>
        string.Concat(message.GetProperty("result").GetProperty("content").EnumerateArray()
            .Select(c => c.GetProperty("text").GetString()));

    /// <summary>
    /// The App's key, except that the first read does not answer: it waits for the request to be
    /// cancelled, or throws a timeout of its own. Every later read answers the key.
    /// </summary>
    private sealed class StallingSecretSource(StallingSecretSource.First first) : ISecretSource
    {
        private int _reads;

        internal enum First
        {
            WaitsForCancellation,
            ThrowsItsOwnTimeout,
        }

        internal TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<SecretValue> GetAsync(string secretId, CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref _reads) == 1)
            {
                Entered.TrySetResult();

                if (first is First.ThrowsItsOwnTimeout)
                {
                    throw new TaskCanceledException("The secret store did not answer in time.");
                }

                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return new SecretValue(BrokerHostFixture.AppKeyPem);
        }
    }

    /// <summary>The default store, telling the test the state a collection ended in.</summary>
    private sealed class WatchedApprovalStore : IApprovalStore
    {
        private readonly InMemoryApprovalStore _inner = new();

        internal TaskCompletionSource<ApprovalState> Released { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task AddAsync(PendingApproval approval, CancellationToken cancellationToken) => _inner.AddAsync(approval, cancellationToken);

        public Task<PendingApproval?> FindAsync(string approvalId, CancellationToken cancellationToken) => _inner.FindAsync(approvalId, cancellationToken);

        public async Task<bool> ReplaceAsync(PendingApproval current, PendingApproval replacement, CancellationToken cancellationToken)
        {
            var replaced = await _inner.ReplaceAsync(current, replacement, cancellationToken);

            if (replaced && current.State is ApprovalState.Collecting)
            {
                Released.TrySetResult(replacement.State);
            }

            return replaced;
        }

        public Task<int> CountOpenAsync(string clientId, DateTimeOffset now, CancellationToken cancellationToken) =>
            _inner.CountOpenAsync(clientId, now, cancellationToken);
    }

    private sealed class RecordingNotifier(bool throws) : IApprovalNotifier
    {
        internal List<ApprovalNotice> Notices { get; } = [];

        public Task NotifyAsync(ApprovalNotice notice, CancellationToken cancellationToken)
        {
            Notices.Add(notice);
            return throws ? throw new InvalidOperationException("the channel is down") : Task.CompletedTask;
        }
    }
}

/// <summary>A clock a test moves by hand, starting at the real time so tokens minted now are valid.</summary>
internal sealed class ManualTime : TimeProvider
{
    private DateTimeOffset _now = DateTimeOffset.UtcNow;

    public override DateTimeOffset GetUtcNow() => _now;

    internal void Advance(TimeSpan by) => _now += by;
}
