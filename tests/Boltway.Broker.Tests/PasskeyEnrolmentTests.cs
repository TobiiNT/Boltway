using System.Net;
using System.Text.Json;
using Boltway.Broker.Approvals;
using Boltway.Broker.Host;
using Boltway.Broker.WebAuthn;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.Broker.Tests;

/// <summary>
/// S-81: no web path enrols a first passkey. A person's first passkey needs an invitation the host's
/// <c>enrol-passkey</c> command made for that person; a later one needs an assertion from a passkey
/// they already have. Measured with software passkeys (<see cref="SoftwareAuthenticator"/>).
/// </summary>
public sealed class PasskeyEnrolmentTests : IAsyncLifetime
{
    private BrokerHostFixture _broker = null!;

    public async Task InitializeAsync() =>
        _broker = await BrokerHostFixture.StartAsync(ApprovalTests.Rules, approvals: true);

    public async Task DisposeAsync() => await _broker.DisposeAsync();

    [Fact]
    public async Task S81_a_signed_in_person_with_no_passkey_cannot_enrol_one_on_the_web()
    {
        var browser = await _broker.SignInAsync("approver-1", "/passkeys/add");

        var (status, body) = await browser.PostAsync("/passkeys/add/options");

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("no_existing_passkey", body.GetProperty("error").GetString());

        // And the last step, called directly, has no ceremony to finish.
        using var authenticator = SoftwareAuthenticator.Es256();
        var finish = await browser.PostAsync("/passkeys/add", authenticator.Register(WebAuthnEncoding.Encode(new byte[32])));
        Assert.Equal("ceremony_missing", finish.Body.GetProperty("error").GetString());

        Assert.Empty(await Passkeys());
    }

    [Fact]
    public async Task S81_the_host_command_makes_a_link_that_enrols_one_passkey_for_its_person_once()
    {
        var code = await InviteAsync("approver-1");

        var browser = await _broker.SignInAsync("approver-1", "/passkeys/add?invitation=" + code);

        using (var page = await browser.SendAsync(HttpMethod.Get, "/passkeys/add?invitation=" + code))
        {
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            Assert.Contains($"data-invitation=\"{code}\"", await page.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }

        using var authenticator = SoftwareAuthenticator.Es256();
        var options = await browser.PostAsync("/passkeys/add/options", JsonSerializer.Serialize(new { invitation = code }));
        Assert.True(options.Status == HttpStatusCode.OK, options.Body.GetRawText());
        Assert.Equal("create", options.Body.GetProperty("step").GetString());

        var (status, body) = await browser.PostAsync(
            "/passkeys/add", authenticator.Register(options.Body.GetProperty("options").GetProperty("challenge").GetString()!));
        Assert.True(status == HttpStatusCode.OK, body.GetRawText());
        Assert.Equal(authenticator.Id, body.GetProperty("credential_id").GetString());

        var stored = Assert.Single(await Passkeys());
        Assert.Equal("approver-1", stored.Subject);
        Assert.Equal(WebAuthnEncoding.Encode(authenticator.Cose()), stored.PublicKey);
        Assert.Contains(_broker.Logs.Events, e => e.EventId.Id == 304 && e.Property("EnrolledThrough") == "host_invitation");

        // Once: the link is spent.
        var again = await browser.PostAsync("/passkeys/add/options", JsonSerializer.Serialize(new { invitation = code }));
        Assert.Equal("invitation_unknown", again.Body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task S81_an_invitation_for_another_person_enrols_nobody()
    {
        var code = await InviteAsync("approver-1");
        var browser = await _broker.SignInAsync("approver-2", "/passkeys/add?invitation=" + code);

        var (status, body) = await browser.PostAsync("/passkeys/add/options", JsonSerializer.Serialize(new { invitation = code }));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("invitation_of_another_person", body.GetProperty("error").GetString());
        Assert.Empty(await Passkeys());
    }

    [Fact]
    public async Task S81_an_invitation_expires_after_fifteen_minutes()
    {
        var time = new ManualTime();
        await using var broker = await BrokerHostFixture.StartAsync(
            ApprovalTests.Rules, before: services => services.AddSingleton<TimeProvider>(time), approvals: true);

        var code = await InviteAsync("approver-1", broker);

        time.Advance(PasskeyCommands.InvitationLifetime + TimeSpan.FromSeconds(1));
        var browser = await broker.SignInAsync("approver-1", "/passkeys/add?invitation=" + code);

        var (_, body) = await browser.PostAsync("/passkeys/add/options", JsonSerializer.Serialize(new { invitation = code }));
        Assert.Equal("invitation_expired", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task S81_an_invitation_that_expires_while_its_passkey_is_being_made_enrols_nothing()
    {
        var time = new ManualTime();
        await using var broker = await BrokerHostFixture.StartAsync(
            ApprovalTests.Rules, before: services => services.AddSingleton<TimeProvider>(time), approvals: true);

        var code = await InviteAsync("approver-1", broker);

        // Started a minute before the link expires, which is allowed...
        time.Advance(PasskeyCommands.InvitationLifetime - TimeSpan.FromMinutes(1));
        var browser = await broker.SignInAsync("approver-1", "/passkeys/add?invitation=" + code);
        var options = await browser.PostAsync("/passkeys/add/options", JsonSerializer.Serialize(new { invitation = code }));
        Assert.True(options.Status == HttpStatusCode.OK, options.Body.GetRawText());

        // ...and finished after it, inside the ceremony's own three minutes. The link is what expired.
        time.Advance(TimeSpan.FromSeconds(90));

        using var authenticator = SoftwareAuthenticator.Es256();
        var (status, body) = await browser.PostAsync(
            "/passkeys/add", authenticator.Register(options.Body.GetProperty("options").GetProperty("challenge").GetString()!));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("invitation_expired", body.GetProperty("error").GetString());
        Assert.Empty(await broker.Services.GetRequiredService<IPasskeyStore>().AllAsync(CancellationToken.None));
    }

    [Fact]
    public async Task S81_a_later_passkey_is_added_with_one_the_person_already_has()
    {
        using var first = SoftwareAuthenticator.Es256();
        await AddDirectlyAsync("approver-1", first);

        var browser = await _broker.SignInAsync("approver-1", "/passkeys/add");

        var start = await browser.PostAsync("/passkeys/add/options");
        Assert.Equal("assert", start.Body.GetProperty("step").GetString());
        Assert.Contains(first.Id, start.Body.GetProperty("options").GetProperty("allow_credentials").EnumerateArray().Select(e => e.GetString()));

        var stepUp = await browser.PostAsync(
            "/passkeys/add/assert", first.Assert(start.Body.GetProperty("options").GetProperty("challenge").GetString()!));
        Assert.True(stepUp.Status == HttpStatusCode.OK, stepUp.Body.GetRawText());

        using var second = SoftwareAuthenticator.Rs256();
        var (status, body) = await browser.PostAsync(
            "/passkeys/add", second.Register(stepUp.Body.GetProperty("options").GetProperty("challenge").GetString()!));
        Assert.True(status == HttpStatusCode.OK, body.GetRawText());

        Assert.Equal(2, (await Passkeys()).Count(p => p.Subject == "approver-1"));
        Assert.Contains(_broker.Logs.Events, e => e.EventId.Id == 304 && e.Property("EnrolledThrough") == "existing_passkey");
    }

    [Fact]
    public async Task S81_the_step_up_refuses_another_persons_passkey()
    {
        using var mine = SoftwareAuthenticator.Es256();
        using var theirs = SoftwareAuthenticator.Es256();
        await AddDirectlyAsync("approver-1", mine);
        await AddDirectlyAsync("approver-2", theirs);

        var browser = await _broker.SignInAsync("approver-1", "/passkeys/add");
        var start = await browser.PostAsync("/passkeys/add/options");

        var (status, body) = await browser.PostAsync(
            "/passkeys/add/assert", theirs.Assert(start.Body.GetProperty("options").GetProperty("challenge").GetString()!));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("credential_of_another_person", body.GetProperty("error").GetString());

        // The failed step-up spent the ceremony: the create step has nothing to finish.
        using var added = SoftwareAuthenticator.Es256();
        var finish = await browser.PostAsync("/passkeys/add", added.Register(WebAuthnEncoding.Encode(new byte[32])));
        Assert.Equal("ceremony_missing", finish.Body.GetProperty("error").GetString());
        Assert.Equal(2, (await Passkeys()).Count);
    }

    [Fact]
    public async Task S81_a_registration_over_another_challenge_is_refused()
    {
        var code = await InviteAsync("approver-1");
        var browser = await _broker.SignInAsync("approver-1", "/passkeys/add?invitation=" + code);
        await browser.PostAsync("/passkeys/add/options", JsonSerializer.Serialize(new { invitation = code }));

        using var authenticator = SoftwareAuthenticator.Es256();
        var (status, body) = await browser.PostAsync("/passkeys/add", authenticator.Register(WebAuthnEncoding.Encode(new byte[32])));

        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("challenge_mismatch", body.GetProperty("error").GetString());
        Assert.Empty(await Passkeys());
    }

    [Fact]
    public async Task S81_the_list_and_remove_commands_read_and_write_the_servers_file()
    {
        using var passkey = SoftwareAuthenticator.Es256();
        await AddDirectlyAsync("approver-1", passkey);

        var (listCode, listed, _) = await RunAsync(["list-passkeys"]);
        Assert.Equal(0, listCode);
        Assert.Contains(passkey.Id + "\tapprover-1", listed, StringComparison.Ordinal);

        var (removeCode, _, _) = await RunAsync(["remove-passkey", passkey.Id]);
        Assert.Equal(0, removeCode);
        Assert.Empty(await Passkeys());

        var (missingCode, _, error) = await RunAsync(["remove-passkey", passkey.Id]);
        Assert.Equal(1, missingCode);
        Assert.Contains("No passkey", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task S81_the_command_refuses_without_its_settings_and_with_a_wrong_verb()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>()).Build();

        using var output = new StringWriter();
        using var error = new StringWriter();

        Assert.Equal(1, await PasskeyCommands.RunAsync(["enrol-passkey", "approver-1"], configuration, output, error));
        Assert.Contains("PASSKEY_FILE", error.ToString(), StringComparison.Ordinal);

        Assert.Equal(2, (await RunAsync(["enrol-passkey"])).Code);
        Assert.False(PasskeyCommands.IsCommand(["serve"]));
        Assert.True(PasskeyCommands.IsCommand(["enrol-passkey", "approver-1"]));
    }

    private async Task<string> InviteAsync(string subject, BrokerHostFixture? broker = null)
    {
        var (code, output, _) = await RunAsync(["enrol-passkey", subject], broker);
        Assert.Equal(0, code);

        var link = output.Split('\n').Single(l => l.StartsWith(BrokerHostFixture.Resource + "/passkeys/add?invitation=", StringComparison.Ordinal)).Trim();
        return link[(link.IndexOf('=', StringComparison.Ordinal) + 1)..];
    }

    private async Task<(int Code, string Output, string Error)> RunAsync(string[] args, BrokerHostFixture? broker = null)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["PASSKEY_FILE"] = (broker ?? _broker).PasskeyFile,
            ["APPROVAL_ORIGIN"] = BrokerHostFixture.Resource,
        }).Build();

        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = await PasskeyCommands.RunAsync(args, configuration, output, error);
        return (code, output.ToString(), error.ToString());
    }

    private async Task AddDirectlyAsync(string subject, SoftwareAuthenticator authenticator) =>
        Assert.True(await _broker.Services.GetRequiredService<IPasskeyStore>().AddAsync(
            new PasskeyCredential(authenticator.Id, subject, WebAuthnEncoding.Encode(authenticator.Cose()), authenticator.Counter, DateTimeOffset.UtcNow),
            CancellationToken.None));

    private Task<IReadOnlyList<PasskeyCredential>> Passkeys() =>
        _broker.Services.GetRequiredService<IPasskeyStore>().AllAsync(CancellationToken.None);
}
