using System.Net;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Federation;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;
using Boltway.Identity.Subjects;
using Boltway.OAuth.Primitives.Ids;
using Boltway.Storage.InMemory;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// <see cref="ExternalLoginOptions.ProvisioningRules"/>: one claim an upstream asserts chooses the
/// roles a first sign-in is provisioned with, and nothing else does.
/// </summary>
/// <remarks>
/// The rule under test is the hosted-domain one the type's remarks describe, because it is the case
/// where the control matters most: an address in the domain is the near miss that must not match.
/// </remarks>
public sealed partial class ExternalLoginFlowTests
{
    private const string Domain = "example.com";

    private static ExternalProvisioningRule HostedDomainRule() =>
        new("google", "hd", Domain, ["staff"]);

    private static void ProvisionWithRule(Setup s, InMemoryAdminAuditStore? audit = null)
    {
        s.UnknownIdentity = UnknownExternalIdentityPolicy.Provision;
        s.Roles = [new RoleDefinition("member", "member", []), new RoleDefinition("staff", "staff", [])];
        s.Defaults = new AccountDefaults(["member"]);
        s.Rules = [HostedDomainRule()];
        s.Audit = audit;
    }

    private static async Task<UserAccount?> ProvisionedAsync(Server server) =>
        await server.Users.FindByExternalLoginAsync(
            RealmId.Default, server.Upstream.Issuer, server.Upstream.Behaviour.Subject,
            CancellationToken.None);

    /// <summary>The claim matches: the rule's roles, and not the defaults beside them.</summary>
    [Fact]
    public async Task A_first_sign_in_asserting_the_rules_claim_holds_the_rules_roles()
    {
        var audit = new InMemoryAdminAuditStore();

        await using var server = await StartAsync(s => ProvisionWithRule(s, audit));

        server.Upstream.Behaviour.HostedDomain = Domain;
        server.Upstream.Behaviour.Email = "someone@" + Domain;

        var callback = await CallbackAsync(server, await BeginAsync(server));

        Assert.Equal(HttpStatusCode.SeeOther, callback.StatusCode);
        Assert.Equal(["staff"], (await ProvisionedAsync(server))!.Roles);

        // The trail names the rule that decided, so "why does this account hold staff" has an
        // answer that is not "the defaults changed".
        var entries = await audit.ReadAsync(new AuditQuery(), CancellationToken.None);
        var provisioned = Assert.Single(entries, e => e.Action == "user.external.provision");
        Assert.Contains("role=staff (rule google hd)", provisioned.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("@", provisioned.Detail, StringComparison.Ordinal);
    }

    /// <summary>Another value of the same claim is not a match.</summary>
    [Fact]
    public async Task Another_value_of_the_claim_holds_the_defaults()
    {
        await using var server = await StartAsync(s => ProvisionWithRule(s));

        server.Upstream.Behaviour.HostedDomain = "other.example";

        await CallbackAsync(server, await BeginAsync(server));

        Assert.Equal(["member"], (await ProvisionedAsync(server))!.Roles);
    }

    /// <summary>
    /// A value that merely ends in the rule's value is not a match: no suffix matching, ever.
    /// </summary>
    [Fact]
    public async Task A_value_ending_in_the_rules_value_holds_the_defaults()
    {
        await using var server = await StartAsync(s => ProvisionWithRule(s));

        server.Upstream.Behaviour.HostedDomain = "evil-" + Domain;

        await CallbackAsync(server, await BeginAsync(server));

        Assert.Equal(["member"], (await ProvisionedAsync(server))!.Roles);
    }

    /// <summary>
    /// A verified address in the domain, with no hosted-domain claim, is the near miss: it is what a
    /// personal account on a mailbox in the domain looks like, and it must hold the defaults.
    /// </summary>
    [Fact]
    public async Task An_address_in_the_domain_without_the_claim_holds_the_defaults()
    {
        await using var server = await StartAsync(s => ProvisionWithRule(s));

        server.Upstream.Behaviour.HostedDomain = null;
        server.Upstream.Behaviour.Email = "someone@" + Domain;
        server.Upstream.Behaviour.EmailVerified = true;

        await CallbackAsync(server, await BeginAsync(server));

        Assert.Equal(["member"], (await ProvisionedAsync(server))!.Roles);
    }

    /// <summary>
    /// A rule runs at provisioning only: an account that already exists signs in with the roles it
    /// has, even when the upstream now asserts the rule's claim.
    /// </summary>
    /// <remarks>
    /// The case this protects is an account somebody narrowed on purpose. If the rule ran at every
    /// sign-in, the next sign-in would silently undo that decision.
    /// </remarks>
    [Fact]
    public async Task A_linked_account_keeps_its_roles_when_the_claim_matches()
    {
        var subject = new UlidSubjectIdFactory(TimeProvider.System).Mint();

        await using var server = await StartAsync(s =>
        {
            ProvisionWithRule(s);
            s.Seed = async (users, upstream) =>
            {
                await users.StoreAsync(
                    new UserAccount(subject, "existing", null, EmailVerified: false, PasswordHash: null),
                    CancellationToken.None);

                await users.SetRolesAsync(subject, ["member"], CancellationToken.None);

                await users.LinkExternalLoginAsync(
                    new ExternalLogin(upstream.Issuer, upstream.Behaviour.Subject, subject),
                    CancellationToken.None);
            };
        });

        server.Upstream.Behaviour.HostedDomain = Domain;

        var callback = await CallbackAsync(server, await BeginAsync(server));

        Assert.Equal(HttpStatusCode.SeeOther, callback.StatusCode);

        var account = await server.Users.FindBySubjectAsync(subject, CancellationToken.None);
        Assert.Equal(["member"], account!.Roles);
    }

    /// <summary>
    /// The account page counts every account at the provider and still offers another (Z0FJFB9J).
    /// </summary>
    /// <remarks>
    /// Two links at one issuer is what a person with a personal and a work Google account ends up
    /// with, and the server has always accepted it; the page used to say "connected" and hide the
    /// button, so the second one could only be linked by posting the form by hand.
    /// </remarks>
    [Fact]
    public async Task The_account_page_counts_two_linked_accounts_and_offers_another()
    {
        var subject = new UlidSubjectIdFactory(TimeProvider.System).Mint();

        await using var server = await StartAsync(s =>
        {
            s.SelfServicePages = true;
            s.Seed = async (users, upstream) =>
            {
                await users.StoreAsync(
                    new UserAccount(subject, "existing", null, EmailVerified: false, PasswordHash: null),
                    CancellationToken.None);

                await users.LinkExternalLoginAsync(
                    new ExternalLogin(upstream.Issuer, upstream.Behaviour.Subject, subject),
                    CancellationToken.None);

                await users.LinkExternalLoginAsync(
                    new ExternalLogin(upstream.Issuer, "a-second-account-at-the-same-provider", subject),
                    CancellationToken.None);
            };
        });

        var callback = await CallbackAsync(server, await BeginAsync(server));
        Assert.Equal(HttpStatusCode.SeeOther, callback.StatusCode);

        var page = await server.Client.GetStringAsync("/me");

        Assert.Contains("2 Google accounts are connected to this account.", page, StringComparison.Ordinal);
        Assert.Contains("Link another Google account", page, StringComparison.Ordinal);
        Assert.Contains("action=\"/external/google/link\"", page, StringComparison.Ordinal);
    }

    /// <summary>
    /// A rule naming a role nothing defines fails the way a default does: the person still signs
    /// in, holding nothing, and the error is logged where it can be acted on.
    /// </summary>
    [Fact]
    public async Task A_rule_naming_no_definition_still_signs_the_person_in()
    {
        await using var server = await StartAsync(s =>
        {
            s.UnknownIdentity = UnknownExternalIdentityPolicy.Provision;
            s.Rules = [new ExternalProvisioningRule("google", "hd", Domain, ["ghost"])];
        });

        server.Upstream.Behaviour.HostedDomain = Domain;

        var callback = await CallbackAsync(server, await BeginAsync(server));

        Assert.Equal(HttpStatusCode.SeeOther, callback.StatusCode);
        Assert.Empty((await ProvisionedAsync(server))!.Roles);
    }
}
