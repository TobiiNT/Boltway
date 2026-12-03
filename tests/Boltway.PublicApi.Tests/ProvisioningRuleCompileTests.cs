using Boltway.AuthorizationServer.Abstractions.Federation;
using Boltway.AuthorizationServer.Configuration;

namespace Boltway.PublicApi.Tests;

/// <summary>
/// Provisioning rules, configured the way a deployment's <c>Program.cs</c> has to: from an assembly
/// with no <c>InternalsVisibleTo</c> grant.
/// </summary>
/// <remarks>
/// The build is the test. A deployment without the runnable host needs the rule type, the options
/// list it goes into, and - for a provider of its own - the <c>SurfacedClaims</c> member startup
/// reads to refuse a rule on a claim that provider never asserts.
/// </remarks>
public sealed class ProvisioningRuleCompileTests
{
    [Fact]
    public void A_deployment_can_declare_a_provisioning_rule_from_the_public_api()
    {
        var options = new AuthorizationServerOptions { Issuer = "https://auth.example.com" };
        options.ScopesSupported.Add("openid");
        options.ScopesSupported.Add("offline_access");
        options.RefreshTokenDerivationKey = new byte[32];

        options.ExternalLogin.UnknownIdentity = UnknownExternalIdentityPolicy.Provision;
        options.ExternalLogin.ProvisioningRules.Add(
            new ExternalProvisioningRule("google", "hd", "example.com", ["staff"]));

        Assert.True(options.TryValidate(out var errors), string.Join(Environment.NewLine, errors));

        var rule = Assert.Single(options.ExternalLogin.ProvisioningRules);
        Assert.True(rule.Matches("google", new Dictionary<string, string> { ["hd"] = "example.com" }));
    }

    /// <summary>
    /// A provider a customer writes can answer <c>SurfacedClaims</c>, and one that does not still
    /// compiles: the member is defaulted, so adding it broke no existing implementation.
    /// </summary>
    [Fact]
    public void A_customer_provider_may_answer_or_omit_surfaced_claims()
    {
        IExternalIdentityProvider answering = new CustomerProvider(["email", "hd"]);
        IExternalIdentityProvider silent = new SilentProvider();

        Assert.Equal(["email", "hd"], answering.SurfacedClaims);
        Assert.Null(silent.SurfacedClaims);
    }

    private class SilentProvider : IExternalIdentityProvider
    {
        public string Scheme => "customer";

        public string DisplayName => "Customer";

        public string Issuer => "https://idp.example.com";

        public ValueTask<ProviderAvailability> GetAvailabilityAsync(
            ExternalProviderContext context, CancellationToken cancellationToken) =>
            ValueTask.FromResult(ProviderAvailability.Available);

        public ValueTask<string?> GetChallengeOriginAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult<string?>("https://idp.example.com");

        public ValueTask<ExternalChallenge> BeginAsync(
            ExternalLoginContext context, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public ValueTask<ExternalLoginResult> CompleteAsync(
            ExternalCallbackContext context, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class CustomerProvider(IReadOnlyCollection<string> surfaced) : SilentProvider, IExternalIdentityProvider
    {
        public IReadOnlyCollection<string> SurfacedClaims => surfaced;
    }
}
