using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Clients;
using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.Token;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Scopes;

namespace Boltway.PublicApi.Tests;

/// <summary>
/// Federated client credentials, configured the way a deployment's <c>Program.cs</c> has to: from
/// an assembly with no <c>InternalsVisibleTo</c> grant.
/// </summary>
/// <remarks>
/// The build is the test. Every member touched here is one a deployment needs to turn the capability
/// on without the runnable host - the options, the trust entries, the federation-only configured
/// client, the method value an audit reads - and if any of them were internal this would not compile.
/// </remarks>
public sealed class FederatedConfigurationCompileTests
{
    [Fact]
    public void A_deployment_can_configure_federated_client_credentials_from_the_public_api()
    {
        var options = new AuthorizationServerOptions { Issuer = "https://auth.example.com" };
        options.ScopesSupported.Add("openid");
        options.ScopesSupported.Add("offline_access");
        options.ScopesSupported.Add("docs:read");
        options.RefreshTokenDerivationKey = new byte[32];
        options.GrantTypesSupported.Add("client_credentials");

        var federation = options.FederatedClientCredentials;
        federation.Enabled = true;
        federation.Audience = "https://auth.example.com";
        federation.MaxTokenLifetime = TimeSpan.FromMinutes(5);
        federation.ClockSkew = TimeSpan.FromSeconds(10);
        federation.AllowedAlgorithms.Add("PS256");

        var issuer = new TrustedIssuer
        {
            Issuer = "https://issuer.example.com",
            JwksUri = "https://issuer.example.com/jwks",
            AllowedValuesClaim = "environment",
        };
        issuer.RequiredClaims["sub"] = "repo:example/app:ref:refs/heads/main";
        issuer.AllowedValues.Add("production");

        var trust = new FederatedClientTrust { ClientId = "ci-deployer" };
        trust.Issuers.Add(issuer);
        federation.Clients.Add(trust);

        Assert.True(options.TryValidate(out var errors), string.Join(Environment.NewLine, errors));
        Assert.Contains("RS256", FederatedClientCredentialsOptions.PermittedAlgorithms);
        Assert.Equal(TimeSpan.FromHours(1), FederatedClientCredentialsOptions.LifetimeCeiling);
    }

    [Fact]
    public void A_federation_only_service_account_can_be_configured_from_the_public_api()
    {
        _ = ScopeSet.TryParse("docs:read", out var scopes, out _);

        var client = new ConfiguredClient(ClientIdentifier.ForPreRegistered("ci-deployer"), "CI deployer", [], SecretHash: null)
        {
            Owner = SubjectId.FromStorage("svc-ci"),
            Scopes = scopes,
            FederatedCredentialsOnly = true,
        };

        Assert.Equal(ClientType.Confidential, client.ClientType);

        var identity = new FederatedIdentity("https://issuer.example.com", "repo:example/app:ref:refs/heads/main");
        Assert.Equal(ClientAuthMethod.FederatedClientAssertion, (ClientAuthMethod)4);
        Assert.Equal("https://issuer.example.com", identity.Issuer);
    }
}
