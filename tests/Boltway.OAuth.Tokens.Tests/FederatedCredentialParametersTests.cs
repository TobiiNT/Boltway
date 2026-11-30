using System.Security.Cryptography;
using Boltway.OAuth.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Boltway.OAuth.Tokens.Tests;

/// <summary>
/// <c>Rfc9068ValidationParameters.ForFederatedCredential</c>, the one place a federated token's
/// validation parameters are built.
/// </summary>
public sealed class FederatedCredentialParametersTests
{
    private const string Issuer = "https://issuer.example.com";
    private const string Audience = "https://auth.example.com";

    private static readonly RSA Key = RSA.Create(2048);

    /// <summary>A symmetric or empty algorithm list never reaches a validator.</summary>
    [Theory]
    [InlineData("HS256")]
    [InlineData("none")]
    [InlineData("")]
    public void A_non_asymmetric_algorithm_is_refused_at_construction(string algorithm)
    {
        IReadOnlyList<string> algorithms = algorithm.Length == 0 ? [] : ["RS256", algorithm];

        Assert.Throws<ArgumentException>(() => Rfc9068ValidationParameters.ForFederatedCredential(
            Issuer, Audience, [new RsaSecurityKey(Key)], algorithms));
    }

    /// <summary>The control: a signed token for the right issuer and audience validates.</summary>
    [Fact]
    public async Task A_token_for_the_issuer_and_audience_validates()
    {
        var result = await ValidateAsync(type: null);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    /// <summary>An access token is refused by its <c>typ</c>. RFC 9068 §4.</summary>
    [Fact]
    public async Task An_access_token_is_refused()
    {
        var result = await ValidateAsync(type: "at+jwt");

        Assert.IsType<SecurityTokenInvalidTypeException>(result.Exception);
    }

    /// <summary>A second audience spelling is not accepted: exactly one value.</summary>
    [Fact]
    public async Task Another_audience_is_refused()
    {
        var result = await ValidateAsync(type: null, audience: Audience + "/token");

        Assert.IsType<SecurityTokenInvalidAudienceException>(result.Exception);
    }

    private static Task<TokenValidationResult> ValidateAsync(string? type, string audience = Audience)
    {
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = audience,
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(Key) { KeyId = "k1" }, SecurityAlgorithms.RsaSha256),
            TokenType = type,
        };

        var handler = new JsonWebTokenHandler();
        var token = handler.CreateToken(descriptor);

        return handler.ValidateTokenAsync(token, Rfc9068ValidationParameters.ForFederatedCredential(
            Issuer, Audience, [new RsaSecurityKey(Key) { KeyId = "k1" }], ["RS256"]));
    }
}
