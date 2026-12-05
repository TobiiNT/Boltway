using System.Text.Json;
using Boltway.Broker.WebAuthn;

namespace Boltway.Broker.Tests;

/// <summary>
/// S-80's WebAuthn checks against fixed vectors from a second implementation:
/// <c>WebAuthnVectors/generate.py</c>, Python's <c>cryptography</c> package and a CBOR encoder written
/// there, sharing no code with the verifier. Each refusal has the one fault that produces it.
/// </summary>
/// <remarks>
/// <b>Test vectors, not a device.</b> These prove the verifier reads WebAuthn's layouts the way an
/// independent writer of them does. No phone, security key or browser produced them; what one
/// produces in practice is not measured here. The generator's EC scalars are fixed so a rerun gives
/// the same keys; they sign nothing outside this file. The RSA key is generated per run and only its
/// public half is kept, so a rerun changes the RS256 vectors.
/// </remarks>
public sealed class WebAuthnVectorTests
{
    private static readonly JsonElement Vectors = JsonDocument.Parse(
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "WebAuthnVectors", "vectors.json"))).RootElement;

    private const string Origin = "https://broker.example.com";
    private const string RpId = "broker.example.com";

    private static WebAuthnExpectation Expected => new(Origin, RpId, Bytes(Vectors.GetProperty("challenge").GetString()));

    [Theory]
    [InlineData("es256_good", "es256_public_key", WebAuthnFailure.None)]
    [InlineData("rs256_good", "rs256_public_key", WebAuthnFailure.None)]
    [InlineData("es256_wrong_type", "es256_public_key", WebAuthnFailure.ClientDataType)]
    [InlineData("es256_wrong_challenge", "es256_public_key", WebAuthnFailure.ChallengeMismatch)]
    [InlineData("es256_wrong_origin", "es256_public_key", WebAuthnFailure.OriginMismatch)]
    [InlineData("es256_cross_origin", "es256_public_key", WebAuthnFailure.OriginMismatch)]
    [InlineData("es256_wrong_rp", "es256_public_key", WebAuthnFailure.RpIdMismatch)]
    [InlineData("es256_no_up", "es256_public_key", WebAuthnFailure.UserPresenceMissing)]
    [InlineData("es256_no_uv", "es256_public_key", WebAuthnFailure.UserVerificationMissing)]
    [InlineData("es256_other_key", "es256_public_key", WebAuthnFailure.SignatureInvalid)]
    [InlineData("rs256_other_key", "rs256_public_key", WebAuthnFailure.SignatureInvalid)]
    public void S80_an_assertion_vector_gives_exactly_its_outcome(string vector, string keyName, WebAuthnFailure expected)
    {
        Assert.Equal(WebAuthnFailure.None, PasskeyPublicKey.TryParse(Bytes(Vectors.GetProperty(keyName).GetString()), out var key));
        var v = Vectors.GetProperty(vector);

        var failure = WebAuthnVerifier.VerifyAssertion(
            Expected,
            key!,
            Bytes(v.GetProperty("client_data_json").GetString()),
            Bytes(v.GetProperty("authenticator_data").GetString()),
            Bytes(v.GetProperty("signature").GetString()),
            out var data);

        Assert.Equal(expected, failure);

        if (expected is WebAuthnFailure.None)
        {
            Assert.Equal(7u, data!.SignCount);
            Assert.True(data.UserPresent);
            Assert.True(data.UserVerified);
        }
        else
        {
            Assert.Null(data);
        }
    }

    [Fact]
    public void S80_a_good_signature_checked_against_the_other_algorithms_key_is_refused()
    {
        Assert.Equal(WebAuthnFailure.None, PasskeyPublicKey.TryParse(Bytes(Vectors.GetProperty("rs256_public_key").GetString()), out var rsa));
        var v = Vectors.GetProperty("es256_good");

        var failure = WebAuthnVerifier.VerifyAssertion(
            Expected, rsa!, Bytes(v.GetProperty("client_data_json").GetString()), Bytes(v.GetProperty("authenticator_data").GetString()),
            Bytes(v.GetProperty("signature").GetString()), out _);

        Assert.Equal(WebAuthnFailure.SignatureInvalid, failure);
    }

    [Theory]
    [InlineData("reg_none_es256", WebAuthnFailure.None)]
    [InlineData("reg_none_rs256", WebAuthnFailure.None)]
    [InlineData("reg_packed", WebAuthnFailure.UnsupportedAttestation)]
    [InlineData("reg_no_uv", WebAuthnFailure.UserVerificationMissing)]
    [InlineData("reg_eddsa", WebAuthnFailure.UnsupportedAlgorithm)]
    public void S81_a_registration_vector_gives_exactly_its_outcome(string vector, WebAuthnFailure expected)
    {
        var v = Vectors.GetProperty(vector);

        var failure = WebAuthnVerifier.VerifyRegistration(
            Expected,
            Bytes(v.GetProperty("client_data_json").GetString()),
            Bytes(v.GetProperty("attestation_object").GetString()),
            out var registered);

        Assert.Equal(expected, failure);

        if (expected is WebAuthnFailure.None)
        {
            Assert.Equal(Vectors.GetProperty("credential_id").GetString(), WebAuthnEncoding.Encode(registered!.CredentialId.Span));

            // The key it read is the key the generator wrote, byte for byte.
            var keyName = vector.EndsWith("es256", StringComparison.Ordinal) ? "es256_public_key" : "rs256_public_key";
            Assert.Equal(Vectors.GetProperty(keyName).GetString(), WebAuthnEncoding.Encode(registered.PublicKey.Cose.Span));
        }
    }

    [Fact]
    public void S81_a_registration_answered_to_an_assertion_challenge_type_is_refused()
    {
        // The good assertion's client data says webauthn.get; a registration must say webauthn.create.
        var assertion = Vectors.GetProperty("es256_good");
        var registration = Vectors.GetProperty("reg_none_es256");

        var failure = WebAuthnVerifier.VerifyRegistration(
            Expected,
            Bytes(assertion.GetProperty("client_data_json").GetString()),
            Bytes(registration.GetProperty("attestation_object").GetString()),
            out _);

        Assert.Equal(WebAuthnFailure.ClientDataType, failure);
    }

    [Theory]
    [InlineData("oA")]
    [InlineData("oQ")]
    [InlineData("pQECAyYgASFYIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public void S80_a_public_key_that_is_not_a_whole_COSE_key_is_refused(string cose)
    {
        Assert.NotEqual(WebAuthnFailure.None, PasskeyPublicKey.TryParse(Bytes(cose), out var key));
        Assert.Null(key);
    }

    private static byte[] Bytes(string? text)
    {
        Assert.True(WebAuthnEncoding.TryDecode(text, out var bytes), "not base64url");
        return bytes;
    }
}
