using System.Buffers.Text;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Boltway.Broker.WebAuthn;

/// <summary>The client data a browser signs over: the ceremony, the challenge and the origin.</summary>
/// <param name="Type"><c>webauthn.get</c> or <c>webauthn.create</c>.</param>
/// <param name="Challenge">The challenge, decoded.</param>
/// <param name="Origin">The origin the browser was on.</param>
/// <param name="CrossOrigin">Whether it was called from a frame of another origin.</param>
/// <param name="TopOrigin">The top-level origin, present only in a cross-origin frame.</param>
public sealed record CollectedClientData(string Type, ReadOnlyMemory<byte> Challenge, string Origin, bool CrossOrigin, string? TopOrigin)
{
    /// <summary>Read <c>clientDataJSON</c>.</summary>
    /// <param name="json">The bytes the browser produced.</param>
    /// <param name="data">The parsed data.</param>
    /// <returns><see cref="WebAuthnFailure.None"/>, or <see cref="WebAuthnFailure.Malformed"/>.</returns>
    /// <remarks>
    /// Parsed as JSON rather than matched as a prefix. The specification offers a "limited
    /// verification" that compares the serialization's first bytes; this verifier has a JSON reader and
    /// no reason to rely on how a browser orders members.
    /// </remarks>
    public static WebAuthnFailure TryParse(ReadOnlyMemory<byte> json, out CollectedClientData? data)
    {
        data = null;

        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 });
            var root = document.RootElement;

            if (root.ValueKind is not JsonValueKind.Object
                || !root.TryGetProperty("type", out var type) || type.ValueKind is not JsonValueKind.String
                || !root.TryGetProperty("challenge", out var challenge) || challenge.ValueKind is not JsonValueKind.String
                || !root.TryGetProperty("origin", out var origin) || origin.ValueKind is not JsonValueKind.String)
            {
                return WebAuthnFailure.Malformed;
            }

            var crossOrigin = root.TryGetProperty("crossOrigin", out var cross) && cross.ValueKind is JsonValueKind.True;
            var topOrigin = root.TryGetProperty("topOrigin", out var top) && top.ValueKind is JsonValueKind.String ? top.GetString() : null;

            if (!WebAuthnEncoding.TryDecode(challenge.GetString(), out var challengeBytes))
            {
                return WebAuthnFailure.Malformed;
            }

            data = new CollectedClientData(type.GetString()!, challengeBytes, origin.GetString()!, crossOrigin, topOrigin);
            return WebAuthnFailure.None;
        }
        catch (JsonException)
        {
            return WebAuthnFailure.Malformed;
        }
    }
}

/// <summary>What a ceremony must have been for: the broker's origin, its RP ID, and the challenge it issued.</summary>
/// <param name="Origin">The origin, compared exactly, as browsers serialize it: <c>https://broker.example.com</c>.</param>
/// <param name="RelyingPartyId">The RP ID whose SHA-256 the authenticator data must carry.</param>
/// <param name="Challenge">The challenge the broker issued for this one ceremony.</param>
public sealed record WebAuthnExpectation(string Origin, string RelyingPartyId, ReadOnlyMemory<byte> Challenge);

/// <summary>A credential a registration produced: its id, its key and its counter.</summary>
/// <param name="CredentialId">The credential id.</param>
/// <param name="PublicKey">The public key.</param>
/// <param name="SignCount">The counter it started at.</param>
public sealed record RegisteredPasskey(ReadOnlyMemory<byte> CredentialId, PasskeyPublicKey PublicKey, uint SignCount);

/// <summary>
/// The narrow WebAuthn verifier of decision record section 4.6: assertions and <c>none</c>
/// registrations, ES256 and RS256, and nothing else.
/// </summary>
/// <remarks>
/// <para>
/// <b>Each check is its own failure, in the order the specification gives them</b> (WebAuthn Level 3
/// sections 7.1 and 7.2), so a refusal says which one failed. The signature is checked last, over
/// the authenticator data and the hash of the client data, after every field it covers has been
/// read and found to be what was expected: a valid signature over the wrong origin is a refusal for
/// the origin.
/// </para>
/// <para>
/// <b>User verification is required, always.</b> Not a parameter: the passkey is the approver saying
/// yes, and an authenticator that only reports a touch is a touch anybody near the device could give.
/// </para>
/// <para>
/// <b>What is not here, on purpose:</b> attestation formats other than <c>none</c>, attestation
/// trust, metadata services, token binding and extensions. Trust in a credential comes from how it
/// was enrolled. The counter is the caller's, because it needs the stored value and an atomic
/// update this type does not own.
/// </para>
/// <para>
/// No dependency on the broker: it could move to a package an authorization server references
/// without a change.
/// </para>
/// </remarks>
public static class WebAuthnVerifier
{
    /// <summary><c>clientDataJSON.type</c> of an assertion.</summary>
    public const string AssertionType = "webauthn.get";

    /// <summary><c>clientDataJSON.type</c> of a registration.</summary>
    public const string RegistrationType = "webauthn.create";

    /// <summary>Verify an assertion from a credential whose public key is known.</summary>
    /// <param name="expected">The origin, RP ID and challenge.</param>
    /// <param name="key">The credential's stored public key.</param>
    /// <param name="clientDataJson">The response's <c>clientDataJSON</c>.</param>
    /// <param name="authenticatorData">The response's <c>authenticatorData</c>.</param>
    /// <param name="signature">The response's <c>signature</c>.</param>
    /// <param name="data">The parsed authenticator data, when every check passed, for its counter.</param>
    /// <returns><see cref="WebAuthnFailure.None"/>, or the first check that failed.</returns>
    public static WebAuthnFailure VerifyAssertion(
        WebAuthnExpectation expected,
        PasskeyPublicKey key,
        ReadOnlyMemory<byte> clientDataJson,
        ReadOnlyMemory<byte> authenticatorData,
        ReadOnlySpan<byte> signature,
        out AuthenticatorData? data)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(key);
        data = null;

        var failure = CheckClientData(expected, clientDataJson, AssertionType);

        if (failure is not WebAuthnFailure.None)
        {
            return failure;
        }

        failure = AuthenticatorData.TryParse(authenticatorData, out var parsed);

        if (failure is not WebAuthnFailure.None)
        {
            return failure;
        }

        // An assertion carries no new credential; one that does is not an assertion.
        if (parsed!.CredentialId is not null)
        {
            return WebAuthnFailure.Malformed;
        }

        failure = CheckAuthenticator(expected, parsed);

        if (failure is not WebAuthnFailure.None)
        {
            return failure;
        }

        if (!key.Verify(Signed(authenticatorData.Span, clientDataJson.Span), signature))
        {
            return WebAuthnFailure.SignatureInvalid;
        }

        data = parsed;
        return WebAuthnFailure.None;
    }

    /// <summary>Verify a registration with attestation <c>none</c>.</summary>
    /// <param name="expected">The origin, RP ID and challenge.</param>
    /// <param name="clientDataJson">The response's <c>clientDataJSON</c>.</param>
    /// <param name="attestationObject">The response's <c>attestationObject</c>.</param>
    /// <param name="registered">The new credential, when every check passed.</param>
    /// <returns><see cref="WebAuthnFailure.None"/>, or the first check that failed.</returns>
    public static WebAuthnFailure VerifyRegistration(
        WebAuthnExpectation expected,
        ReadOnlyMemory<byte> clientDataJson,
        ReadOnlyMemory<byte> attestationObject,
        out RegisteredPasskey? registered)
    {
        ArgumentNullException.ThrowIfNull(expected);
        registered = null;

        var failure = CheckClientData(expected, clientDataJson, RegistrationType);

        if (failure is not WebAuthnFailure.None)
        {
            return failure;
        }

        failure = ReadAttestation(attestationObject, out var authenticatorData);

        if (failure is not WebAuthnFailure.None)
        {
            return failure;
        }

        failure = AuthenticatorData.TryParse(authenticatorData, out var parsed);

        if (failure is not WebAuthnFailure.None)
        {
            return failure;
        }

        if (parsed!.CredentialId is not { } credentialId || parsed.CredentialPublicKey is not { } publicKey)
        {
            return WebAuthnFailure.Malformed;
        }

        failure = CheckAuthenticator(expected, parsed);

        if (failure is not WebAuthnFailure.None)
        {
            return failure;
        }

        registered = new RegisteredPasskey(credentialId, publicKey, parsed.SignCount);
        return WebAuthnFailure.None;
    }

    private static WebAuthnFailure CheckClientData(WebAuthnExpectation expected, ReadOnlyMemory<byte> json, string type)
    {
        var failure = CollectedClientData.TryParse(json, out var clientData);

        if (failure is not WebAuthnFailure.None)
        {
            return failure;
        }

        if (!string.Equals(clientData!.Type, type, StringComparison.Ordinal))
        {
            return WebAuthnFailure.ClientDataType;
        }

        if (!CryptographicOperations.FixedTimeEquals(clientData.Challenge.Span, expected.Challenge.Span))
        {
            return WebAuthnFailure.ChallengeMismatch;
        }

        // Exact, as the browser serializes an origin. A cross-origin frame is refused outright: the
        // approval page is never meant to be embedded, and a frame is how a page somebody else
        // controls would put the broker's ceremony under its own words.
        if (!string.Equals(clientData.Origin, expected.Origin, StringComparison.Ordinal)
            || clientData.CrossOrigin
            || clientData.TopOrigin is not null)
        {
            return WebAuthnFailure.OriginMismatch;
        }

        return WebAuthnFailure.None;
    }

    private static WebAuthnFailure CheckAuthenticator(WebAuthnExpectation expected, AuthenticatorData data)
    {
        var rpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(expected.RelyingPartyId));

        if (!CryptographicOperations.FixedTimeEquals(data.RpIdHash.Span, rpIdHash))
        {
            return WebAuthnFailure.RpIdMismatch;
        }

        if (!data.UserPresent)
        {
            return WebAuthnFailure.UserPresenceMissing;
        }

        if (!data.UserVerified)
        {
            return WebAuthnFailure.UserVerificationMissing;
        }

        return WebAuthnFailure.None;
    }

    /// <summary>The attestation object's authenticator data, when its format is <c>none</c>.</summary>
    private static WebAuthnFailure ReadAttestation(ReadOnlyMemory<byte> attestationObject, out ReadOnlyMemory<byte> authenticatorData)
    {
        authenticatorData = default;
        string? format = null;
        var statementEmpty = false;
        byte[]? data = null;

        try
        {
            var reader = new CborReader(attestationObject, CborConformanceMode.Lax);
            var count = reader.ReadStartMap();

            if (count is null or > 8)
            {
                return WebAuthnFailure.Malformed;
            }

            for (var i = 0; i < count; i++)
            {
                if (reader.PeekState() is not CborReaderState.TextString)
                {
                    return WebAuthnFailure.Malformed;
                }

                switch (reader.ReadTextString())
                {
                    case "fmt" when format is null:
                        format = reader.ReadTextString();
                        break;
                    case "attStmt" when !statementEmpty:
                        statementEmpty = reader.PeekState() is CborReaderState.StartMap && reader.ReadStartMap() == 0;

                        if (!statementEmpty)
                        {
                            // A statement this verifier would have to evaluate, which is the
                            // attestation trust section 4.6 chose not to build.
                            return WebAuthnFailure.UnsupportedAttestation;
                        }

                        reader.ReadEndMap();
                        break;
                    case "authData" when data is null:
                        data = reader.ReadByteString();
                        break;
                    default:
                        return WebAuthnFailure.Malformed;
                }
            }

            reader.ReadEndMap();

            if (reader.BytesRemaining != 0)
            {
                return WebAuthnFailure.Malformed;
            }
        }
        catch (Exception ex) when (ex is CborContentException or InvalidOperationException)
        {
            return WebAuthnFailure.Malformed;
        }

        if (!string.Equals(format, "none", StringComparison.Ordinal))
        {
            return format is null ? WebAuthnFailure.Malformed : WebAuthnFailure.UnsupportedAttestation;
        }

        if (!statementEmpty || data is null)
        {
            return WebAuthnFailure.Malformed;
        }

        authenticatorData = data;
        return WebAuthnFailure.None;
    }

    /// <summary>What an assertion signs: the authenticator data followed by the client data's SHA-256.</summary>
    private static byte[] Signed(ReadOnlySpan<byte> authenticatorData, ReadOnlySpan<byte> clientDataJson)
    {
        var signed = new byte[authenticatorData.Length + 32];
        authenticatorData.CopyTo(signed);
        SHA256.HashData(clientDataJson, signed.AsSpan(authenticatorData.Length));
        return signed;
    }
}

/// <summary>Base64url without padding, the encoding WebAuthn and this broker's wire use for bytes.</summary>
public static class WebAuthnEncoding
{
    /// <summary>Encode.</summary>
    /// <param name="bytes">The bytes.</param>
    /// <returns>Unpadded base64url.</returns>
    public static string Encode(ReadOnlySpan<byte> bytes) => Base64Url.EncodeToString(bytes);

    /// <summary>Decode, refusing anything that is not unpadded base64url.</summary>
    /// <param name="text">The text.</param>
    /// <param name="bytes">The bytes.</param>
    /// <returns>Whether it decoded.</returns>
    public static bool TryDecode(string? text, out byte[] bytes)
    {
        bytes = [];

        if (string.IsNullOrEmpty(text) || text.Contains('=', StringComparison.Ordinal) || text.Length > 64 * 1024)
        {
            return false;
        }

        var buffer = new byte[Base64Url.GetMaxDecodedLength(text.Length)];

        if (!Base64Url.TryDecodeFromChars(text, buffer, out var written))
        {
            return false;
        }

        bytes = buffer[..written];
        return true;
    }
}
