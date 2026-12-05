using System.Buffers.Binary;
using System.Formats.Cbor;

namespace Boltway.Broker.WebAuthn;

/// <summary>
/// The authenticator data of a WebAuthn response: the relying party's hash, the flags, the signature
/// counter, and, at registration, the new credential (WebAuthn Level 3 section 6.1).
/// </summary>
public sealed class AuthenticatorData
{
    private const byte UserPresentFlag = 0x01;
    private const byte UserVerifiedFlag = 0x04;
    private const byte AttestedCredentialDataFlag = 0x40;
    private const byte ExtensionDataFlag = 0x80;

    /// <summary>The longest credential id the specification allows.</summary>
    private const int MaxCredentialIdLength = 1023;

    private AuthenticatorData(byte[] rpIdHash, byte flags, uint signCount, byte[]? credentialId, PasskeyPublicKey? publicKey)
    {
        RpIdHash = rpIdHash;
        Flags = flags;
        SignCount = signCount;
        // Not a conditional with a bare null: ReadOnlyMemory converts from an array implicitly, so
        // the null literal would become an empty memory, and an assertion would read as carrying a
        // credential.
        if (credentialId is not null)
        {
            CredentialId = new ReadOnlyMemory<byte>(credentialId);
        }
        CredentialPublicKey = publicKey;
    }

    /// <summary>SHA-256 of the RP ID the authenticator used.</summary>
    public ReadOnlyMemory<byte> RpIdHash { get; }

    /// <summary>The flags byte.</summary>
    public byte Flags { get; }

    /// <summary>UP: a person touched or otherwise answered the authenticator.</summary>
    public bool UserPresent => (Flags & UserPresentFlag) != 0;

    /// <summary>UV: the authenticator verified the person, with a PIN or a biometric.</summary>
    public bool UserVerified => (Flags & UserVerifiedFlag) != 0;

    /// <summary>The signature counter. Zero from an authenticator that keeps none, as synced passkeys do.</summary>
    public uint SignCount { get; }

    /// <summary>The new credential's id, at registration.</summary>
    public ReadOnlyMemory<byte>? CredentialId { get; }

    /// <summary>The new credential's public key, at registration.</summary>
    public PasskeyPublicKey? CredentialPublicKey { get; }

    /// <summary>Read authenticator data, refusing anything left over or missing.</summary>
    /// <param name="bytes">The data.</param>
    /// <param name="data">The parsed data.</param>
    /// <returns><see cref="WebAuthnFailure.None"/>, or why not.</returns>
    public static WebAuthnFailure TryParse(ReadOnlyMemory<byte> bytes, out AuthenticatorData? data)
    {
        data = null;
        var span = bytes.Span;

        if (span.Length < 37)
        {
            return WebAuthnFailure.Malformed;
        }

        var rpIdHash = span[..32].ToArray();
        var flags = span[32];
        var signCount = BinaryPrimitives.ReadUInt32BigEndian(span[33..37]);
        var offset = 37;

        byte[]? credentialId = null;
        PasskeyPublicKey? publicKey = null;

        if ((flags & AttestedCredentialDataFlag) != 0)
        {
            // 16 bytes of AAGUID, which this verifier does not read: trust comes from how a credential
            // was enrolled (decision record section 4.5), not from the authenticator's make.
            if (span.Length < offset + 18)
            {
                return WebAuthnFailure.Malformed;
            }

            var idLength = BinaryPrimitives.ReadUInt16BigEndian(span[(offset + 16)..(offset + 18)]);
            offset += 18;

            if (idLength is 0 or > MaxCredentialIdLength || span.Length < offset + idLength)
            {
                return WebAuthnFailure.Malformed;
            }

            credentialId = span[offset..(offset + idLength)].ToArray();
            offset += idLength;

            var failure = PasskeyPublicKey.TryRead(bytes[offset..], out publicKey, out var keyLength);

            if (failure is not WebAuthnFailure.None)
            {
                return failure;
            }

            offset += keyLength;
        }

        if ((flags & ExtensionDataFlag) != 0)
        {
            // Read past and not interpreted: no extension is requested, and an authenticator that
            // adds one anyway has not changed what the signature covers.
            try
            {
                var reader = new CborReader(bytes[offset..], CborConformanceMode.Lax, allowMultipleRootLevelValues: true);
                reader.SkipValue();
                offset = bytes.Length - reader.BytesRemaining;
            }
            catch (Exception ex) when (ex is CborContentException or InvalidOperationException)
            {
                return WebAuthnFailure.Malformed;
            }
        }

        if (offset != span.Length)
        {
            return WebAuthnFailure.Malformed;
        }

        data = new AuthenticatorData(rpIdHash, flags, signCount, credentialId, publicKey);
        return WebAuthnFailure.None;
    }
}
