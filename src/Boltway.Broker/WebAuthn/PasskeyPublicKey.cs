using System.Formats.Cbor;
using System.Security.Cryptography;

namespace Boltway.Broker.WebAuthn;

/// <summary>
/// A credential's public key, read from its COSE encoding: ES256 on P-256, or RS256. Decision record
/// section 4.6.
/// </summary>
/// <remarks>
/// <para>
/// <b>Two algorithms and nothing else.</b> ES256 is what every platform authenticator measured in the
/// specification's own examples offers first, and RS256 is what some older security keys and one
/// desktop platform offer instead (documentation, not measured here). A key of any other kind, EdDSA
/// included, is refused rather than half-supported: a verifier that accepts a key it cannot check
/// would turn every signature into a guess.
/// </para>
/// <para>
/// <b>Parsed once, checked on parse.</b> The curve point and the modulus are handed to the platform's
/// crypto when the key is read, so a point that is not on the curve, or a modulus shorter than 2048
/// bits, is a key that never parses rather than one that fails later on a signature.
/// </para>
/// </remarks>
public sealed class PasskeyPublicKey
{
    /// <summary>COSE algorithm ES256: ECDSA over P-256 with SHA-256.</summary>
    public const int ES256 = -7;

    /// <summary>COSE algorithm RS256: RSASSA-PKCS1-v1_5 with SHA-256.</summary>
    public const int RS256 = -257;

    private readonly ECParameters? _ec;
    private readonly RSAParameters? _rsa;

    private PasskeyPublicKey(int algorithm, byte[] cose, ECParameters? ec, RSAParameters? rsa)
    {
        Algorithm = algorithm;
        Cose = cose;
        _ec = ec;
        _rsa = rsa;
    }

    /// <summary>The COSE algorithm: <see cref="ES256"/> or <see cref="RS256"/>.</summary>
    public int Algorithm { get; }

    /// <summary>The key's COSE encoding exactly as read, which is what a store keeps.</summary>
    public ReadOnlyMemory<byte> Cose { get; }

    /// <summary>Read a COSE key that is the whole of <paramref name="cose"/>.</summary>
    /// <param name="cose">The encoded key.</param>
    /// <param name="key">The key, when it is one this verifier supports.</param>
    /// <returns><see cref="WebAuthnFailure.None"/>, or why it was refused.</returns>
    public static WebAuthnFailure TryParse(ReadOnlyMemory<byte> cose, out PasskeyPublicKey? key)
    {
        var failure = TryRead(cose, out key, out var length);

        if (failure is WebAuthnFailure.None && length != cose.Length)
        {
            key = null;
            return WebAuthnFailure.Malformed;
        }

        return failure;
    }

    /// <summary>
    /// Read the COSE key at the start of <paramref name="data"/>, which is how it sits inside
    /// authenticator data, and say how many bytes it took.
    /// </summary>
    internal static WebAuthnFailure TryRead(ReadOnlyMemory<byte> data, out PasskeyPublicKey? key, out int length)
    {
        key = null;
        length = 0;

        // Labels -1 and -2 mean different things by key type (RFC 9053): the curve and x for EC2,
        // the modulus and the exponent for RSA. They are read by their CBOR type and sorted out
        // once the key type is known.
        long? kty = null, alg = null, crv = null;
        byte[]? n = null, minus2 = null, y = null;

        try
        {
            // Lax, because the specification asks authenticators for CTAP2 canonical CBOR and this
            // reader does not need to enforce it to read the key correctly. Duplicate labels are
            // refused below by hand instead: two values for one label is the one non-canonical form
            // that changes what the key is.
            var reader = new CborReader(data, CborConformanceMode.Lax, allowMultipleRootLevelValues: true);
            var count = reader.ReadStartMap();

            if (count is null or > 16)
            {
                return WebAuthnFailure.Malformed;
            }

            var seen = new HashSet<long>();

            for (var i = 0; i < count; i++)
            {
                if (reader.PeekState() is not (CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger))
                {
                    // A text label is legal COSE and used by nothing this verifier supports.
                    reader.SkipValue();
                    reader.SkipValue();
                    continue;
                }

                var label = reader.ReadInt64();

                if (!seen.Add(label))
                {
                    return WebAuthnFailure.Malformed;
                }

                switch (label)
                {
                    case 1:
                        kty = reader.ReadInt64();
                        break;
                    case 3:
                        alg = reader.ReadInt64();
                        break;
                    case -1 when reader.PeekState() is CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger:
                        crv = reader.ReadInt64();
                        break;
                    case -1:
                        n = reader.ReadByteString();
                        break;
                    case -2:
                        minus2 = reader.ReadByteString();
                        break;
                    case -3:
                        y = reader.ReadByteString();
                        break;
                    default:
                        reader.SkipValue();
                        break;
                }
            }

            reader.ReadEndMap();
            length = data.Length - reader.BytesRemaining;
        }
        catch (Exception ex) when (ex is CborContentException or InvalidOperationException or OverflowException)
        {
            return WebAuthnFailure.Malformed;
        }

        var cose = data[..length].ToArray();

        try
        {
            switch (kty, alg)
            {
                case (2, ES256) when crv == 1 && minus2 is { Length: 32 } x && y is { Length: 32 } && n is null:
                {
                    var parameters = new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } };

                    // Validates the point: an off-curve point throws here rather than verifying
                    // anything later.
                    using (ECDsa.Create(parameters))
                    {
                    }

                    key = new PasskeyPublicKey(ES256, cose, parameters, null);
                    return WebAuthnFailure.None;
                }

                case (3, RS256) when n is { Length: >= 256 } && minus2 is { Length: > 0 and <= 8 } exponent && crv is null:
                {
                    var parameters = new RSAParameters { Modulus = TrimLeadingZero(n), Exponent = exponent };

                    if (parameters.Modulus!.Length < 256)
                    {
                        return WebAuthnFailure.UnsupportedAlgorithm;
                    }

                    using (RSA.Create(parameters))
                    {
                    }

                    key = new PasskeyPublicKey(RS256, cose, null, parameters);
                    return WebAuthnFailure.None;
                }

                case (2 or 3, ES256 or RS256):
                    return WebAuthnFailure.Malformed;

                default:
                    return WebAuthnFailure.UnsupportedAlgorithm;
            }
        }
        catch (CryptographicException)
        {
            return WebAuthnFailure.Malformed;
        }
    }

    /// <summary>Whether <paramref name="signature"/> is this key's over <paramref name="data"/>.</summary>
    /// <param name="data">What was signed: the authenticator data and the client data's hash.</param>
    /// <param name="signature">The signature, DER for ES256 as WebAuthn sends it.</param>
    /// <returns><see langword="true"/> only for a good signature. A malformed one is <see langword="false"/>.</returns>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        try
        {
            if (_ec is { } ec)
            {
                using var ecdsa = ECDsa.Create(ec);

                // WebAuthn sends ES256 signatures DER-encoded (ASN.1 Ecdsa-Sig-Value), not as the
                // fixed 64 bytes JOSE uses. Reading them as the default format would refuse every
                // genuine signature.
                return ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            }

            using var rsa = RSA.Create(_rsa!.Value);
            return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    // CBOR carries the modulus as an unsigned big-endian byte string; one with a leading zero is the
    // same number, and RSA.Create counts its length in bytes.
    private static byte[] TrimLeadingZero(byte[] value) =>
        value.Length > 1 && value[0] == 0 ? value[1..] : value;
}
