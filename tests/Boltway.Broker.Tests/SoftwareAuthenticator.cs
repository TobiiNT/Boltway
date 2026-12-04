using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Boltway.Broker.WebAuthn;

namespace Boltway.Broker.Tests;

/// <summary>
/// A passkey in software: an ES256 or RS256 key, a credential id and a counter, producing the bytes a
/// browser posts after <c>navigator.credentials.create</c> and <c>.get</c>.
/// </summary>
/// <remarks>
/// <para>
/// <b>What this is not.</b> No real authenticator and no real browser is involved, so what these
/// tests measure is the broker's checks against the byte layouts WebAuthn Level 3 specifies (section
/// 6.1 authenticator data, 6.5.4 attestation object, 5.8.1 client data), built here independently of
/// the broker's parser. Whether a given phone or security key produces exactly these layouts is not
/// measured by any test in this repository; <c>WebAuthnVectorTests</c> adds fixed vectors made by a
/// separate generator, which is a second implementation, not a device.
/// </para>
/// <para>
/// Every knob a refusal test turns is a parameter, so each test says which single thing it broke.
/// </para>
/// </remarks>
internal sealed class SoftwareAuthenticator : IDisposable
{
    internal const string Origin = BrokerHostFixture.Resource;
    internal const string RpId = "broker.example.com";

    private readonly ECDsa? _ec;
    private readonly RSA? _rsa;

    private SoftwareAuthenticator(ECDsa? ec, RSA? rsa, uint counter)
    {
        _ec = ec;
        _rsa = rsa;
        Counter = counter;
        CredentialId = RandomNumberGenerator.GetBytes(16);
    }

    internal static SoftwareAuthenticator Es256(uint counter = 0) => new(ECDsa.Create(ECCurve.NamedCurves.nistP256), null, counter);

    internal static SoftwareAuthenticator Rs256(uint counter = 0) => new(null, RSA.Create(2048), counter);

    internal byte[] CredentialId { get; }

    internal string Id => WebAuthnEncoding.Encode(CredentialId);

    /// <summary>The counter the next assertion carries, after it is incremented; zero stays zero, as on a synced passkey.</summary>
    internal uint Counter { get; set; }

    /// <summary>The COSE public key.</summary>
    internal byte[] Cose()
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);

        if (_ec is not null)
        {
            var p = _ec.ExportParameters(false);
            writer.WriteStartMap(5);
            writer.WriteInt32(1);
            writer.WriteInt32(2);
            writer.WriteInt32(3);
            writer.WriteInt32(-7);
            writer.WriteInt32(-1);
            writer.WriteInt32(1);
            writer.WriteInt32(-2);
            writer.WriteByteString(p.Q.X!);
            writer.WriteInt32(-3);
            writer.WriteByteString(p.Q.Y!);
            writer.WriteEndMap();
        }
        else
        {
            var p = _rsa!.ExportParameters(false);
            writer.WriteStartMap(4);
            writer.WriteInt32(1);
            writer.WriteInt32(3);
            writer.WriteInt32(3);
            writer.WriteInt32(-257);
            writer.WriteInt32(-1);
            writer.WriteByteString(p.Modulus!);
            writer.WriteInt32(-2);
            writer.WriteByteString(p.Exponent!);
            writer.WriteEndMap();
        }

        return writer.Encode();
    }

    /// <summary>What a browser posts after <c>navigator.credentials.get</c>, as the page's JSON.</summary>
    internal string Assert(
        string challenge,
        string type = "webauthn.get",
        string origin = Origin,
        string rpId = RpId,
        byte flags = 0x05,
        bool crossOrigin = false,
        string? credentialId = null)
    {
        if (Counter != 0)
        {
            Counter++;
        }

        var clientData = ClientData(type, challenge, origin, crossOrigin);
        var authenticatorData = new byte[37];
        SHA256.HashData(Encoding.UTF8.GetBytes(rpId)).CopyTo(authenticatorData, 0);
        authenticatorData[32] = flags;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(authenticatorData.AsSpan(33), Counter);

        var signature = Sign([.. authenticatorData, .. SHA256.HashData(clientData)]);

        return JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["credential_id"] = credentialId ?? Id,
            ["client_data_json"] = WebAuthnEncoding.Encode(clientData),
            ["authenticator_data"] = WebAuthnEncoding.Encode(authenticatorData),
            ["signature"] = WebAuthnEncoding.Encode(signature),
        });
    }

    /// <summary>What a browser posts after <c>navigator.credentials.create</c>, attestation <c>none</c>.</summary>
    internal string Register(string challenge, string origin = Origin, string rpId = RpId, byte flags = 0x45)
    {
        var clientData = ClientData("webauthn.create", challenge, origin, crossOrigin: false);
        var cose = Cose();

        byte[] authenticatorData =
        [
            .. SHA256.HashData(Encoding.UTF8.GetBytes(rpId)),
            flags,
            .. BigEndian(Counter),
            .. new byte[16],
            (byte)(CredentialId.Length >> 8),
            (byte)CredentialId.Length,
            .. CredentialId,
            .. cose,
        ];

        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(3);
        writer.WriteTextString("fmt");
        writer.WriteTextString("none");
        writer.WriteTextString("attStmt");
        writer.WriteStartMap(0);
        writer.WriteEndMap();
        writer.WriteTextString("authData");
        writer.WriteByteString(authenticatorData);
        writer.WriteEndMap();

        return JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["client_data_json"] = WebAuthnEncoding.Encode(clientData),
            ["attestation_object"] = WebAuthnEncoding.Encode(writer.Encode()),
        });
    }

    public void Dispose()
    {
        _ec?.Dispose();
        _rsa?.Dispose();
    }

    private byte[] Sign(byte[] data) => _ec is not null
        ? _ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
        : _rsa!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    private static byte[] ClientData(string type, string challenge, string origin, bool crossOrigin) =>
        Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["type"] = type,
            ["challenge"] = challenge,
            ["origin"] = origin,
            ["crossOrigin"] = crossOrigin,
        }));

    private static byte[] BigEndian(uint value)
    {
        var bytes = new byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }
}
