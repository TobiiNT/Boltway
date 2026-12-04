using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Boltway.Broker.Matching;
using Boltway.Broker.Rules;

namespace Boltway.Broker.Approvals;

/// <summary>
/// The hash a passkey signs over: SHA-256 of one canonical serialization of a held request (S-80).
/// </summary>
/// <remarks>
/// <para>
/// <b>What it covers is everything an approval decides:</b> the approval id, the client, the rule,
/// every repository and every permission with its level, and the expiry. Two requests differing in
/// any of these hash differently, so a signature for one is refused on another as
/// <c>request_mismatch</c> before its signature is even checked.
/// </para>
/// <para>
/// <b>How it reaches the signature.</b> A challenge is 16 random bytes followed by these 32, and the
/// browser puts the challenge into the client data the authenticator signs. The random half makes
/// every challenge single-use; the hash half makes the signature a statement about this request,
/// readable in the signed bytes themselves rather than only through the broker's memory of which
/// challenge it issued for what.
/// </para>
/// <para>
/// Canonical because both sets are ordinal-sorted by <see cref="CredentialRequest"/> and the JSON
/// writer escapes every string the same way every time; the version tag first so a later change to
/// the shape can never collide with this one.
/// </para>
/// </remarks>
public static class ApprovalRequestHash
{
    /// <summary>The length of a challenge: 16 random bytes and the 32-byte hash.</summary>
    public const int ChallengeLength = 48;

    /// <summary>The hash of a held request.</summary>
    /// <param name="approvalId">The approval id.</param>
    /// <param name="clientId">The client that asked.</param>
    /// <param name="ruleId">The rule that held it.</param>
    /// <param name="request">Exactly what was asked.</param>
    /// <param name="expiresAt">When it expires.</param>
    /// <returns>32 bytes.</returns>
    public static byte[] Compute(string approvalId, string clientId, string ruleId, CredentialRequest request, DateTimeOffset expiresAt)
    {
        ArgumentNullException.ThrowIfNull(request);

        var buffer = new ArrayBufferWriter<byte>();

        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("v", "boltway-broker-approval-1");
            writer.WriteString("approval_id", approvalId);
            writer.WriteString("client_id", clientId);
            writer.WriteString("rule_id", ruleId);
            writer.WriteStartArray("repositories");

            foreach (var repository in request.Repositories)
            {
                writer.WriteStringValue(repository);
            }

            writer.WriteEndArray();
            writer.WriteStartObject("permissions");

            foreach (var (name, level) in request.Permissions)
            {
                writer.WriteString(name, PermissionLevels.Name(level));
            }

            writer.WriteEndObject();
            writer.WriteString("expires_at", expiresAt.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture));
            writer.WriteEndObject();
        }

        return SHA256.HashData(buffer.WrittenSpan);
    }

    /// <summary>A fresh challenge for a request: 16 random bytes, then its hash.</summary>
    /// <param name="requestHash">The request's hash.</param>
    /// <returns>48 bytes.</returns>
    public static byte[] NewChallenge(ReadOnlySpan<byte> requestHash)
    {
        var challenge = new byte[ChallengeLength];
        RandomNumberGenerator.Fill(challenge.AsSpan(0, 16));
        requestHash.CopyTo(challenge.AsSpan(16));
        return challenge;
    }

    /// <summary>Whether a challenge was made for the request with this hash.</summary>
    /// <param name="challenge">The challenge from the signed client data.</param>
    /// <param name="requestHash">The request's hash.</param>
    /// <returns>Whether its last 32 bytes are the hash.</returns>
    public static bool IsFor(ReadOnlySpan<byte> challenge, ReadOnlySpan<byte> requestHash) =>
        challenge.Length == ChallengeLength && CryptographicOperations.FixedTimeEquals(challenge[16..], requestHash);
}
