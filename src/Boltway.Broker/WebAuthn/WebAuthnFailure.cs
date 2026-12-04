namespace Boltway.Broker.WebAuthn;

/// <summary>Why a WebAuthn ceremony's result was refused, one value per check (S-80, S-83).</summary>
public enum WebAuthnFailure
{
    /// <summary>Nothing: every check passed.</summary>
    None,

    /// <summary><c>webauthn_malformed</c>: a part is not the shape the specification gives it.</summary>
    Malformed,

    /// <summary><c>client_data_type</c>: <c>clientDataJSON.type</c> is not the ceremony's.</summary>
    ClientDataType,

    /// <summary><c>challenge_mismatch</c>: the client data carries another challenge.</summary>
    ChallengeMismatch,

    /// <summary><c>origin_mismatch</c>: another origin, or a cross-origin frame.</summary>
    OriginMismatch,

    /// <summary><c>rp_id_mismatch</c>: the authenticator data is for another relying party.</summary>
    RpIdMismatch,

    /// <summary><c>user_presence_missing</c>: the UP flag is clear.</summary>
    UserPresenceMissing,

    /// <summary><c>user_verification_missing</c>: the UV flag is clear.</summary>
    UserVerificationMissing,

    /// <summary><c>signature_invalid</c>: the signature does not verify with the credential's key.</summary>
    SignatureInvalid,

    /// <summary><c>unsupported_algorithm</c>: a key other than ES256 or RS256.</summary>
    UnsupportedAlgorithm,

    /// <summary><c>unsupported_attestation</c>: an attestation format other than <c>none</c>.</summary>
    UnsupportedAttestation,
}

/// <summary>The wire codes of <see cref="WebAuthnFailure"/>.</summary>
public static class WebAuthnFailures
{
    /// <summary>The stable code for a failure.</summary>
    /// <param name="failure">The failure. Not <see cref="WebAuthnFailure.None"/>.</param>
    /// <returns>A lower-case, underscore-separated code that never changes once shipped.</returns>
    public static string Code(WebAuthnFailure failure) => failure switch
    {
        WebAuthnFailure.Malformed => "webauthn_malformed",
        WebAuthnFailure.ClientDataType => "client_data_type",
        WebAuthnFailure.ChallengeMismatch => "challenge_mismatch",
        WebAuthnFailure.OriginMismatch => "origin_mismatch",
        WebAuthnFailure.RpIdMismatch => "rp_id_mismatch",
        WebAuthnFailure.UserPresenceMissing => "user_presence_missing",
        WebAuthnFailure.UserVerificationMissing => "user_verification_missing",
        WebAuthnFailure.SignatureInvalid => "signature_invalid",
        WebAuthnFailure.UnsupportedAlgorithm => "unsupported_algorithm",
        WebAuthnFailure.UnsupportedAttestation => "unsupported_attestation",
        _ => throw new ArgumentOutOfRangeException(nameof(failure), failure, "Not a failure."),
    };

    /// <summary>One sentence naming the check, safe to show and to log.</summary>
    /// <param name="failure">The failure. Not <see cref="WebAuthnFailure.None"/>.</param>
    /// <returns>The sentence.</returns>
    public static string Describe(WebAuthnFailure failure) => failure switch
    {
        WebAuthnFailure.Malformed => "The passkey's answer is not in the shape WebAuthn gives it.",
        WebAuthnFailure.ClientDataType => "The passkey's answer is for another kind of ceremony.",
        WebAuthnFailure.ChallengeMismatch => "The passkey signed a challenge this broker did not issue for this step.",
        WebAuthnFailure.OriginMismatch => "The passkey was used on another origin, or inside a frame from another origin.",
        WebAuthnFailure.RpIdMismatch => "The passkey's answer is for another relying party.",
        WebAuthnFailure.UserPresenceMissing => "The authenticator did not report that a person was present.",
        WebAuthnFailure.UserVerificationMissing => "The authenticator did not report that it verified the person (a PIN or biometric).",
        WebAuthnFailure.SignatureInvalid => "The signature does not verify with the passkey's public key.",
        WebAuthnFailure.UnsupportedAlgorithm => "The passkey's key is not ES256 or RS256, the two this broker verifies.",
        WebAuthnFailure.UnsupportedAttestation => "The passkey was registered with an attestation format other than none.",
        _ => throw new ArgumentOutOfRangeException(nameof(failure), failure, "Not a failure."),
    };
}
