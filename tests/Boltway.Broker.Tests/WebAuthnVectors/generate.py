# Generates the fixed WebAuthn test vectors for Boltway.Broker's verifier with an implementation
# independent of the one under test (Python's cryptography package, a hand-written CBOR encoder).
import base64, hashlib, json, struct
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.hazmat.primitives import hashes

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def cbor_head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 256: return bytes([major << 5 | 24, n])
    if n < 65536: return bytes([major << 5 | 25]) + struct.pack(">H", n)
    return bytes([major << 5 | 26]) + struct.pack(">I", n)

def cbor(v):
    if isinstance(v, bool): raise ValueError
    if isinstance(v, int):
        return cbor_head(0, v) if v >= 0 else cbor_head(1, -1 - v)
    if isinstance(v, bytes): return cbor_head(2, len(v)) + v
    if isinstance(v, str): b = v.encode(); return cbor_head(3, len(b)) + b
    if isinstance(v, list): return cbor_head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict): return cbor_head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v.items())
    raise ValueError(type(v))

# Fixed keys: a P-256 scalar and an RSA key derived deterministically is not possible with this
# library, so the RSA key is generated once and its private half is not kept; only signatures and
# public halves are emitted.
ec_key = ec.derive_private_key(0x1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988, ec.SECP256R1())
other_ec = ec.derive_private_key(0x2233445566778899aabbccddeeff00112233445566778899aabbccddeeff0011, ec.SECP256R1())
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

def cose_ec(key):
    n = key.public_key().public_numbers()
    return cbor({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})

def cose_rsa(key):
    n = key.public_key().public_numbers()
    return cbor({1: 3, 3: -257, -1: n.n.to_bytes(256, "big"), -2: n.e.to_bytes(3, "big")})

RP = "broker.example.com"
ORIGIN = "https://broker.example.com"
CHALLENGE = bytes(range(48))

def client_data(typ="webauthn.get", challenge=CHALLENGE, origin=ORIGIN, cross=False):
    return json.dumps({"type": typ, "challenge": b64u(challenge), "origin": origin, "crossOrigin": cross},
                      separators=(",", ":")).encode()

def auth_data(rp=RP, flags=0x05, counter=7, attested=b""):
    return hashlib.sha256(rp.encode()).digest() + bytes([flags]) + struct.pack(">I", counter) + attested

def sign_ec(key, data): return key.sign(data, ec.ECDSA(hashes.SHA256()))
def sign_rsa(key, data): return key.sign(data, padding.PKCS1v15(), hashes.SHA256())

out = {}
def assertion(name, signer, key, **kw):
    cd = client_data(**{k: v for k, v in kw.items() if k in ("typ", "challenge", "origin", "cross")})
    ad = auth_data(**{k: v for k, v in kw.items() if k in ("rp", "flags", "counter")})
    sig = signer(key, ad + hashlib.sha256(cd).digest())
    out[name] = {"client_data_json": b64u(cd), "authenticator_data": b64u(ad), "signature": b64u(sig)}

out["es256_public_key"] = b64u(cose_ec(ec_key))
out["rs256_public_key"] = b64u(cose_rsa(rsa_key))
out["challenge"] = b64u(CHALLENGE)

assertion("es256_good", sign_ec, ec_key)
assertion("es256_wrong_type", sign_ec, ec_key, typ="webauthn.create")
assertion("es256_wrong_challenge", sign_ec, ec_key, challenge=CHALLENGE[:-1] + b"\xff")
assertion("es256_wrong_origin", sign_ec, ec_key, origin="https://broker.example.net")
assertion("es256_cross_origin", sign_ec, ec_key, cross=True)
assertion("es256_wrong_rp", sign_ec, ec_key, rp="example.com")
assertion("es256_no_up", sign_ec, ec_key, flags=0x04)
assertion("es256_no_uv", sign_ec, ec_key, flags=0x01)
assertion("es256_other_key", sign_ec, other_ec)
assertion("rs256_good", sign_rsa, rsa_key)
assertion("rs256_other_key", sign_rsa, rsa.generate_private_key(public_exponent=65537, key_size=2048))

cred_id = bytes.fromhex("c0ffee00") + bytes(range(12))
def attested(key_cose): return bytes(16) + struct.pack(">H", len(cred_id)) + cred_id + key_cose
def registration(name, fmt, att_stmt, key_cose, flags=0x45, typ="webauthn.create"):
    ad = auth_data(flags=flags, counter=0, attested=attested(key_cose))
    obj = cbor({"fmt": fmt, "attStmt": att_stmt, "authData": ad})
    out[name] = {"client_data_json": b64u(client_data(typ=typ)), "attestation_object": b64u(obj)}

registration("reg_none_es256", "none", {}, cose_ec(ec_key))
registration("reg_none_rs256", "none", {}, cose_rsa(rsa_key))
registration("reg_packed", "packed", {"alg": -7, "sig": b"\x00"}, cose_ec(ec_key))
registration("reg_no_uv", "none", {}, cose_ec(ec_key), flags=0x41)
registration("reg_eddsa", "none", {}, cbor({1: 1, 3: -8, -1: 6, -2: bytes(32)}))
out["credential_id"] = b64u(cred_id)

print(json.dumps(out, indent=1))
