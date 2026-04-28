"""
identity.py
===========
Identity Management Module

Provides a lightweight "identity certificate" — a self-signed JSON structure
that binds a public key to a human identity (name, email, role).

In a production PKI this would be replaced by X.509 certificates issued by
a Certificate Authority (CA).  For learning purposes, self-signed identities
illustrate the same concepts.

Structure of an Identity Certificate:
{
  "identity": {
    "name":  "Alice",
    "email": "alice@example.com",
    "role":  "DocumentSigner"
  },
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...",
  "issued_at":      "<UTC ISO timestamp>",
  "certificate_id": "<UUID>",
  "issuer":         "self-signed",
  "signature":      "<base64 ECDSA over canonical JSON of identity fields>"
}
"""

import base64
import json
import uuid
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ec import (
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
)

from core.key_manager import (
    load_public_key_from_pem,
    public_key_to_pem,
)
from core.signer import verify_bytes, sign_bytes


# ---------------------------------------------------------------------------
# Certificate creation
# ---------------------------------------------------------------------------

def create_identity_certificate(
    private_key: EllipticCurvePrivateKey,
    public_key: EllipticCurvePublicKey,
    name: str,
    email: str,
    role: str = "DocumentSigner",
) -> dict:
    """
    Create a self-signed identity certificate.

    The certificate contains the public key and identity fields, and is
    signed with the corresponding private key.  Anyone holding the public
    key can verify that the identity claims have not been tampered with.

    Args:
        private_key: ECC private key (used to sign the certificate).
        public_key:  Corresponding public key (embedded in the certificate).
        name:        Human name.
        email:       Email address.
        role:        Role label (e.g. "Admin", "DocumentSigner").

    Returns:
        Certificate dict (JSON-serialisable).
    """
    # 1. Build the canonical identity payload (sorted keys for determinism)
    identity_payload = {
        "name":  name,
        "email": email,
        "role":  role,
    }

    cert_body = {
        "identity":       identity_payload,
        "public_key_pem": public_key_to_pem(public_key).decode("ascii"),
        "issued_at":      datetime.now(timezone.utc).isoformat(),
        "certificate_id": str(uuid.uuid4()),
        "issuer":         "self-signed",
    }

    # 2. Sign the canonical JSON bytes of the certificate body
    canonical = json.dumps(cert_body, sort_keys=True).encode("utf-8")
    raw_sig   = sign_bytes(private_key, canonical)
    sig_b64   = base64.b64encode(raw_sig).decode("ascii")

    return {**cert_body, "signature": sig_b64}


# ---------------------------------------------------------------------------
# Certificate verification
# ---------------------------------------------------------------------------

def verify_identity_certificate(certificate: dict) -> dict:
    """
    Verify a self-signed identity certificate.

    Steps:
      1. Extract the public key from the certificate itself.
      2. Reconstruct the canonical body (without the "signature" field).
      3. Run ECDSA verify on that body.

    Args:
        certificate: Certificate dict as returned by create_identity_certificate().

    Returns:
        Result dict with keys: valid (bool), reason (str), identity (dict | None).
    """
    try:
        # Extract the embedded public key
        pub_pem = certificate["public_key_pem"].encode("ascii")
        public_key: EllipticCurvePublicKey = load_public_key_from_pem(pub_pem)

        # Reconstruct the signed body (everything except the signature field)
        cert_body = {k: v for k, v in certificate.items() if k != "signature"}
        canonical = json.dumps(cert_body, sort_keys=True).encode("utf-8")

        raw_sig = base64.b64decode(certificate["signature"])
        ok      = verify_bytes(public_key, raw_sig, canonical)

        if ok:
            return {
                "valid":    True,
                "reason":   "Certificate signature is valid.",
                "identity": certificate.get("identity"),
            }
        else:
            return {
                "valid":    False,
                "reason":   "Certificate signature is INVALID — may be forged or tampered.",
                "identity": None,
            }
    except Exception as exc:
        return {"valid": False, "reason": f"Error during verification: {exc}", "identity": None}


# ---------------------------------------------------------------------------
# Convenience serialisation
# ---------------------------------------------------------------------------

def save_certificate(certificate: dict, path: str) -> None:
    """Write a certificate dict to a JSON file."""
    with open(path, "w") as f:
        json.dump(certificate, f, indent=2)


def load_certificate(path: str) -> dict:
    """Load a certificate dict from a JSON file."""
    with open(path) as f:
        return json.load(f)
