"""
signer.py
=========
ECDSA Document Signing and Verification Module

ECDSA (Elliptic Curve Digital Signature Algorithm) workflow:
────────────────────────────────────────────────────────────
SIGNING (done by document owner with private key):
  1. Hash the document with SHA-256  →  digest h
  2. Choose random nonce k  ∈  [1, n-1]   (handled by the library)
  3. Compute curve point  (x, y) = k * G
  4. r = x mod n
  5. s = k⁻¹ · (h + r·d) mod n   where d = private key scalar
  6. Signature = (r, s)  — serialised as ASN.1 DER bytes

VERIFICATION (done by anyone with the public key):
  1. Hash the same document  →  digest h
  2. Compute  w  = s⁻¹ mod n
  3. Compute  u₁ = h·w mod n,  u₂ = r·w mod n
  4. Compute  point  (x, y) = u₁·G + u₂·Q   where Q = public key point
  5. Signature is valid  iff  r ≡ x  (mod n)

Security note on nonce k:
  Re-using k for two different messages leaks the private key (this is how
  Sony's PS3 was cracked).  The cryptography library uses RFC 6979 deterministic
  nonce generation, eliminating that risk.
"""

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDSA,
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
)


# ---------------------------------------------------------------------------
# Low-level primitives
# ---------------------------------------------------------------------------

def hash_document(data: bytes) -> bytes:
    """
    Compute the SHA-256 digest of *data*.

    Why hash before signing?
      • ECDSA mathematically operates on an integer h, not raw bytes.
      • Hashing gives a fixed-length input regardless of document size.
      • Without hashing, an attacker could forge signatures for crafted
        combinations of messages (existential forgery).

    Args:
        data: Raw document bytes.

    Returns:
        32-byte SHA-256 digest.
    """
    return hashlib.sha256(data).digest()


def sign_bytes(private_key: EllipticCurvePrivateKey, data: bytes) -> bytes:
    """
    Sign raw bytes with the ECDSA private key.

    Internally this hashes *data* with SHA-256 (Prehashed + manual hash is
    equivalent; here we use the library's built-in SHA-256 hash algorithm
    for simplicity and to avoid misuse).

    Args:
        private_key: ECC private key used to sign.
        data:        The raw document bytes to sign.

    Returns:
        DER-encoded signature bytes.
    """
    # ECDSA with SHA-256 — the library hashes internally using SHA256
    signature: bytes = private_key.sign(data, ECDSA(hashes.SHA256()))
    return signature


def verify_bytes(
    public_key: EllipticCurvePublicKey,
    signature: bytes,
    data: bytes,
) -> bool:
    """
    Verify a DER-encoded ECDSA signature against raw bytes.

    Args:
        public_key: ECC public key of the signer.
        signature:  DER-encoded signature bytes.
        data:       The original document bytes.

    Returns:
        True if the signature is valid; False if it has been tampered.
    """
    try:
        public_key.verify(signature, data, ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------------------
# High-level document signing API
# ---------------------------------------------------------------------------

def sign_document(
    private_key: EllipticCurvePrivateKey,
    document: bytes | str,
    signer_id: str = "unknown",
) -> dict:
    """
    Sign a document and return a portable signature envelope (dict / JSON-ready).

    The envelope includes:
      - document_hash : hex-encoded SHA-256 of the original document
      - signature     : base64-encoded DER signature
      - signer_id     : free-form identity string (e.g. email, username)
      - timestamp     : UTC ISO-8601 signing time
      - algorithm     : algorithm descriptor string

    Args:
        private_key: Signer's ECC private key.
        document:    Document content (bytes or str; str is UTF-8 encoded).
        signer_id:   Human-readable identity of the signer.

    Returns:
        A dict that can be JSON-serialised and stored/transmitted.
    """
    if isinstance(document, str):
        document = document.encode("utf-8")

    # Step 1 — compute document hash (used for tamper detection display)
    doc_hash: str = hashlib.sha256(document).hexdigest()

    # Step 2 — sign
    raw_sig: bytes = sign_bytes(private_key, document)

    # Step 3 — encode signature for portability (base64 is URL-safe text)
    sig_b64: str = base64.b64encode(raw_sig).decode("ascii")

    return {
        "document_hash": doc_hash,
        "signature": sig_b64,
        "signer_id": signer_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "algorithm": "ECDSA-P256-SHA256",
    }


def verify_document(
    public_key: EllipticCurvePublicKey,
    document: bytes | str,
    envelope: dict,
) -> dict:
    """
    Verify a document against its signature envelope.

    Checks performed:
      1. Re-compute document SHA-256 and compare with stored hash
         (detects tampering even before running crypto verify).
      2. Decode the base64 signature and run ECDSA verification.

    Args:
        public_key: Alleged signer's ECC public key.
        document:   The document content (must match what was signed).
        envelope:   Signature envelope dict as returned by sign_document().

    Returns:
        Result dict with keys: valid (bool), reason (str), details (dict).
    """
    if isinstance(document, str):
        document = document.encode("utf-8")

    current_hash = hashlib.sha256(document).hexdigest()
    stored_hash  = envelope.get("document_hash", "")

    # ── Check 1: hash integrity ──────────────────────────────────────────
    if current_hash != stored_hash:
        return {
            "valid": False,
            "reason": "Document hash mismatch — content has been tampered with.",
            "details": {
                "stored_hash":  stored_hash,
                "current_hash": current_hash,
            },
        }

    # ── Check 2: cryptographic signature ────────────────────────────────
    try:
        raw_sig = base64.b64decode(envelope["signature"])
    except Exception:
        return {"valid": False, "reason": "Signature is not valid base64.", "details": {}}

    crypto_ok = verify_bytes(public_key, raw_sig, document)

    if crypto_ok:
        return {
            "valid": True,
            "reason": "Signature is valid.",
            "details": {
                "signer_id": envelope.get("signer_id"),
                "timestamp": envelope.get("timestamp"),
                "algorithm": envelope.get("algorithm"),
                "document_hash": stored_hash,
            },
        }
    else:
        return {
            "valid": False,
            "reason": "Cryptographic verification failed — signature does not match.",
            "details": {
                "signer_id": envelope.get("signer_id"),
                "document_hash": stored_hash,
            },
        }


# ---------------------------------------------------------------------------
# File-based signing helpers
# ---------------------------------------------------------------------------

def sign_file(
    private_key: EllipticCurvePrivateKey,
    file_path: str | Path,
    signer_id: str = "unknown",
    output_path: str | Path | None = None,
) -> Path:
    """
    Sign a file and write the signature envelope to a .sig.json file.

    Args:
        private_key: Signer's ECC private key.
        file_path:   Path to the file to sign.
        signer_id:   Identity string.
        output_path: Where to write the .sig.json (default: <file>.sig.json).

    Returns:
        Path of the written signature file.
    """
    file_path = Path(file_path)
    document  = file_path.read_bytes()
    envelope  = sign_document(private_key, document, signer_id=signer_id)

    if output_path is None:
        output_path = file_path.with_suffix(file_path.suffix + ".sig.json")

    Path(output_path).write_text(json.dumps(envelope, indent=2))
    return Path(output_path)


def verify_file(
    public_key: EllipticCurvePublicKey,
    file_path: str | Path,
    sig_path: str | Path | None = None,
) -> dict:
    """
    Verify a file against its companion .sig.json signature file.

    Args:
        public_key: Alleged signer's ECC public key.
        file_path:  Path to the original file.
        sig_path:   Path to the .sig.json file (default: <file>.sig.json).

    Returns:
        Verification result dict (same format as verify_document()).
    """
    file_path = Path(file_path)
    if sig_path is None:
        sig_path = file_path.with_suffix(file_path.suffix + ".sig.json")

    document = file_path.read_bytes()
    envelope = json.loads(Path(sig_path).read_text())
    return verify_document(public_key, document, envelope)
