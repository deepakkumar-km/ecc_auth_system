"""
test_ecc_auth.py
================
Comprehensive Test Suite for the ECC Authentication System

Tests cover:
  - Key generation and serialisation
  - Document signing and verification
  - Tamper detection (hash mismatch + crypto failure)
  - Wrong key rejection
  - File-based sign/verify
  - Identity certificates
  - Edge cases

Run with:
    pytest tests/test_ecc_auth.py -v
"""

import json
import sys
import tempfile
from pathlib import Path

import pytest

# Make project root importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.key_manager import (
    generate_ecc_keypair,
    private_key_to_pem,
    public_key_to_pem,
    load_private_key_from_pem,
    load_public_key_from_pem,
    save_keypair,
    load_private_key,
    load_public_key,
)
from core.signer import (
    hash_document,
    sign_bytes,
    verify_bytes,
    sign_document,
    verify_document,
    sign_file,
    verify_file,
)
from core.identity import (
    create_identity_certificate,
    verify_identity_certificate,
    save_certificate,
    load_certificate,
)


# ──────────────────────────────────────────────────────────────────────────────
# Fixtures
# ──────────────────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def keypair():
    """Shared key pair for the module."""
    priv, pub = generate_ecc_keypair()
    return priv, pub


@pytest.fixture(scope="module")
def second_keypair():
    """A second, different key pair to test wrong-key rejection."""
    priv, pub = generate_ecc_keypair()
    return priv, pub


# ──────────────────────────────────────────────────────────────────────────────
# Key Management Tests
# ──────────────────────────────────────────────────────────────────────────────

class TestKeyManagement:

    def test_keypair_generation(self, keypair):
        """Keys should be generated without error."""
        priv, pub = keypair
        assert priv is not None
        assert pub  is not None

    def test_key_pairs_are_unique(self):
        """Each call must produce a unique key pair."""
        priv1, pub1 = generate_ecc_keypair()
        priv2, pub2 = generate_ecc_keypair()
        assert private_key_to_pem(priv1) != private_key_to_pem(priv2)
        assert public_key_to_pem(pub1)   != public_key_to_pem(pub2)

    def test_private_key_pem_serialisation(self, keypair):
        """Private key should survive PEM round-trip."""
        priv, _ = keypair
        pem       = private_key_to_pem(priv)
        assert pem.startswith(b"-----BEGIN PRIVATE KEY-----")
        reloaded  = load_private_key_from_pem(pem)
        assert private_key_to_pem(reloaded) == pem

    def test_public_key_pem_serialisation(self, keypair):
        """Public key should survive PEM round-trip."""
        _, pub = keypair
        pem      = public_key_to_pem(pub)
        assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
        reloaded = load_public_key_from_pem(pem)
        assert public_key_to_pem(reloaded) == pem

    def test_encrypted_private_key(self, keypair):
        """Encrypted private key should be decryptable with the correct passphrase."""
        priv, _ = keypair
        passphrase = b"super_secret_123"
        pem = private_key_to_pem(priv, passphrase=passphrase)
        assert b"ENCRYPTED" in pem
        reloaded = load_private_key_from_pem(pem, passphrase=passphrase)
        # The re-serialised PEM uses a fresh salt so bytes differ; verify via unencrypted form
        assert private_key_to_pem(reloaded) == private_key_to_pem(priv)

    def test_wrong_passphrase_raises(self, keypair):
        """Decrypting with wrong passphrase must raise an exception."""
        priv, _ = keypair
        pem = private_key_to_pem(priv, passphrase=b"correct")
        with pytest.raises(Exception):
            load_private_key_from_pem(pem, passphrase=b"wrong")

    def test_save_and_load_keypair(self, keypair, tmp_path):
        """Save key pair to disk and reload successfully."""
        priv, pub = keypair
        p_path, u_path = save_keypair(priv, pub, directory=tmp_path, name="test")
        loaded_priv = load_private_key(p_path)
        loaded_pub  = load_public_key(u_path)
        assert private_key_to_pem(loaded_priv) == private_key_to_pem(priv)
        assert public_key_to_pem(loaded_pub)   == public_key_to_pem(pub)


# ──────────────────────────────────────────────────────────────────────────────
# Signing Primitives Tests
# ──────────────────────────────────────────────────────────────────────────────

class TestSigningPrimitives:

    def test_hash_document_deterministic(self):
        """SHA-256 of the same bytes must always be the same."""
        data = b"Hello, ECC!"
        assert hash_document(data) == hash_document(data)

    def test_hash_different_for_different_data(self):
        """Different inputs must produce different hashes."""
        assert hash_document(b"foo") != hash_document(b"bar")

    def test_sign_bytes_returns_bytes(self, keypair):
        priv, _ = keypair
        sig = sign_bytes(priv, b"test data")
        assert isinstance(sig, bytes)
        assert len(sig) > 0

    def test_verify_bytes_valid(self, keypair):
        priv, pub = keypair
        data = b"authentic data"
        sig  = sign_bytes(priv, data)
        assert verify_bytes(pub, sig, data) is True

    def test_verify_bytes_tampered_data(self, keypair):
        priv, pub = keypair
        data    = b"original"
        sig     = sign_bytes(priv, data)
        tampered = b"modified"
        assert verify_bytes(pub, sig, tampered) is False

    def test_verify_bytes_wrong_key(self, keypair, second_keypair):
        priv, _    = keypair
        _, wrong_pub = second_keypair
        data = b"some document"
        sig  = sign_bytes(priv, data)
        assert verify_bytes(wrong_pub, sig, data) is False

    def test_verify_bytes_corrupted_signature(self, keypair):
        _, pub = keypair
        corrupted_sig = b"\x00" * 64
        assert verify_bytes(pub, corrupted_sig, b"anything") is False


# ──────────────────────────────────────────────────────────────────────────────
# High-level Document API Tests
# ──────────────────────────────────────────────────────────────────────────────

class TestDocumentAPI:

    def test_sign_and_verify_string(self, keypair):
        priv, pub = keypair
        doc = "This is a legal contract."
        env = sign_document(priv, doc, signer_id="alice@test.com")
        result = verify_document(pub, doc, env)
        assert result["valid"] is True

    def test_sign_and_verify_bytes(self, keypair):
        priv, pub = keypair
        doc = b"\x89PNG\r\n\x1a\n"  # fake binary data
        env = sign_document(priv, doc, signer_id="alice@test.com")
        result = verify_document(pub, doc, env)
        assert result["valid"] is True

    def test_envelope_fields(self, keypair):
        """Envelope must contain required fields."""
        priv, _ = keypair
        env = sign_document(priv, "doc", signer_id="bob")
        for field in ("document_hash", "signature", "signer_id", "timestamp", "algorithm"):
            assert field in env
        assert env["signer_id"]  == "bob"
        assert env["algorithm"]  == "ECDSA-P256-SHA256"

    def test_tampered_content_detected(self, keypair):
        """Appending even one byte must fail verification."""
        priv, pub = keypair
        original = "Original content."
        env      = sign_document(priv, original)
        result   = verify_document(pub, original + " EXTRA", env)
        assert result["valid"] is False
        assert "tampered" in result["reason"].lower()

    def test_wrong_public_key_rejected(self, keypair, second_keypair):
        priv, _ = keypair
        _, wrong_pub = second_keypair
        doc = "Confidential memo."
        env = sign_document(priv, doc)
        result = verify_document(wrong_pub, doc, env)
        assert result["valid"] is False

    def test_signer_id_preserved(self, keypair):
        priv, pub = keypair
        env    = sign_document(priv, "test", signer_id="charlie@corp.io")
        result = verify_document(pub, "test", env)
        assert result["details"]["signer_id"] == "charlie@corp.io"

    def test_corrupted_signature_field(self, keypair):
        priv, pub = keypair
        env = sign_document(priv, "doc")
        env["signature"] = "AAAAAAAAAAAAAAAA"  # invalid base64 DER
        result = verify_document(pub, "doc", env)
        assert result["valid"] is False


# ──────────────────────────────────────────────────────────────────────────────
# File-based Tests
# ──────────────────────────────────────────────────────────────────────────────

class TestFileSigning:

    def test_sign_and_verify_text_file(self, keypair, tmp_path):
        priv, pub = keypair
        doc_path  = tmp_path / "contract.txt"
        doc_path.write_text("Signed contract content.", encoding="utf-8")

        sig_path = sign_file(priv, doc_path, signer_id="alice")
        assert sig_path.exists()

        result = verify_file(pub, doc_path, sig_path)
        assert result["valid"] is True

    def test_sign_and_verify_binary_file(self, keypair, tmp_path):
        priv, pub = keypair
        doc_path  = tmp_path / "data.bin"
        doc_path.write_bytes(bytes(range(256)))

        sig_path = sign_file(priv, doc_path)
        result   = verify_file(pub, doc_path, sig_path)
        assert result["valid"] is True

    def test_modified_file_fails_verification(self, keypair, tmp_path):
        priv, pub = keypair
        doc_path  = tmp_path / "report.txt"
        doc_path.write_text("Original report.", encoding="utf-8")

        sig_path = sign_file(priv, doc_path)

        # Tamper the file AFTER signing
        doc_path.write_text("Original report. MODIFIED", encoding="utf-8")

        result = verify_file(pub, doc_path, sig_path)
        assert result["valid"] is False


# ──────────────────────────────────────────────────────────────────────────────
# Identity Certificate Tests
# ──────────────────────────────────────────────────────────────────────────────

class TestIdentityCertificates:

    def test_create_and_verify_certificate(self, keypair):
        priv, pub = keypair
        cert   = create_identity_certificate(priv, pub, "Alice", "alice@test.io", "Engineer")
        result = verify_identity_certificate(cert)
        assert result["valid"] is True

    def test_certificate_identity_fields(self, keypair):
        priv, pub = keypair
        cert = create_identity_certificate(priv, pub, "Bob", "bob@test.io", "Admin")
        assert cert["identity"]["name"]  == "Bob"
        assert cert["identity"]["email"] == "bob@test.io"
        assert cert["identity"]["role"]  == "Admin"
        assert "certificate_id" in cert
        assert "issued_at"      in cert

    def test_tampered_certificate_rejected(self, keypair):
        priv, pub = keypair
        cert = create_identity_certificate(priv, pub, "Carol", "carol@test.io")
        cert["identity"]["role"] = "SuperAdmin"  # tamper
        result = verify_identity_certificate(cert)
        assert result["valid"] is False

    def test_certificate_save_and_load(self, keypair, tmp_path):
        priv, pub = keypair
        cert = create_identity_certificate(priv, pub, "Dave", "dave@test.io")
        path = str(tmp_path / "dave_cert.json")
        save_certificate(cert, path)
        loaded = load_certificate(path)
        result = verify_identity_certificate(loaded)
        assert result["valid"] is True

    def test_certificate_wrong_key_rejected(self, keypair, second_keypair):
        """Certificate signed by priv1 must not verify with pub2 embedded."""
        priv1, pub1 = keypair
        priv2, pub2 = second_keypair
        # Create cert with pub2 embedded but signed by priv1 — inconsistent
        cert = create_identity_certificate(priv1, pub1, "Eve", "eve@test.io")
        cert["public_key_pem"] = public_key_to_pem(pub2).decode("ascii")
        result = verify_identity_certificate(cert)
        assert result["valid"] is False


# ──────────────────────────────────────────────────────────────────────────────
# Edge Cases
# ──────────────────────────────────────────────────────────────────────────────

class TestEdgeCases:

    def test_empty_document(self, keypair):
        priv, pub = keypair
        env    = sign_document(priv, "")
        result = verify_document(pub, "", env)
        assert result["valid"] is True

    def test_unicode_document(self, keypair):
        priv, pub = keypair
        doc    = "合同 — Contrat — Vertrag — عقد — 契約 🔐"
        env    = sign_document(priv, doc)
        result = verify_document(pub, doc, env)
        assert result["valid"] is True

    def test_large_document(self, keypair):
        priv, pub = keypair
        doc    = "A" * 1_000_000   # 1 MB document
        env    = sign_document(priv, doc)
        result = verify_document(pub, doc, env)
        assert result["valid"] is True

    def test_missing_envelope_field(self, keypair):
        priv, pub = keypair
        env = sign_document(priv, "test")
        del env["signature"]
        # verify_document should either raise or return invalid
        try:
            result = verify_document(pub, "test", env)
            assert result["valid"] is False
        except Exception:
            pass  # raising is also acceptable

    def test_str_and_bytes_equivalence(self, keypair):
        """str and bytes versions of the same document must produce the same hash."""
        priv, pub = keypair
        text  = "hello world"
        env   = sign_document(priv, text)
        result_str   = verify_document(pub, text, env)
        result_bytes = verify_document(pub, text.encode("utf-8"), env)
        assert result_str["valid"]   is True
        assert result_bytes["valid"] is True
