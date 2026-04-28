"""
key_manager.py
==============
ECC Key Generation and Management Module

This module handles all aspects of ECC (Elliptic Curve Cryptography) key lifecycle:
  - Generating private/public key pairs using NIST P-256 curve
  - Serializing keys to PEM format for storage
  - Loading keys from PEM files or strings
  - Optionally encrypting private keys with a passphrase

Curve Choice: NIST P-256 (secp256r1)
  - Widely supported, 128-bit security level
  - Equivalent security to ~3072-bit RSA key
  - Approved by NIST and used in TLS, JWT, SSH
"""

import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ec import (
    SECP256R1,
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
    generate_private_key,
)
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)


# ---------------------------------------------------------------------------
# Key Generation
# ---------------------------------------------------------------------------

def generate_ecc_keypair() -> tuple[EllipticCurvePrivateKey, EllipticCurvePublicKey]:
    """
    Generate a new ECC private/public key pair on the NIST P-256 curve.

    How it works:
      1. Pick a random integer d in [1, n-1] — this is the private key scalar.
      2. Compute Q = d * G, where G is the curve's base point — this is the public key.
      3. The discrete-log problem makes recovering d from Q computationally infeasible.

    Returns:
        (private_key, public_key) tuple
    """
    private_key: EllipticCurvePrivateKey = generate_private_key(SECP256R1())
    public_key: EllipticCurvePublicKey = private_key.public_key()
    return private_key, public_key


# ---------------------------------------------------------------------------
# Serialisation helpers
# ---------------------------------------------------------------------------

def private_key_to_pem(
    private_key: EllipticCurvePrivateKey,
    passphrase: bytes | None = None,
) -> bytes:
    """
    Serialize a private key to PEM-encoded bytes.

    If *passphrase* is provided the private key is encrypted with AES-256-CBC
    before being written out (PKCS#8 EncryptedPrivateKeyInfo format).
    This is the recommended practice — never store raw private keys on disk.

    Args:
        private_key:  The ECC private key object.
        passphrase:   Optional bytes used to encrypt the PEM.

    Returns:
        PEM bytes (starts with -----BEGIN …PRIVATE KEY-----)
    """
    encryption = (
        BestAvailableEncryption(passphrase) if passphrase else NoEncryption()
    )
    return private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def public_key_to_pem(public_key: EllipticCurvePublicKey) -> bytes:
    """
    Serialize a public key to PEM-encoded bytes (SubjectPublicKeyInfo / X.509 format).

    The public key is safe to share with anyone — it is used for signature
    verification but cannot be used to reconstruct the private key.

    Args:
        public_key: The ECC public key object.

    Returns:
        PEM bytes (starts with -----BEGIN PUBLIC KEY-----)
    """
    return public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )


# ---------------------------------------------------------------------------
# Persistence helpers
# ---------------------------------------------------------------------------

def save_keypair(
    private_key: EllipticCurvePrivateKey,
    public_key: EllipticCurvePublicKey,
    directory: str | Path = "keys",
    name: str = "ecc",
    passphrase: bytes | None = None,
) -> tuple[Path, Path]:
    """
    Save a key pair as PEM files inside *directory*.

    Files created:
        <directory>/<name>_private.pem   — private key (optionally encrypted)
        <directory>/<name>_public.pem    — public key  (plain text)

    Directory permissions are set to 700 and the private key file to 600
    so that only the owner can read it on POSIX systems.

    Args:
        private_key: ECC private key.
        public_key:  Corresponding ECC public key.
        directory:   Folder to store keys (created if absent).
        name:        Base filename prefix.
        passphrase:  Optional encryption passphrase for the private key.

    Returns:
        (private_key_path, public_key_path)
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    # Restrict directory permissions (POSIX)
    os.chmod(directory, 0o700)

    priv_path = directory / f"{name}_private.pem"
    pub_path  = directory / f"{name}_public.pem"

    # Write private key
    priv_path.write_bytes(private_key_to_pem(private_key, passphrase))
    os.chmod(priv_path, 0o600)  # Owner read/write only

    # Write public key
    pub_path.write_bytes(public_key_to_pem(public_key))
    os.chmod(pub_path, 0o644)   # Owner rw, others read

    return priv_path, pub_path


def load_private_key(
    path: str | Path,
    passphrase: bytes | None = None,
) -> EllipticCurvePrivateKey:
    """
    Load an ECC private key from a PEM file.

    Args:
        path:        Path to the PEM file.
        passphrase:  Decryption passphrase if the key is encrypted.

    Returns:
        EllipticCurvePrivateKey
    """
    return load_pem_private_key(Path(path).read_bytes(), password=passphrase)


def load_public_key(path: str | Path) -> EllipticCurvePublicKey:
    """
    Load an ECC public key from a PEM file.

    Args:
        path: Path to the PEM file.

    Returns:
        EllipticCurvePublicKey
    """
    return load_pem_public_key(Path(path).read_bytes())


def load_private_key_from_pem(
    pem_data: bytes,
    passphrase: bytes | None = None,
) -> EllipticCurvePrivateKey:
    """Load a private key directly from PEM bytes (e.g. env variable / secret store)."""
    return load_pem_private_key(pem_data, password=passphrase)


def load_public_key_from_pem(pem_data: bytes) -> EllipticCurvePublicKey:
    """Load a public key directly from PEM bytes."""
    return load_pem_public_key(pem_data)
