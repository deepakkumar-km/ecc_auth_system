"""
ECC Authentication System — Core Package
"""
from core.key_manager import (
    generate_ecc_keypair,
    save_keypair,
    load_private_key,
    load_public_key,
    private_key_to_pem,
    public_key_to_pem,
)
from core.signer import (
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

__all__ = [
    "generate_ecc_keypair",
    "save_keypair",
    "load_private_key",
    "load_public_key",
    "private_key_to_pem",
    "public_key_to_pem",
    "sign_document",
    "verify_document",
    "sign_file",
    "verify_file",
    "create_identity_certificate",
    "verify_identity_certificate",
    "save_certificate",
    "load_certificate",
]
