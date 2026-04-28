"""
cli.py
======
Command-Line Interface for the ECC Authentication System

Usage examples:
  python cli.py keygen --name alice
  python cli.py sign   --key keys/alice_private.pem --file contract.pdf --id alice@corp.com
  python cli.py verify --key keys/alice_public.pem  --file contract.pdf
  python cli.py certify   --priv keys/alice_private.pem --pub keys/alice_public.pem --name Alice --email alice@corp.com
  python cli.py certcheck --cert alice_cert.json
  python cli.py demo
"""

import argparse
import json
import sys
from pathlib import Path

# Ensure the project root (the folder containing 'core/') is on sys.path.
# __file__ = .../ecc_auth_system/cli/cli.py
# .parent        -> .../ecc_auth_system/cli/
# .parent.parent -> .../ecc_auth_system/      <-- project root
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from core.key_manager import (
    generate_ecc_keypair,
    load_private_key,
    load_public_key,
    save_keypair,
)
from core.signer import sign_file, verify_file, sign_document, verify_document
from core.identity import (
    create_identity_certificate,
    verify_identity_certificate,
    save_certificate,
    load_certificate,
)


# ──────────────────────────────────────────────────────────────────────────────
# Colour helpers (graceful fallback on Windows without colorama)
# ──────────────────────────────────────────────────────────────────────────────
try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    GREEN  = Fore.GREEN
    RED    = Fore.RED
    CYAN   = Fore.CYAN
    YELLOW = Fore.YELLOW
    BOLD   = Style.BRIGHT
    RESET  = Style.RESET_ALL
except ImportError:
    GREEN = RED = CYAN = YELLOW = BOLD = RESET = ""


def ok(msg: str)    -> None: print(f"{GREEN}✔  {msg}{RESET}")
def fail(msg: str)  -> None: print(f"{RED}✘  {msg}{RESET}")
def info(msg: str)  -> None: print(f"{CYAN}ℹ  {msg}{RESET}")
def warn(msg: str)  -> None: print(f"{YELLOW}⚠  {msg}{RESET}")
def head(msg: str)  -> None: print(f"\n{BOLD}{msg}{RESET}")
def sep()           -> None: print("─" * 60)


# ──────────────────────────────────────────────────────────────────────────────
# Sub-command handlers
# ──────────────────────────────────────────────────────────────────────────────

def cmd_keygen(args: argparse.Namespace) -> None:
    """Generate an ECC key pair and save to the keys/ directory."""
    head("Key Generation")
    sep()
    passphrase = args.passphrase.encode() if args.passphrase else None
    priv, pub  = generate_ecc_keypair()
    p_path, u_path = save_keypair(
        priv, pub,
        directory=args.outdir,
        name=args.name,
        passphrase=passphrase,
    )
    ok(f"Private key saved  → {p_path}  (permissions: 600)")
    ok(f"Public  key saved  → {u_path}  (permissions: 644)")
    if passphrase:
        info("Private key is AES-256 encrypted with your passphrase.")
    else:
        warn("No passphrase — private key is stored in plaintext. Use --passphrase in production.")


def cmd_sign(args: argparse.Namespace) -> None:
    """Sign a file using a private key."""
    head("Document Signing")
    sep()
    passphrase = args.passphrase.encode() if args.passphrase else None
    priv = load_private_key(args.key, passphrase=passphrase)
    sig_path = sign_file(priv, args.file, signer_id=args.id)
    ok(f"File signed successfully.")
    info(f"Signature envelope → {sig_path}")
    envelope = json.loads(sig_path.read_text())
    info(f"Document hash      : {envelope['document_hash']}")
    info(f"Signer ID          : {envelope['signer_id']}")
    info(f"Timestamp          : {envelope['timestamp']}")


def cmd_verify(args: argparse.Namespace) -> None:
    """Verify a file's signature."""
    head("Signature Verification")
    sep()
    pub    = load_public_key(args.key)
    result = verify_file(pub, args.file)
    if result["valid"]:
        ok(result["reason"])
        for k, v in result["details"].items():
            info(f"{k:20s}: {v}")
    else:
        fail(result["reason"])
        for k, v in result["details"].items():
            warn(f"{k:20s}: {v}")
        sys.exit(1)


def cmd_certify(args: argparse.Namespace) -> None:
    """Create a self-signed identity certificate."""
    head("Identity Certificate Creation")
    sep()
    passphrase = args.passphrase.encode() if args.passphrase else None
    priv = load_private_key(args.priv, passphrase=passphrase)
    pub  = load_public_key(args.pub)
    cert = create_identity_certificate(
        priv, pub,
        name=args.name,
        email=args.email,
        role=args.role,
    )
    out = args.out or f"{args.name.lower().replace(' ','_')}_cert.json"
    save_certificate(cert, out)
    ok(f"Certificate created → {out}")
    info(f"Certificate ID : {cert['certificate_id']}")
    info(f"Issued at      : {cert['issued_at']}")


def cmd_certcheck(args: argparse.Namespace) -> None:
    """Verify an identity certificate."""
    head("Certificate Verification")
    sep()
    cert   = load_certificate(args.cert)
    result = verify_identity_certificate(cert)
    if result["valid"]:
        ok(result["reason"])
        identity = result["identity"]
        info(f"Name  : {identity['name']}")
        info(f"Email : {identity['email']}")
        info(f"Role  : {identity['role']}")
    else:
        fail(result["reason"])
        sys.exit(1)


def cmd_demo(args: argparse.Namespace) -> None:
    """Full end-to-end demonstration."""
    import tempfile, os

    head("ECC Authentication System — End-to-End Demo")
    sep()

    # ── 1. Key generation ────────────────────────────────────────────────
    info("Step 1: Generating ECC P-256 key pair …")
    priv, pub = generate_ecc_keypair()
    ok("Key pair generated.")

    # ── 2. Sign a text document ──────────────────────────────────────────
    info("\nStep 2: Signing a document …")
    doc_content = "This is a legally binding contract. Both parties agree to the terms."
    envelope    = sign_document(priv, doc_content, signer_id="demo@eccauth.io")
    ok("Document signed.")
    info(f"  Hash      : {envelope['document_hash'][:32]}…")
    info(f"  Signature : {envelope['signature'][:40]}…")
    info(f"  Signer    : {envelope['signer_id']}")
    info(f"  Timestamp : {envelope['timestamp']}")

    # ── 3. Verify original document ──────────────────────────────────────
    info("\nStep 3: Verifying the original document …")
    result = verify_document(pub, doc_content, envelope)
    if result["valid"]:
        ok(result["reason"])
    else:
        fail(result["reason"])

    # ── 4. Tamper with document ──────────────────────────────────────────
    info("\nStep 4: Tampering with the document content …")
    tampered = doc_content + " TAMPERED CLAUSE ADDED."
    result   = verify_document(pub, tampered, envelope)
    if not result["valid"]:
        ok(f"Tamper DETECTED  → {result['reason']}")
    else:
        fail("BUG: Tamper was not detected!")

    # ── 5. Wrong key ─────────────────────────────────────────────────────
    info("\nStep 5: Verifying with a wrong (different) public key …")
    _, wrong_pub = generate_ecc_keypair()
    result = verify_document(wrong_pub, doc_content, envelope)
    if not result["valid"]:
        ok(f"Wrong key DETECTED → {result['reason']}")
    else:
        fail("BUG: Wrong key not detected!")

    # ── 6. Identity certificate ──────────────────────────────────────────
    info("\nStep 6: Creating and verifying an identity certificate …")
    cert   = create_identity_certificate(priv, pub, "Alice Demo", "alice@demo.io", "Engineer")
    result = verify_identity_certificate(cert)
    if result["valid"]:
        ok(f"Certificate valid for: {result['identity']['name']} <{result['identity']['email']}>")

    sep()
    ok("Demo complete — all checks passed!")


# ──────────────────────────────────────────────────────────────────────────────
# Argument parser
# ──────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ecc_auth",
        description="ECC-Based Authentication System — ECDSA document signing & identity verification",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # keygen
    p = sub.add_parser("keygen", help="Generate an ECC key pair")
    p.add_argument("--name",       default="ecc",  help="Base filename for the key files")
    p.add_argument("--outdir",     default="keys", help="Output directory (default: keys/)")
    p.add_argument("--passphrase", default=None,   help="Optional passphrase to encrypt the private key")

    # sign
    p = sub.add_parser("sign", help="Sign a file")
    p.add_argument("--key",        required=True, help="Path to the private key PEM file")
    p.add_argument("--file",       required=True, help="Path to the file to sign")
    p.add_argument("--id",         default="unknown", help="Signer identity string (email / username)")
    p.add_argument("--passphrase", default=None,  help="Passphrase if the private key is encrypted")

    # verify
    p = sub.add_parser("verify", help="Verify a file's signature")
    p.add_argument("--key",  required=True, help="Path to the public key PEM file")
    p.add_argument("--file", required=True, help="Path to the original file")

    # certify
    p = sub.add_parser("certify", help="Create an identity certificate")
    p.add_argument("--priv",       required=True, help="Private key PEM path")
    p.add_argument("--pub",        required=True, help="Public key PEM path")
    p.add_argument("--name",       required=True, help="Full name")
    p.add_argument("--email",      required=True, help="Email address")
    p.add_argument("--role",       default="DocumentSigner", help="Role label")
    p.add_argument("--out",        default=None,  help="Output certificate JSON path")
    p.add_argument("--passphrase", default=None,  help="Passphrase if private key is encrypted")

    # certcheck
    p = sub.add_parser("certcheck", help="Verify an identity certificate")
    p.add_argument("--cert", required=True, help="Path to the certificate JSON file")

    # demo
    sub.add_parser("demo", help="Run a full end-to-end demonstration")

    return parser


def main() -> None:
    parser  = build_parser()
    args    = parser.parse_args()
    command = args.command

    dispatch = {
        "keygen":    cmd_keygen,
        "sign":      cmd_sign,
        "verify":    cmd_verify,
        "certify":   cmd_certify,
        "certcheck": cmd_certcheck,
        "demo":      cmd_demo,
    }
    dispatch[command](args)


if __name__ == "__main__":
    main()
