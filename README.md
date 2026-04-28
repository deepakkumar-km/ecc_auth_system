# ECC-Based Authentication System
## ECDSA Document Signing & Identity Verification

A lightweight, production-quality cryptographic authentication module built with
**Python** and **OpenSSL ECC** (via the `cryptography` library).

---

## Architecture Overview

```
ecc_auth_system/
├── core/
│   ├── key_manager.py   # ECC key generation, serialisation, storage
│   ├── signer.py        # ECDSA sign/verify (document & file level)
│   └── identity.py      # Self-signed identity certificates
├── cli/
│   └── cli.py           # Command-line interface
├── webapp/
│   ├── app.py           # Flask REST API + web dashboard
│   └── templates/
│       └── index.html   # Interactive browser UI
├── tests/
│   └── test_ecc_auth.py # Pytest test suite (30+ tests)
├── keys/                # Key storage directory (auto-created)
└── requirements.txt
```

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Run the end-to-end demo

```bash
cd ecc_auth_system
python cli/cli.py demo
```

### 3. Start the web application

```bash
cd ecc_auth_system/webapp
python app.py
# Open http://localhost:5000
```

### 4. Run tests

```bash
cd ecc_auth_system
pytest tests/test_ecc_auth.py -v
```

---

## CLI Reference

```bash
# Generate a key pair
python cli/cli.py keygen --name alice

# Sign a file
python cli/cli.py sign --key keys/alice_private.pem --file contract.pdf --id alice@corp.com

# Verify a file's signature
python cli/cli.py verify --key keys/alice_public.pem --file contract.pdf

# Create an identity certificate
python cli/cli.py certify \
    --priv keys/alice_private.pem \
    --pub  keys/alice_public.pem  \
    --name "Alice Smith"          \
    --email alice@corp.com

# Verify an identity certificate
python cli/cli.py certcheck --cert alice_smith_cert.json
```

---

## API Endpoints (Flask)

| Method | Route               | Description                        |
|--------|---------------------|------------------------------------|
| POST   | `/api/keygen`       | Generate an ECC P-256 key pair     |
| POST   | `/api/sign`         | Sign a text document               |
| POST   | `/api/verify`       | Verify a document + envelope       |
| POST   | `/api/certify`      | Create an identity certificate     |
| POST   | `/api/certcheck`    | Verify an identity certificate     |
| POST   | `/api/sign-file`    | Upload and sign a file             |
| POST   | `/api/verify-file`  | Upload and verify a file           |

---

## How ECDSA Works

### Signing (private key)
1. Hash the document with **SHA-256** → integer `h`
2. Generate random nonce `k` (RFC 6979 deterministic)
3. Compute curve point `(x, y) = k × G`
4. `r = x mod n`
5. `s = k⁻¹ · (h + r·d) mod n`  — `d` = private key scalar
6. Signature = `(r, s)` encoded as DER bytes

### Verification (public key)
1. Hash the same document → `h`
2. `w = s⁻¹ mod n`
3. `u₁ = h·w mod n`, `u₂ = r·w mod n`
4. `(x, y) = u₁·G + u₂·Q`  — `Q` = public key point
5. Valid iff `r ≡ x (mod n)`

---

## ECC vs RSA

| Property         | ECC P-256       | RSA              |
|------------------|-----------------|------------------|
| Security Level   | 128-bit         | 128-bit (3072b)  |
| Key Size         | **256 bits**    | 3072 bits        |
| Signature Size   | ~64 bytes       | ~384 bytes       |
| Key Generation   | Very fast       | Slow             |
| IoT / Mobile     | Excellent       | Poor             |
| Hard Problem     | ECDLP           | Factorisation    |

---

## Security Considerations

- **Nonce reuse** — RFC 6979 deterministic nonces prevent nonce leakage
- **Private key storage** — keys encrypted with AES-256 when passphrase is provided
- **File permissions** — key directory set 700, private key file set 600
- **Hash before signing** — SHA-256 prevents existential forgery
- **Always verify** — never trust a document without verifying the signature

---

## Real-World Applications

- **Digital signatures** — PDF signing, code signing, email (S/MIME)
- **TLS/HTTPS** — ECDSA certificates in TLS 1.3
- **JWT** — ES256 (ECDSA + SHA-256) for authentication tokens
- **Blockchain** — Bitcoin and Ethereum use secp256k1 (a Koblitz variant)
- **SSH** — `ecdsa-sha2-nistp256` host and user keys
- **PKI** — basis of X.509 certificate chains

---

## License

MIT — educational use encouraged.
