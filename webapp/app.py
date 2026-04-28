"""
app.py
======
Flask Web Application for the ECC Authentication System

Routes:
  GET  /                  → Dashboard / home page
  POST /api/keygen        → Generate and return a key pair
  POST /api/sign          → Sign a text document
  POST /api/verify        → Verify a document + signature envelope
  POST /api/certify       → Create an identity certificate
  POST /api/certcheck     → Verify an identity certificate
  POST /api/sign-file     → Upload and sign a file
  POST /api/verify-file   → Upload a file + sig JSON and verify
"""

import base64
import json
import sys
from pathlib import Path

from flask import Flask, jsonify, render_template, request

# Allow imports from project root.
# __file__ = .../ecc_auth_system/webapp/app.py
# .parent.parent -> .../ecc_auth_system/   <-- contains core/
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from core.key_manager import (
    generate_ecc_keypair,
    private_key_to_pem,
    public_key_to_pem,
    load_private_key_from_pem,
    load_public_key_from_pem,
)
from core.signer import sign_document, verify_document
from core.identity import create_identity_certificate, verify_identity_certificate

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB max upload


# ──────────────────────────────────────────────────────────────────────────────
# Pages
# ──────────────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


# ──────────────────────────────────────────────────────────────────────────────
# API endpoints
# ──────────────────────────────────────────────────────────────────────────────

@app.route("/api/keygen", methods=["POST"])
def api_keygen():
    """Generate a new ECC P-256 key pair."""
    try:
        priv, pub = generate_ecc_keypair()
        return jsonify({
            "success": True,
            "private_key_pem": private_key_to_pem(priv).decode("ascii"),
            "public_key_pem":  public_key_to_pem(pub).decode("ascii"),
            "curve":    "NIST P-256 (secp256r1)",
            "key_size": "256 bits (equivalent to ~3072-bit RSA)",
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/sign", methods=["POST"])
def api_sign():
    """Sign a text document.

    JSON body:
      {
        "private_key_pem": "-----BEGIN PRIVATE KEY-----\n...",
        "document":        "Text to sign",
        "signer_id":       "alice@example.com"   (optional)
      }
    """
    data = request.get_json(force=True)
    try:
        priv_pem  = data["private_key_pem"].encode("ascii")
        document  = data["document"]
        signer_id = data.get("signer_id", "anonymous")

        priv     = load_private_key_from_pem(priv_pem)
        envelope = sign_document(priv, document, signer_id=signer_id)

        return jsonify({"success": True, "envelope": envelope})
    except KeyError as e:
        return jsonify({"success": False, "error": f"Missing field: {e}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/verify", methods=["POST"])
def api_verify():
    """Verify a document signature.

    JSON body:
      {
        "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...",
        "document":       "Original text",
        "envelope":       { ...signature envelope dict... }
      }
    """
    data = request.get_json(force=True)
    try:
        pub_pem  = data["public_key_pem"].encode("ascii")
        document = data["document"]
        envelope = data["envelope"]

        pub    = load_public_key_from_pem(pub_pem)
        result = verify_document(pub, document, envelope)

        return jsonify({"success": True, "result": result})
    except KeyError as e:
        return jsonify({"success": False, "error": f"Missing field: {e}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/certify", methods=["POST"])
def api_certify():
    """Create a self-signed identity certificate.

    JSON body:
      {
        "private_key_pem": "...",
        "public_key_pem":  "...",
        "name":  "Alice",
        "email": "alice@example.com",
        "role":  "Engineer"   (optional)
      }
    """
    data = request.get_json(force=True)
    try:
        priv = load_private_key_from_pem(data["private_key_pem"].encode("ascii"))
        pub  = load_public_key_from_pem(data["public_key_pem"].encode("ascii"))
        cert = create_identity_certificate(
            priv, pub,
            name=data["name"],
            email=data["email"],
            role=data.get("role", "DocumentSigner"),
        )
        return jsonify({"success": True, "certificate": cert})
    except KeyError as e:
        return jsonify({"success": False, "error": f"Missing field: {e}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/certcheck", methods=["POST"])
def api_certcheck():
    """Verify an identity certificate.

    JSON body: { "certificate": { ...cert dict... } }
    """
    data = request.get_json(force=True)
    try:
        cert   = data["certificate"]
        result = verify_identity_certificate(cert)
        return jsonify({"success": True, "result": result})
    except KeyError as e:
        return jsonify({"success": False, "error": f"Missing field: {e}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/sign-file", methods=["POST"])
def api_sign_file():
    """Sign an uploaded file.

    Multipart form:
      private_key_pem (text field)
      signer_id       (text field, optional)
      file            (file upload)
    """
    try:
        priv_pem  = request.form["private_key_pem"].encode("ascii")
        signer_id = request.form.get("signer_id", "anonymous")
        upload    = request.files["file"]

        file_bytes = upload.read()
        priv       = load_private_key_from_pem(priv_pem)
        envelope   = sign_document(priv, file_bytes, signer_id=signer_id)

        return jsonify({
            "success":   True,
            "filename":  upload.filename,
            "envelope":  envelope,
        })
    except KeyError as e:
        return jsonify({"success": False, "error": f"Missing field: {e}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/verify-file", methods=["POST"])
def api_verify_file():
    """Verify an uploaded file against a signature envelope JSON.

    Multipart form:
      public_key_pem  (text field)
      envelope_json   (text field — JSON string of the envelope)
      file            (file upload)
    """
    try:
        pub_pem       = request.form["public_key_pem"].encode("ascii")
        envelope_json = request.form["envelope_json"]
        upload        = request.files["file"]

        file_bytes = upload.read()
        envelope   = json.loads(envelope_json)
        pub        = load_public_key_from_pem(pub_pem)
        result     = verify_document(pub, file_bytes, envelope)

        return jsonify({"success": True, "result": result})
    except KeyError as e:
        return jsonify({"success": False, "error": f"Missing field: {e}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


if __name__ == "__main__":
    app.run(debug=True, port=5000)
