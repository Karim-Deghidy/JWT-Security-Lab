#  jwt-security-lab  —  Vulnerable Target Server
#  Author : Karim Deghidy
#
#  Intentionally misconfigured Flask application exposing three classes of
#  JWT vulnerabilities for hands-on exploitation research.
#
#  DO NOT deploy outside an isolated lab environment.
# =============================================================================

from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import jwt
import json
import base64
import datetime

app = Flask(__name__)
CORS(app)

# -----------------------------------------------------------------------------
# VULN-01 — Hardcoded, dictionary-guessable HMAC secret
# Impact   : Full token forgery after offline brute-force
# Reference: OWASP API Security Top 10 — API2:2023 Broken Authentication
# -----------------------------------------------------------------------------
SECRET_KEY = "secret123"

# Simulated credential store (plaintext passwords — intentional for lab scope)
USERS = {
    "karim": {"password": "password1", "role": "user"},
    "admin": {"password": "adminpass", "role": "admin"},
}


# =============================================================================
#  Core Decoder  —  Deliberately Vulnerable
# =============================================================================

def decode_vulnerable(token: str):
    """
    Insecure JWT decoder implementing three distinct vulnerability classes:

    VULN-01  Trusts the 'alg' claim from the token header without whitelisting.
             An attacker controls algorithm selection, enabling none-bypass and
             RS256->HS256 confusion attacks.

    VULN-02  Accepts alg=none — skips signature verification entirely, allowing
             arbitrary payload manipulation with no cryptographic material.

    VULN-03  Validates HS256 tokens with a weak, guessable secret that is
             trivially recovered via offline dictionary attack.
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None, "Malformed token — expected three dot-separated segments"

        # Decode JOSE header — no integrity check at this stage
        header_data = parts[0] + "=" * (-len(parts[0]) % 4)
        header      = json.loads(base64.urlsafe_b64decode(header_data))
        alg         = header.get("alg", "HS256")

        # VULN-02: alg=none accepted — signature segment is ignored
        if alg.lower() == "none":
            payload_data = parts[1] + "=" * (-len(parts[1]) % 4)
            payload      = json.loads(base64.urlsafe_b64decode(payload_data))
            return payload, None

        # VULN-01 + VULN-03: algorithm sourced from untrusted header; weak key
        payload = jwt.decode(token, SECRET_KEY, algorithms=[alg])
        return payload, None

    except jwt.ExpiredSignatureError:
        return None, "Token has expired"
    except jwt.InvalidTokenError as e:
        return None, f"Token validation failed: {e}"
    except Exception as e:
        return None, f"Decoder error: {e}"


# =============================================================================
#  Routes
# =============================================================================

@app.route("/")
@app.route("/ui")
def index():
    return render_template("index.html")


@app.route("/login", methods=["POST"])
def login():
    """
    Authentication endpoint — issues HS256-signed JWT on valid credentials.
    Token encodes username and role claim; no iat claim enforced server-side.
    """
    data     = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    user = USERS.get(username)
    if not user or user["password"] != password:
        return jsonify({"error": "Invalid credentials"}), 401

    payload = {
        "user": username,
        "role": user["role"],
        "exp":  datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1),
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    return jsonify({"token": token, "message": f"Authenticated as {username}"})


@app.route("/dashboard")
def dashboard():
    """Low-privilege endpoint — accessible by any authenticated user."""
    token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not token:
        return jsonify({"error": "Authorization header missing"}), 401

    payload, err = decode_vulnerable(token)
    if err:
        return jsonify({"error": err}), 401

    return jsonify({
        "message": f"Dashboard access granted — {payload.get('user')}",
        "role"   : payload.get("role"),
        "data"   : "User-scoped records.",
    })


@app.route("/admin")
def admin():
    """
    Privileged endpoint — restricted to role=admin.
    Primary exploitation target for all three attack vectors.
    """
    token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not token:
        return jsonify({"error": "Authorization header missing"}), 401

    payload, err = decode_vulnerable(token)
    if err:
        return jsonify({"error": err}), 401

    if payload.get("role") != "admin":
        return jsonify({"error": "Insufficient privileges — admin role required"}), 403

    return jsonify({
        "message"    : "Admin panel — unrestricted access",
        "secret_data": "User PII, session keys, internal service credentials",
        "users"      : list(USERS.keys()),
    })


# =============================================================================
#  Entry Point
# =============================================================================

if __name__ == "__main__":
    banner = "=" * 60
    print(f"\n{banner}")
    print("  jwt-security-lab  |  Vulnerable Server  |  Karim Deghidy")
    print(f"  Target : http://127.0.0.1:5000")
    print(f"  Mode   : VULNERABLE — all three attack surfaces active")
    print(f"  Scope  : Isolated lab use only")
    print(f"{banner}\n")
    app.run(debug=True, port=5000)