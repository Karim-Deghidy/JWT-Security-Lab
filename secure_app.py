# =============================================================================
#  jwt-security-lab  —  Hardened Reference Server
#  Author : Karim Deghidy
#
#  Mitigated implementation demonstrating the correct fix for each of the
#  three vulnerability classes present in app.py (VULN-01 through VULN-03).
#
#  Run alongside the vulnerable server for side-by-side comparison:
#      python secure_app.py   →  http://127.0.0.1:5001
# =============================================================================

from flask import Flask, request, jsonify, render_template
import jwt
import secrets
import datetime

app = Flask(__name__)

# -----------------------------------------------------------------------------
# FIX-01 — Cryptographically random 256-bit HMAC secret
# Replaces: hardcoded "secret123" (VULN-03)
# Production note: source from environment variable or secrets manager;
#                  never commit key material to version control.
# -----------------------------------------------------------------------------
SECRET_KEY = secrets.token_hex(32)
print(f"[*] HMAC secret initialised — {SECRET_KEY[:8]}... (truncated for display)")

USERS = {
    "karim": {"password": "password1", "role": "user"},
    "admin": {"password": "adminpass", "role": "admin"},
}


# =============================================================================
#  Core Decoder  —  Hardened
# =============================================================================

def decode_secure(token: str):
    """
    Hardened JWT decoder applying mitigations for all three vulnerability classes:

    FIX-01  Algorithm whitelist enforced server-side — the 'alg' field in the
            token header is ignored entirely; only HS256 is accepted.
            Eliminates: RS256->HS256 confusion (VULN-01).

    FIX-02  'none' algorithm is structurally impossible — it is absent from
            the whitelist and PyJWT will raise InvalidAlgorithmError.
            Eliminates: none-bypass (VULN-02).

    FIX-03  Mandatory claim validation: exp and iat are required and verified.
            Reduces window of opportunity for replayed or stale tokens.

    FIX-04  Strong HMAC secret (see SECRET_KEY above).
            Eliminates: offline brute-force (VULN-03).
    """
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=["HS256"],           # FIX-01 + FIX-02: whitelist only
            options={
                "require"    : ["exp", "iat"],
                "verify_exp" : True,
            },
        )
        return payload, None

    except jwt.ExpiredSignatureError:
        return None, "Token has expired"
    except jwt.InvalidAlgorithmError:
        return None, "Algorithm rejected — potential downgrade attack detected"
    except jwt.MissingRequiredClaimError as e:
        return None, f"Missing required claim: {e}"
    except jwt.InvalidTokenError as e:
        return None, f"Token validation failed: {e}"


# =============================================================================
#  Routes
# =============================================================================

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["POST"])
def login():
    data     = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    user = USERS.get(username)
    if not user or user["password"] != password:
        return jsonify({"error": "Invalid credentials"}), 401

    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "user": username,
        "role": user["role"],
        "iat" : now,
        "exp" : now + datetime.timedelta(hours=1),
    }
    # FIX-01: algorithm explicitly specified server-side, never from request data
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    return jsonify({"token": token, "message": f"Authenticated as {username}"})


@app.route("/dashboard")
def dashboard():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not token:
        return jsonify({"error": "Authorization header missing"}), 401

    payload, err = decode_secure(token)
    if err:
        return jsonify({"error": err}), 401

    return jsonify({
        "message": f"Dashboard access granted — {payload.get('user')}",
        "role"   : payload.get("role"),
        "data"   : "User-scoped records.",
    })


@app.route("/admin")
def admin():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not token:
        return jsonify({"error": "Authorization header missing"}), 401

    payload, err = decode_secure(token)
    if err:
        return jsonify({"error": err}), 401

    if payload.get("role") != "admin":
        return jsonify({"error": "Insufficient privileges — admin role required"}), 403

    return jsonify({
        "message": "Admin panel — access granted (hardened server)",
        "users"  : list(USERS.keys()),
    })


# =============================================================================
#  Entry Point
# =============================================================================

if __name__ == "__main__":
    banner = "=" * 60
    print(f"\n{banner}")
    print("  jwt-security-lab  |  Hardened Server   |  Karim Deghidy")
    print(f"  Target : http://127.0.0.1:5001")
    print(f"  Mode   : SECURE — all mitigations applied")
    print(f"{banner}\n")
    app.run(debug=True, port=5001)