# jwt-security-lab

> A self-contained penetration testing environment for hands-on exploitation and remediation of three high-severity JWT vulnerability classes.  
> **Author:** Karim Deghidy — Cybersecurity Engineer / Web Penetration Tester

---

## Overview

JSON Web Tokens underpin authentication in the vast majority of modern REST APIs and single-page applications.  Subtle implementation flaws in JWT handling are a recurring finding across penetration tests and bug bounty programs — frequently leading to complete authentication bypass and horizontal or vertical privilege escalation.

This lab reproduces a realistic vulnerable Flask API alongside a hardened reference implementation.  Each vulnerability class is isolated, exploitable with the included scripts, and paired with a documented, production-grade mitigation.

---

## Vulnerability Coverage

| ID | Class | Severity | OWASP Mapping | Impact |
|----|-------|----------|---------------|--------|
| VULN-01 | Algorithm Confusion (RS256 → HS256) | 🔴 Critical | API2:2023 Broken Authentication | Forge trusted tokens using the server's public key |
| VULN-02 | None Algorithm Bypass | 🔴 Critical | API2:2023 Broken Authentication | Eliminate signature verification with no key material |
| VULN-03 | Weak HMAC Secret / Offline Brute-Force | 🔴 Critical | API2:2023 Broken Authentication | Recover signing key offline; mint arbitrary tokens |

---

## Architecture

```
jwt-security-lab/
├── app.py                  # Vulnerable target server   →  :5000
├── secure_app.py           # Hardened reference server  →  :5001
├── requirements.txt
├── attacks/
│   ├── none_bypass.py      # VULN-02 — None algorithm exploit
│   ├── brute_force.py      # VULN-03 — Offline HMAC brute-force
│   └── alg_confusion.py    # VULN-01 — RS256→HS256 key confusion
└── templates/
    └── index.html          # Interactive browser-based UI
```

The vulnerable and hardened servers expose identical endpoint surfaces (`/login`, `/dashboard`, `/admin`) so behaviour can be compared directly at each privilege boundary.

---

## Setup

```bash
git clone https://github.com/KarimDeghidy/jwt-security-lab.git
cd jwt-security-lab
pip install -r requirements.txt
```

---

## Running the Lab

### 1 — Start the vulnerable target

```bash
python app.py
# Listening on http://127.0.0.1:5000
```

### 2 — Open the browser UI

Navigate to `http://127.0.0.1:5000`

Login as `karim / password1` (user) or `admin / adminpass` (admin), then use the attack panel to trigger each exploit interactively.

### 3 — Run the exploit scripts

Open a second terminal while `app.py` is running.

---

## Exploit Walkthroughs

### VULN-02 — None Algorithm Bypass

```bash
python attacks/none_bypass.py
```

**Mechanism:** The vulnerable decoder reads the `alg` field from the JOSE header — an attacker-controlled region of the token — before performing any integrity check.  By setting `alg=none` and truncating the signature segment to an empty string, the decoder skips verification entirely.  Any payload, including `role=admin`, is accepted.

**Observable output:** HTTP 200 from `/admin` using an unsigned, forged token.

---

### VULN-03 — Weak Secret Offline Brute-Force

```bash
python attacks/brute_force.py
```

**Mechanism:** HS256 is a symmetric scheme; the same secret signs and verifies tokens.  An intercepted token can be subjected to offline dictionary attack with no server interaction — each candidate is tested by re-computing the HMAC and comparing it to the token's signature segment.  Once recovered, the secret grants full signing authority: any user, any role, any expiry can be asserted.

**Observable output:** Secret `secret123` recovered in milliseconds; forged `role=admin` token accepted by `/admin`.

---

### VULN-01 — Algorithm Confusion (RS256 → HS256)

```bash
python attacks/alg_confusion.py
```

**Mechanism:** RSA-based JWT schemes use asymmetric keys — the private key signs, the public key verifies.  A vulnerable decoder that trusts the token header's `alg` field can be manipulated into switching to symmetric (HS256) verification.  Because the public key is freely available, an attacker signs a forged token using it as the HMAC secret.  The vulnerable decoder — now operating in HS256 mode — verifies the signature against the same public key bytes and accepts the token.

This script is fully self-contained and does not require a running server; it simulates the vulnerable decoder internally to demonstrate the acceptance condition.

**Observable output:** Forged `role=admin` token accepted by the vulnerable decoder; identical token rejected by the hardened decoder.

---

## Mitigations (Hardened Server)

Run the reference implementation for comparison:

```bash
python secure_app.py
# Listening on http://127.0.0.1:5001
```

| Vulnerability | Root Cause | Fix Applied |
|---------------|-----------|-------------|
| VULN-01 — Algorithm confusion | `alg` sourced from token header | Server-side algorithm whitelist: `algorithms=["HS256"]` |
| VULN-02 — None bypass | `alg=none` not excluded | Whitelist eliminates `none` structurally — no explicit check needed |
| VULN-03 — Weak secret | Dictionary-guessable HMAC key | `secrets.token_hex(32)` — 256-bit CSPRNG output, never hardcoded |

Additional hardening applied in `secure_app.py`:
- Required claims enforced (`exp`, `iat`)
- `InvalidAlgorithmError` caught and logged for anomaly detection
- Secret key sourced at runtime — not committed to source control

---

## Learning Objectives

- Understand JOSE header processing and how algorithm selection becomes an attack surface
- Reconstruct and execute each exploit variant against a live target
- Read and reason about vulnerable vs. hardened decoder implementations side-by-side
- Map findings to OWASP API Security Top 10 and relevant CWEs
- Apply and verify each mitigation using the hardened reference server

---

## Stack

`Python 3.10+` · `Flask` · `PyJWT` · `cryptography` · `flask-cors` · `requests`

---

## Disclaimer

This project is built for **authorised security research and educational use only**.  
Execute these exploits exclusively against systems you own or have explicit written permission to test.  
The author assumes no liability for misuse.

---

## Author

**Karim Deghidy** — Cybersecurity Engineer  
Web Penetration Tester (WPT) — HTB Academy · CCNA — DEPI  
[LinkedIn](https://www.linkedin.com/in/karim-deghidy-b80b21252) · [Hack The Box](https://app.hackthebox.com)