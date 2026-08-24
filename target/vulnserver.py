#!/usr/bin/env python3
"""
vulnserver — a deliberately crypto-broken web service, used ONLY as a local
audit target and as the test oracle. Never deploy this.

Planted weaknesses (each documented on its route):
  * JWT signed with a weak HMAC secret ("secret")            -> brute + forge
  * a route that reads JWT claims WITHOUT verifying signature -> alg=none / forgery
  * predictable session tokens (sequential, base64)           -> impersonation
  * an AES-ECB encryption oracle                              -> block-pattern leak

Run:  python3 target/vulnserver.py [--port 5002]
"""
import argparse
import base64
import time
import jwt                     # PyJWT
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

app = Flask(__name__)

WEAK_SECRET = "secret"          # <-- guessable HMAC key
AES_KEY = b"YELLOW SUBMARINE"   # 16 bytes, fixed
_counter = {"n": 1000}          # sequential session id source


@app.route("/")
def index():
    return ("<h1>vulnserver</h1><ul>"
            "<li>POST /login {user,pass} -> JWT (HS256, weak secret)</li>"
            "<li>GET /account  (Authorization: Bearer JWT; verifies signature)</li>"
            "<li>GET /profile  (Authorization: Bearer JWT; does NOT verify signature)</li>"
            "<li>GET /session  -> predictable session token</li>"
            "<li>POST /encrypt {data} -> AES-ECB(hex)</li>"
            "</ul>")


# ---- JWT issuance with a weak HMAC secret ------------------------------
@app.route("/login", methods=["POST"])
def login():
    user = (request.get_json(silent=True) or request.form).get("user", "guest")
    token = jwt.encode({"sub": user, "role": "user", "iat": int(time.time())},
                       WEAK_SECRET, algorithm="HS256")
    return jsonify(token=token)


# ---- properly verifies the signature (but the secret is weak) ---------
@app.route("/account")
def account():
    tok = _bearer()
    try:
        claims = jwt.decode(tok, WEAK_SECRET, algorithms=["HS256"])
    except Exception as e:
        return jsonify(error=str(e)), 401
    if claims.get("role") == "admin":
        return jsonify(msg="ADMIN AREA", secret_data="flag{crypto_admin}")
    return jsonify(msg=f"hello {claims.get('sub')}", role=claims.get("role"))


# ---- VULN: trusts claims without verifying the signature --------------
@app.route("/profile")
def profile():
    tok = _bearer()
    try:
        claims = jwt.decode(tok, options={"verify_signature": False})  # <-- no verification
    except Exception as e:
        return jsonify(error=str(e)), 400
    if claims.get("role") == "admin":
        return jsonify(msg="ADMIN PROFILE", secret_data="flag{unverified_admin}")
    return jsonify(msg=f"profile of {claims.get('sub')}")


# ---- VULN: predictable, sequential session tokens ---------------------
@app.route("/session")
def session():
    _counter["n"] += 1
    raw = f"user:{_counter['n']}".encode()
    return jsonify(token=base64.b64encode(raw).decode())


# ---- VULN: AES-ECB oracle (identical plaintext blocks leak) -----------
@app.route("/encrypt", methods=["POST"])
def encrypt():
    data = (request.get_json(silent=True) or request.form).get("data", "")
    pt = data.encode()
    pt += b"\x00" * ((16 - len(pt) % 16) % 16)           # zero-pad to block size
    enc = Cipher(algorithms.AES(AES_KEY), modes.ECB()).encryptor()
    ct = enc.update(pt) + enc.finalize()
    return jsonify(ciphertext=ct.hex())


def _bearer():
    h = request.headers.get("Authorization", "")
    return h[7:] if h.startswith("Bearer ") else h


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5002)
    args = ap.parse_args()
    app.run(port=args.port, threaded=True)
