#!/bin/bash
# cryptaudit self-test: binary engine, web engine (incl. alg=none proof),
# and the service. Exits non-zero on any failure.
set -u
cd "$(dirname "$0")/.."
PORT=5077
fail=0

# build samples
cc -O0 -o samples/crypto_bad samples/crypto_bad.c
printf 'int main(){return 0;}' > /tmp/clean.c && cc -O0 -o /tmp/clean /tmp/clean.c

# start the vulnerable target
python3 target/vulnserver.py --port $PORT >/tmp/cryptaudit_target.log 2>&1 &
APP=$!
trap "kill $APP 2>/dev/null" EXIT
sleep 2

python3 - "$PORT" <<'PY'
import sys, json, requests
from engine.binary import crypto_scan
from engine.web import jwt_attack
from engine.web.auditor import WebAuditor
from report.report import to_dict
from fastapi.testclient import TestClient
from service.app import app

port = sys.argv[1]
base = f"http://127.0.0.1:{port}"
fail = 0
def check(c, m):
    global fail
    print(("  ok  - " if c else "  FAIL- ") + m)
    if not c: fail = 1

# [1] binary engine: planted weaknesses found, clean binary is clean
bad = {f.check for f in crypto_scan.run("samples/crypto_bad")}
for need in ["embedded_private_key", "hardcoded_cloud_key", "weak_cipher_des", "weak_algorithms"]:
    check(need in bad, f"binary: detected {need}")
clean = crypto_scan.run("/tmp/clean")
check(all(f.severity != "critical" for f in clean), "binary: clean binary has no critical findings")

# [2] web engine via profile
prof = json.load(open("data/vulnserver_profile.json"))
web = {f.check for f in WebAuditor(prof).run()}
for need in ["jwt_weak_secret", "session_sequential", "ecb_mode"]:
    check(need in web, f"web: detected {need}")

# [3] alg=none is *proved* against a no-verify endpoint
tok = requests.post(base + "/login", json={"user": "x"}).json()["token"]
def verify_profile(forged):
    r = requests.get(base + "/profile", headers={"Authorization": f"Bearer {forged}"})
    return r.status_code == 200 and "flag{" in r.text
checks = {f.check for f in jwt_attack.run(tok, verify_profile)}
check("jwt_alg_none" in checks, "web: alg=none forgery proved on /profile")

# [4] alg=none must NOT fire against the signature-verifying endpoint
def verify_account(forged):
    r = requests.get(base + "/account", headers={"Authorization": f"Bearer {forged}"})
    return r.status_code == 200 and "flag{" in r.text
checks2 = {f.check for f in jwt_attack.run(tok, verify_account)}
check("jwt_alg_none" not in checks2, "web: no alg=none false-positive on verifying endpoint")

# [5] service endpoints
c = TestClient(app)
with open("samples/crypto_bad", "rb") as fh:
    d = c.post("/scan/binary", files={"file": ("crypto_bad", fh, "application/octet-stream")}).json()
check(d["verdict"] == "CRITICAL", "service: /scan/binary verdict CRITICAL")
d = c.post("/scan/web", json=prof).json()
check(d["risk_score"] >= 60, f"service: /scan/web risk_score high ({d['risk_score']})")

sys.exit(fail)
PY
[ $? -eq 0 ] || fail=1

echo
if [ "$fail" -eq 0 ]; then echo "ALL TESTS PASSED"; else echo "SOME TESTS FAILED"; fi
exit $fail
