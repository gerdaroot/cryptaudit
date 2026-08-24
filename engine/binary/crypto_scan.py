"""Static crypto-weakness scan of an executable (ELF / Mach-O / PE).

Works on the raw image so it is format-agnostic:
  * known crypto constants   — Rijndael/AES S-box, DES S-box signatures
  * weak-algorithm evidence  — MD5 / MD4 / RC4 / DES / ECB references
  * embedded secrets         — PEM private keys, AWS-style keys, high-entropy blobs

This is the reverse-engineering half: instead of running the binary, we read
what its constants and strings reveal about the crypto it ships.
"""
import math
import re
from collections import Counter

from ..model import Finding

# first 16 bytes of the Rijndael (AES) S-box — a strong AES fingerprint
AES_SBOX = bytes([0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
                  0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76])
# DES initial-permutation-adjacent S-box start (one common representation)
DES_SBOX0 = bytes([14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7])

WEAK_ALGO = re.compile(rb"\b(RC4|MD5|MD4|MD2|DES|3DES|RC2|ECB|SHA1|arcfour)\b")
PEM_KEY = re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
AWS_KEY = re.compile(rb"AKIA[0-9A-Z]{16}")
GENERIC_SECRET = re.compile(rb"(?i)(api[_-]?key|secret|passwd|password|token)\s*[=:]\s*[\"']?([A-Za-z0-9/+_\-]{12,})")


def strings(data: bytes, min_len=5):
    return re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = Counter(b); n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def run(path: str):
    findings = []
    with open(path, "rb") as fh:
        data = fh.read()

    # --- crypto constants ---
    if AES_SBOX in data:
        findings.append(Finding(
            engine="binary", check="crypto_present_aes", severity="info",
            title="AES implementation embedded (Rijndael S-box found)", target=path,
            detail="The binary ships an AES S-box; confirm the mode of operation is authenticated.",
            proof=f"S-box at offset 0x{data.find(AES_SBOX):x}",
            remediation="Prefer AES-GCM; avoid ECB and unauthenticated CBC."))
    if DES_SBOX0 in data:
        findings.append(Finding(
            engine="binary", check="weak_cipher_des", severity="high",
            title="DES cipher artifacts embedded", target=path, cwe="CWE-327",
            detail="DES/3DES is cryptographically broken for confidentiality.",
            proof=f"DES S-box at offset 0x{data.find(DES_SBOX0):x}",
            remediation="Replace DES/3DES with AES."))

    # --- embedded secrets ---
    for m in PEM_KEY.finditer(data):
        findings.append(Finding(
            engine="binary", check="embedded_private_key", severity="critical",
            title="Private key embedded in the binary", target=path, cwe="CWE-321",
            detail="A PEM private key is compiled into the executable and can be extracted by anyone.",
            proof=f"'{m.group(0).decode()}' at offset 0x{m.start():x}",
            remediation="Never ship private keys in binaries; load from a secret store / HSM."))
        break
    for m in AWS_KEY.finditer(data):
        findings.append(Finding(
            engine="binary", check="hardcoded_cloud_key", severity="critical",
            title="Hardcoded cloud access key", target=path, cwe="CWE-798",
            detail="An AWS-style access key ID is embedded in the binary.",
            proof=f"{m.group(0).decode()} at offset 0x{m.start():x}",
            remediation="Rotate the key immediately; use role-based/short-lived credentials."))
        break

    # --- weak algorithm references (dedupe by name) ---
    weak = sorted({m.group(1).decode() for m in WEAK_ALGO.finditer(data)})
    # SHA1/AES alone are context-dependent; flag the clearly-broken ones as higher sev
    broken = [w for w in weak if w.upper() in ("RC4", "MD5", "MD4", "MD2", "DES", "RC2", "ARCFOUR", "ECB")]
    if broken:
        findings.append(Finding(
            engine="binary", check="weak_algorithms", severity="high",
            title="References to broken/weak cryptographic algorithms", target=path,
            cwe="CWE-327",
            detail=f"Strings referencing weak primitives: {', '.join(broken)}.",
            proof=f"matched: {broken}",
            remediation="Migrate to modern primitives (AES-GCM, SHA-256+, HKDF, Argon2)."))

    # --- generic hardcoded secrets ---
    seen = set()
    for m in GENERIC_SECRET.finditer(data):
        val = m.group(2)
        if len(val) < 12 or entropy(val) < 3.0:
            continue
        label = m.group(1).decode(errors="replace")
        if label in seen:
            continue
        seen.add(label)
        findings.append(Finding(
            engine="binary", check="hardcoded_secret", severity="medium",
            title=f"Possible hardcoded secret ({label})", target=path, cwe="CWE-798",
            detail="A high-entropy secret-looking value is embedded in the binary.",
            proof=f"{label}=…{val[-6:].decode(errors='replace')} (entropy {entropy(val):.1f})",
            remediation="Move secrets out of the binary into configuration/secret management."))
    return findings
