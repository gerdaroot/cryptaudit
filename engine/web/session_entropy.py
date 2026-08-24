"""Session-token predictability: collect several tokens and decide whether an
attacker could guess or forge another. Two signals:
  * structural — tokens base64-decode to a sequential/low-variance value
  * statistical — low Shannon entropy per byte
Predictable session tokens let an attacker ride other users' sessions."""
import base64
import math
from collections import Counter

from ..model import Finding


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _try_b64(tok: str):
    try:
        return base64.b64decode(tok + "=" * (-len(tok) % 4))
    except Exception:
        return None


def _sequential(decoded_values):
    """True if the decoded tokens contain a monotonically increasing integer."""
    nums = []
    for d in decoded_values:
        digits = "".join(ch for ch in d.decode(errors="ignore") if ch.isdigit())
        if digits:
            nums.append(int(digits))
    if len(nums) >= 3:
        diffs = [b - a for a, b in zip(nums, nums[1:])]
        if all(x == diffs[0] for x in diffs) and diffs[0] != 0:
            return True, nums, diffs[0]
    return False, nums, None


def run(tokens, target=""):
    findings = []
    if len(tokens) < 3:
        return findings

    decoded = [d for d in (_try_b64(t) for t in tokens) if d is not None]
    # structural: sequential counter inside the token
    if len(decoded) >= 3:
        seq, nums, step = _sequential(decoded)
        if seq:
            findings.append(Finding(
                engine="web", check="session_sequential", severity="high",
                title="Predictable (sequential) session tokens", target=target,
                cwe="CWE-330",
                detail=f"Decoded tokens contain a counter incrementing by {step}: {nums}. "
                       "An attacker can compute other users' tokens.",
                proof=f"samples decode to {[d.decode(errors='ignore') for d in decoded]}",
                remediation="Use >=128 bits from a CSPRNG (secrets.token_urlsafe); never encode a counter."))
            return findings

    # statistical: low entropy of the raw token bytes
    ent = sum(shannon_entropy(t.encode()) for t in tokens) / len(tokens)
    if ent < 3.5:      # random tokens over base64 alphabet sit well above this
        findings.append(Finding(
            engine="web", check="session_low_entropy", severity="medium",
            title="Low-entropy session tokens", target=target, cwe="CWE-331",
            detail=f"Mean per-byte Shannon entropy {ent:.2f} bits is low; tokens may be guessable.",
            proof=f"sample tokens: {tokens[:3]}",
            remediation="Generate tokens from a CSPRNG with >=128 bits of entropy."))
    return findings
