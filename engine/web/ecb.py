"""ECB-mode detection via a chosen-plaintext oracle. If the app encrypts our
input with a block cipher in ECB mode, identical plaintext blocks produce
identical ciphertext blocks — a distinguishing leak that also enables
cut-and-paste attacks.

`oracle(plaintext: str) -> bytes|None` must return the ciphertext for our input.
"""
from ..model import Finding

BLOCK = 16


def repeated_blocks(ct: bytes, block=BLOCK):
    seen, dupes = set(), 0
    for i in range(0, len(ct) - block + 1, block):
        b = ct[i:i + block]
        if b in seen:
            dupes += 1
        seen.add(b)
    return dupes


def run(oracle, target=""):
    # feed many identical blocks so ECB necessarily repeats in the ciphertext
    probe = "A" * (BLOCK * 4)
    ct = oracle(probe)
    if not ct:
        return []
    dupes = repeated_blocks(ct)
    if dupes >= 1:
        blocks = [ct[i:i + BLOCK].hex() for i in range(0, min(len(ct), BLOCK * 4), BLOCK)]
        return [Finding(
            engine="web", check="ecb_mode", severity="high",
            title="Block cipher used in ECB mode", target=target, cwe="CWE-327",
            detail=f"Encrypting {len(probe)} identical bytes produced {dupes} repeated "
                   "ciphertext block(s): the cipher leaks plaintext structure (ECB).",
            proof=f"ciphertext blocks: {blocks}",
            remediation="Use an authenticated mode (AES-GCM) or CBC with a random IV; never ECB.")]
    return []
