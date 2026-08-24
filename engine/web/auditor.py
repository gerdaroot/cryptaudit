"""Drive the web crypto checks against a live target described by a small
profile (so the auditor is not hard-wired to one app). The profile says how to
obtain a token, which endpoint proves privilege, where session tokens come
from, and which endpoint is an encryption oracle."""
import requests

from . import jwt_attack, session_entropy, ecb


class WebAuditor:
    def __init__(self, profile: dict, timeout: float = 8.0):
        self.p = profile
        self.base = profile["base_url"].rstrip("/")
        self.s = requests.Session()
        self.timeout = timeout

    def _url(self, path):
        return self.base + path

    def run(self):
        findings = []
        findings += self._jwt()
        findings += self._session()
        findings += self._ecb()
        for f in findings:
            if not f.target:
                f.target = self.base
        return findings

    # --- JWT ---
    def _jwt(self):
        cfg = self.p.get("jwt")
        if not cfg:
            return []
        lg = cfg["login"]
        r = self.s.request(lg.get("method", "POST"), self._url(lg["path"]),
                           json=lg.get("json"), timeout=self.timeout)
        token = r.json().get(lg.get("token_field", "token"))
        if not token:
            return []
        prot = cfg["protected"]
        signal = prot["admin_signal"]

        def verify_admin(forged):
            rr = self.s.get(self._url(prot["path"]),
                            headers={"Authorization": f"Bearer {forged}"}, timeout=self.timeout)
            return rr.status_code == 200 and signal in rr.text

        out = jwt_attack.run(token, verify_admin)
        for f in out:
            f.target = self._url(prot["path"])
        return out

    # --- session tokens ---
    def _session(self):
        cfg = self.p.get("session")
        if not cfg:
            return []
        n = cfg.get("samples", 6)
        toks = []
        for _ in range(n):
            r = self.s.get(self._url(cfg["path"]), timeout=self.timeout)
            t = r.json().get(cfg.get("token_field", "token"))
            if t:
                toks.append(t)
        return session_entropy.run(toks, target=self._url(cfg["path"]))

    # --- ECB oracle ---
    def _ecb(self):
        cfg = self.p.get("ecb")
        if not cfg:
            return []

        def oracle(pt):
            r = self.s.request(cfg.get("method", "POST"), self._url(cfg["path"]),
                               json={cfg.get("data_field", "data"): pt}, timeout=self.timeout)
            hexct = r.json().get(cfg.get("ct_field", "ciphertext"))
            return bytes.fromhex(hexct) if hexct else None

        return ecb.run(oracle, target=self._url(cfg["path"]))
