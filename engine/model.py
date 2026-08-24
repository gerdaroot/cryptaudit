"""Shared finding model for the crypto auditor."""
from dataclasses import dataclass, field


@dataclass
class Finding:
    engine: str                 # "web" | "binary"
    check: str                  # e.g. "jwt_weak_secret"
    severity: str               # critical|high|medium|low|info
    title: str
    target: str                 # url or file path
    detail: str
    proof: str = ""             # concrete proof-of-exploit (forged token, block match, ...)
    remediation: str = ""
    cwe: str = ""

    def key(self):
        return (self.engine, self.check, self.target)
