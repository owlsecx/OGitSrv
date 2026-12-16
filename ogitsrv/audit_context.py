from __future__ import annotations

from typing import Any, Dict, List

from .finding_model import RULES

# ═══════════════════════════════════════════════════════════════
# AUDIT CONTEXT
# ═══════════════════════════════════════════════════════════════


class Audit:
    """Collects findings for one or more files."""

    def __init__(self) -> None:
        self.findings: List[Dict[str, Any]] = []
        self.files: List[Dict[str, Any]] = []
        self._seen: set = set()

    def add(self, rid: str, path: str, line: int, evidence: str, detail: str = "") -> None:
        r = RULES[rid]
        key = (rid, path, line, evidence)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append({
            "rule": rid, "severity": r.severity, "platform": r.platform,
            "category": r.category, "title": r.title, "file": path,
            "line": max(0, int(line or 0)), "evidence": evidence, "detail": detail,
            "cwe": r.cwe, "attack": r.attack, "remediation": r.remediation,
        })
