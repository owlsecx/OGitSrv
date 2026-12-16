from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import os
import time

from .identity_constants import __edition__, __version__
from .audit_context import Audit
from .checks_file_perms import _CHECKERS, check_permissions
from .config import CONFIG
from .finding_model import SEVERITIES, _SEV_RANK, sev_at_least
from .parsers import TYPE_ALIASES, _PARSERS, detect_kind, discover_files
from .scoring import compute_score

# ═══════════════════════════════════════════════════════════════
# AUDIT DRIVER
# ═══════════════════════════════════════════════════════════════


def audit_text(a: Audit, path: str, text: str, kind: Optional[str] = None,
               perms: bool = False) -> Optional[str]:
    """Audit one config text. Returns the kind used (or None if unclassified)."""
    k = TYPE_ALIASES.get((kind or "").lower()) if kind else detect_kind(path, text)
    rec: Dict[str, Any] = {"path": path, "kind": k or "unknown", "lines": text.count("\n") + 1}
    if perms and CONFIG.get("check_perms", True) and os.path.exists(path):
        rec.update(check_permissions(a, path, text, k))
    if not k:
        name = os.path.basename(path).lower()
        if name not in ("gitlab-secrets.json", "secret_key", "internal_token", "jwt_secret",
                        "lfs_jwt_secret"):
            a.add("GEN-005", path, 0, "unrecognised format")
        a.files.append(rec)
        return None
    pc = _PARSERS[k](path, text)
    rec["keys"] = len(pc.values)
    if pc.errors:
        rec["parse_errors"] = pc.errors[:10]
    _CHECKERS[k](a, pc)
    a.files.append(rec)
    return k

def audit_paths(targets: List[str], kind: Optional[str] = None) -> Dict[str, Any]:
    a = Audit()
    t0 = time.time()
    missing: List[str] = []
    for t in targets:
        files = discover_files(t)
        if not files:
            missing.append(t)
            continue
        for f in files:
            try:
                with open(f, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read(4 * 1024 * 1024)
            except OSError as e:
                missing.append(f"{f} ({e.strerror})")
                continue
            audit_text(a, f, text, kind, perms=True)
    return build_report(a, targets, missing, time.time() - t0)

def build_report(a: Audit, targets: List[str], missing: List[str], elapsed: float) -> Dict[str, Any]:
    floor = CONFIG.get("min_severity", "info")
    fs = [f for f in a.findings if sev_at_least(f["severity"], floor)]
    fs.sort(key=lambda f: (-_SEV_RANK[f["severity"]], f["file"], f["line"], f["rule"]))
    score, grade = compute_score(fs)
    counts = {s: sum(1 for f in fs if f["severity"] == s) for s in SEVERITIES}
    return {
        "tool": "OGitSrv", "version": __version__, "edition": __edition__,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": os.uname().nodename if hasattr(os, "uname") else "",
        "targets": targets, "missing": missing, "files": a.files,
        "findings": fs, "counts": counts, "score": score, "grade": grade,
        "elapsed": round(elapsed, 3),
    }
