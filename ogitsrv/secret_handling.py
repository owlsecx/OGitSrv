from __future__ import annotations

from collections import Counter
from typing import Any, Optional
import math
import re

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# SECRET HANDLING — MASKING & STRENGTH
# ═══════════════════════════════════════════════════════════════


_SECRET_KEY_RE = re.compile(
    r"(passw(or)?d|passwd|secret|token|key_base|api_key|private_key|jwt|credential|"
    r"access_key|auth_key|bind_password)", re.I)

_KNOWN_WEAK_SECRETS = {
    "", "changeme", "change_me", "changeit", "secret", "password", "passw0rd", "admin",
    "gitea", "forgejo", "gitlab", "root", "test", "default", "example", "12345678",
    "123456789", "qwerty", "letmein", "token", "insecure", "xxxxxxxx", "secretkey",
    "!#@fdewrewr&*(",                     # historical Gitea default SECRET_KEY
    "your_secret_key", "your-secret-key", "replace_me", "replaceme", "todo",
}

def mask_secret(value: str) -> str:
    """Mask a secret value: keep at most 2 leading / 2 trailing characters."""
    v = str(value or "")
    if not v:
        return "<empty>"
    if len(v) <= 6:
        return "*" * len(v)
    stars = "*" * min(12, max(4, len(v) - 4))
    return f"{v[:2]}{stars}{v[-2:]} (len={len(v)})"

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    cnt = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in cnt.values())

def secret_weakness(value: str, min_len: Optional[int] = None) -> Optional[str]:
    """Return a short reason string if a secret looks weak, else None."""
    if min_len is None:
        min_len = int(CONFIG.get("min_secret_length", 32))
    v = (value or "").strip()
    if v.lower() in _KNOWN_WEAK_SECRETS:
        return "empty or well-known default value"
    if v.startswith(("{{", "${", "<%", "$(")) or v.upper().startswith("ENV:"):
        return None                            # templated / injected — cannot judge
    if len(v) < min_len:
        return f"too short ({len(v)} < {min_len} chars)"
    if len(set(v)) <= 3:
        return "very low character diversity"
    ent = shannon_entropy(v)
    if ent < 3.0:
        return f"low entropy ({ent:.2f} bits/char)"
    if re.fullmatch(r"(.{1,4})\1{3,}", v):
        return "repeating pattern"
    return None

def is_secret_key(key: str) -> bool:
    return bool(_SECRET_KEY_RE.search(key or ""))

def safe_value(key: str, value: Any) -> str:
    """Render a config value for evidence, masking anything secret-like."""
    s = str(value)
    if is_secret_key(key):
        return mask_secret(s)
    if len(s) > 120:
        s = s[:117] + "..."
    return s
