from __future__ import annotations

from typing import Any, Optional
import re

# ═══════════════════════════════════════════════════════════════
# VALUE HELPERS
# ═══════════════════════════════════════════════════════════════


_TRUE = {"true", "1", "yes", "on", "enabled", "enable"}
_FALSE = {"false", "0", "no", "off", "disabled", "disable", "nil", "none"}

def truthy(v: Any) -> bool:
    return str(v).strip().strip("'\"").lower() in _TRUE

def falsy(v: Any) -> bool:
    return str(v).strip().strip("'\"").lower() in _FALSE

def to_int(v: Any, default: int = -1) -> int:
    m = re.search(r"-?\d+", str(v or ""))
    return int(m.group(0)) if m else default

_LOOPBACK_RE = re.compile(r"^(127\.\d+\.\d+\.\d+|localhost|::1|\[::1\]|unix|/)", re.I)
_PRIVATE_RE = re.compile(
    r"\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|"
    r"127\.\d+\.\d+\.\d+|169\.254\.\d+\.\d+|fc00:|fd[0-9a-f]{2}:|::1)", re.I)

def is_loopback(addr: str) -> bool:
    a = (addr or "").strip().strip("'\"")
    return bool(_LOOPBACK_RE.match(a))

def is_any_addr(addr: str) -> bool:
    a = (addr or "").strip().strip("'\"").lower()
    return a in ("", "0.0.0.0", "*", "::", "[::]", "0.0.0.0/0", "::/0") or \
        a.startswith(("0.0.0.0:", "*:", ":::", "[::]:")) or bool(re.fullmatch(r":\d+", a))

_DURATION_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(ns|us|ms|s|m|h|d)?", re.I)

def duration_seconds(v: str) -> Optional[float]:
    """Parse Go-style durations (10m, 8h, 1h30m) into seconds."""
    total = 0.0
    found = False
    mult = {"ns": 1e-9, "us": 1e-6, "ms": 1e-3, "s": 1, "m": 60, "h": 3600, "d": 86400}
    for num, unit in _DURATION_RE.findall(str(v or "")):
        found = True
        total += float(num) * mult.get((unit or "s").lower(), 1)
    return total if found else None
