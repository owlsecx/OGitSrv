from __future__ import annotations

from .audit_context import Audit
from .parsers import ParsedConfig

# ═══════════════════════════════════════════════════════════════
# CHECKS — CGIT
# ═══════════════════════════════════════════════════════════════


def check_cgit(a: Audit, pc: ParsedConfig) -> None:
    p = pc.path
    for k in ("clone-url", "clone-prefix"):
        v = pc.get(k)
        if v:
            insecure = [u for u in v.split() if u.lower().startswith(("http://", "git://"))]
            if insecure:
                a.add("CGT-001", p, pc.line(k), f"{k}={' '.join(insecure)}")
    for b in pc.blocks:
        if b["key"] == "repo.clone-url" and b["value"].lower().startswith(("http://", "git://")):
            a.add("CGT-001", p, b["line"], f"repo.clone-url={b['value']}")
    if pc.get("enable-git-config") == "1":
        a.add("CGT-002", p, pc.line("enable-git-config"), "enable-git-config=1")
    sp = pc.get("scan-path")
    if sp:
        norm = sp.rstrip("/") or "/"
        if norm in ("/", "/home", "/root", "/var", "/srv", "/opt", "/usr", "/etc"):
            a.add("CGT-003", p, pc.line("scan-path"), f"scan-path={sp}")
    if pc.get("enable-filter-overrides") == "1":
        a.add("CGT-004", p, pc.line("enable-filter-overrides"), "enable-filter-overrides=1")
    for k in ("source-filter", "about-filter", "email-filter", "auth-filter", "commit-filter",
              "owner-filter"):
        v = pc.get(k)
        if v and not v.startswith("lua:"):
            a.add("CGT-005", p, pc.line(k), f"{k}={v}")
    if pc.get("cache-size", "0") == "0":
        a.add("CGT-006", p, pc.line("cache-size"), f"cache-size={pc.get('cache-size', '<unset, 0>')}")
    sn = (pc.get("snapshots", "") or "").lower()
    if sn == "all" or len(sn.split()) >= 5:
        a.add("CGT-007", p, pc.line("snapshots"), f"snapshots={sn}")
    if pc.get("noplainemail", "0") == "0":
        a.add("CGT-008", p, pc.line("noplainemail"), f"noplainemail={pc.get('noplainemail', '<unset, 0>')}")
    if not pc.has("max-blob-size"):
        a.add("CGT-009", p, 0, "max-blob-size not set")
    if pc.get("enable-http-clone", "1") == "1":
        a.add("CGT-010", p, pc.line("enable-http-clone"),
              f"enable-http-clone={pc.get('enable-http-clone', '<unset, default 1>')}")
