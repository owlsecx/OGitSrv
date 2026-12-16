from __future__ import annotations

import json
import re

from .audit_context import Audit
from .parsers import ParsedConfig

# ═══════════════════════════════════════════════════════════════
# CHECKS — GITOLITE
# ═══════════════════════════════════════════════════════════════


_GL_BROAD = {"@all", "@users", "@everyone", "@staff"}

def check_gitolite(a: Audit, pc: ParsedConfig) -> None:
    p = pc.path
    groups = json.loads(pc.get("__groups__", "{}") or "{}")
    for blk in pc.blocks:
        repos = blk["repos"]
        is_admin = "gitolite-admin" in repos
        readers_anon = False
        for r in blk["rules"]:
            perm, members, ln = r["perm"], r["members"], r["line"]
            broad = [m for m in members if m in _GL_BROAD or (m.startswith("@") and "@all" in groups.get(m, []))]
            if perm == "-":
                continue
            rname = " ".join(repos)
            if is_admin and broad and perm.startswith("RW"):
                a.add("GTL-004", p, ln, f"repo gitolite-admin: {perm} = {' '.join(members)}")
                continue
            if broad and perm.startswith("RW+"):
                a.add("GTL-001", p, ln, f"repo {rname}: {perm} {r['refex']} = {' '.join(members)}".replace("  ", " "))
            elif broad and perm.startswith("RW"):
                a.add("GTL-002", p, ln, f"repo {rname}: {perm} = {' '.join(members)}")
            if perm == "C" and broad:
                a.add("GTL-005", p, ln, f"repo {rname}: C = {' '.join(members)}")
            if perm.startswith("R") and any(m in ("daemon", "gitweb") for m in members):
                readers_anon = True
                a.add("GTL-003", p, ln, f"repo {rname}: {perm} = {' '.join(members)}")
            if perm == "R" and "@all" in members and readers_anon:
                a.add("GTL-003", p, ln, f"repo {rname}: R = @all (incl. daemon)")

def check_gitolite_rc(a: Audit, pc: ParsedConfig) -> None:
    p = pc.path
    gck = pc.get("GIT_CONFIG_KEYS")
    if gck is not None and gck.strip() in (".*", "'.*'", "\".*\"", ".+", "*"):
        a.add("GTL-006", p, pc.line("GIT_CONFIG_KEYS"), f"GIT_CONFIG_KEYS => '{gck}'")
    um = pc.get("UMASK")
    if um is not None:
        n = int(um, 8) if re.fullmatch(r"0?[0-7]{3,4}", um) else -1
        if n >= 0 and not n & 0o004:
            a.add("GTL-007", p, pc.line("UMASK"), f"UMASK => {um}")
    for feat in ("Shell", "sudo", "create", "D", "symbolic-ref", "fork"):
        k = "ENABLE." + feat
        if pc.has(k) and feat in ("Shell", "sudo", "D", "create"):
            a.add("GTL-008", p, pc.line(k), f"ENABLE includes '{pc.get(k)}'")
    lc = pc.get("LOCAL_CODE")
    if lc and ("GL_ADMIN_BASE" in lc or "gitolite-admin" in lc):
        a.add("GTL-009", p, pc.line("LOCAL_CODE"), f"LOCAL_CODE => {lc}")
    ld = pc.get("LOG_DEST")
    if ld is not None and (ld.strip() in ("", "''", "none")):
        a.add("GTL-010", p, pc.line("LOG_DEST"), f"LOG_DEST => {ld or '<empty>'}")
