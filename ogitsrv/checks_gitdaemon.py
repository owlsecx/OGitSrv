from __future__ import annotations

from .audit_context import Audit
from .parsers import ParsedConfig
from .value_helpers import is_any_addr, to_int

# ═══════════════════════════════════════════════════════════════
# CHECKS — GIT-DAEMON
# ═══════════════════════════════════════════════════════════════


def check_git_daemon(a: Audit, pc: ParsedConfig) -> None:
    p = pc.path
    if pc.get("__has_cmd__") != "true":
        return
    off = pc.has("__disabled__")
    def L(k: str) -> int:
        return pc.line(k)
    if pc.has("--export-all"):
        a.add("GDM-001", p, L("--export-all"), "--export-all" + (" (service disabled)" if off else ""))
    if pc.has("--enable=receive-pack"):
        a.add("GDM-002", p, L("--enable=receive-pack"), "--enable=receive-pack")
    if not pc.has("--base-path"):
        a.add("GDM-003", p, 0, "no --base-path")
    elif not pc.has("--strict-paths"):
        a.add("GDM-003", p, L("--base-path"), f"--base-path={pc.get('--base-path')} without --strict-paths")
    if pc.has("--informative-errors"):
        a.add("GDM-004", p, L("--informative-errors"), "--informative-errors")
    if pc.has("--enable=upload-archive"):
        a.add("GDM-005", p, L("--enable=upload-archive"), "--enable=upload-archive")
    lis = pc.get("--listen")
    if lis is None or is_any_addr(lis):
        a.add("GDM-006", p, L("--listen"), f"--listen={lis or '<unset, all interfaces>'}")
    user = pc.get("__user__", "") or ""
    if (not user or user == "root") and not pc.has("--user"):
        a.add("GDM-007", p, pc.line("__user__"), f"User={user or '<unset, root>'}, no --user")
    mc = pc.get("--max-connections")
    if mc is None or to_int(mc) == 0:
        a.add("GDM-008", p, L("--max-connections"), f"--max-connections={mc or '<unset>'}")
    if pc.has("--user-path"):
        a.add("GDM-009", p, L("--user-path"), "--user-path")
    if not pc.has("--timeout") and not pc.has("--init-timeout"):
        a.add("GDM-010", p, 0, "no --timeout / --init-timeout")
