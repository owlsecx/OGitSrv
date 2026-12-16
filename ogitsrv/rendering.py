from __future__ import annotations

from typing import Any, Dict, List

from .colour_design_system import C, color
from .config import CONFIG
from .finding_model import SEVERITIES, _SEV_COLOR, sev_label
from .scoring import grade_color, score_bar
from .ui_primitives import ok, print_header, section, warn

# ═══════════════════════════════════════════════════════════════
# TERMINAL RENDERING
# ═══════════════════════════════════════════════════════════════


def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    print_header("OGitSrv — Git Server Configuration Audit")
    section("Files")
    if not rep["files"]:
        warn("No configuration files found.")
    for f in rep["files"]:
        extra = f"  mode {f['mode']} owner {f['owner']}" if f.get("mode") else ""
        kind = f["kind"]
        print(f"  │ {color(f'{kind:<12}', C.CYAN)} {f['path']}{color(extra, C.DIM)}")
    for m in rep.get("missing", []):
        warn(f"not found / unreadable: {m}")
    section(f"Findings ({len(rep['findings'])})")
    if not rep["findings"]:
        ok("No issues at or above the configured severity.")
    cur = None
    for f in rep["findings"]:
        if f["file"] != cur:
            cur = f["file"]
            print(f"  │")
            print(f"  │ {color(cur, C.BOLD + C.WHITE)}")
        loc = f"L{f['line']}" if f["line"] else "—"
        print(f"  │ {sev_label(f['severity'])} {color(f['rule'], C.CYAN)} "
              f"{color(f'{loc:>5}', C.DIM)}  {f['title']}")
        print(f"  │            {color('evidence:', C.DIM)} {f['evidence']}")
        if f.get("detail"):
            print(f"  │            {color('detail:  ', C.DIM)} {f['detail']}")
        if verbose and CONFIG.get("show_remediation", True):
            print(f"  │            {color('fix:     ', C.GREEN)} {color(f['remediation'], C.DIM)}")
            print(f"  │            {color(f['cwe'] + ' · ATT&CK ' + f['attack'], C.DIM)}")
    render_grade(rep)

def render_grade(rep: Dict[str, Any]) -> None:
    section("Score")
    c = rep["counts"]
    print(f"  │ {score_bar(rep['score'])}  {color(str(rep['score']) + '/100', C.BOLD)}   "
          f"Grade {color(' ' + rep['grade'] + ' ', grade_color(rep['grade']) + C.BOLD)}")
    parts = []
    for s in SEVERITIES:
        parts.append(color(f"{s}: {c.get(s, 0)}", _SEV_COLOR[s] if c.get(s, 0) else C.DIM))
    print("  │ " + "  ".join(parts))
    print(f"  └─ {color(str(len(rep['files'])) + ' file(s) in ' + str(rep['elapsed']) + 's', C.DIM)}")

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen: set = set()
    out = []
    for f in rep["findings"]:
        if f["rule"] in seen:
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out
