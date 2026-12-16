from __future__ import annotations

from collections import Counter
from typing import Optional
import textwrap

from .colour_design_system import C, color
from .finding_model import PLATFORMS, RULES, _ATTACK_NAMES, sev_label
from .ui_primitives import info, table

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE VIEWS
# ═══════════════════════════════════════════════════════════════


def list_rules_text(platform: Optional[str] = None) -> str:
    out = []
    for r in RULES.values():
        if platform and r.platform != platform:
            continue
        out.append(f"{r.rid:<8} {r.severity:<8} {r.platform:<9} {r.cwe:<9} {r.attack:<10} {r.title}")
    return "\n".join(out)

def render_rules(platform: Optional[str] = None) -> None:
    rows = []
    for r in RULES.values():
        if platform and r.platform != platform:
            continue
        rows.append([color(r.rid, C.CYAN), sev_label(r.severity), r.platform, r.cwe, r.attack, r.title])
    table(["ID", "Severity", "Platform", "CWE", "ATT&CK", "Title"], rows, max_col=60)
    print()
    by = Counter(r.platform for r in RULES.values())
    info("  ".join(f"{k}: {v}" for k, v in by.items()) + f"   total: {len(RULES)}")

def explain_text(rid: str) -> Optional[str]:
    r = RULES.get(rid.upper())
    if not r:
        return None
    att = _ATTACK_NAMES.get(r.attack, "")
    return "\n".join([
        f"{r.rid} — {r.title}",
        f"Platform   : {PLATFORMS.get(r.platform, r.platform)}",
        f"Severity   : {r.severity}",
        f"Category   : {r.category}",
        f"CWE        : {r.cwe}  (https://cwe.mitre.org/data/definitions/{r.cwe.split('-')[-1]}.html)",
        f"ATT&CK     : {r.attack} {att}",
        "",
        "Description:",
        textwrap.fill(r.description, 78, initial_indent="  ", subsequent_indent="  "),
        "",
        "Remediation:",
        textwrap.fill(r.remediation, 78, initial_indent="  ", subsequent_indent="  "),
    ])
