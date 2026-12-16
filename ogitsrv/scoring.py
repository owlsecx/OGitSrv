from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .colour_design_system import C, color
from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════


def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    """100 minus weighted penalties; repeated hits of one rule have diminishing weight."""
    per_rule: Dict[str, int] = {}
    penalty = 0.0
    for f in findings:
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        penalty += _SEV_PENALTY[f["severity"]] / (1 + n)
    score = max(0, int(round(100 - penalty)))
    crit = any(f["severity"] == "critical" for f in findings)
    highs = sum(1 for f in findings if f["severity"] == "high")
    if crit:
        score = min(score, 49)
    elif highs >= 3:
        score = min(score, 69)
    return score, grade_for(score, findings)

def grade_for(score: int, findings: List[Dict[str, Any]]) -> str:
    hi = any(f["severity"] in ("critical", "high") for f in findings)
    if score >= 97 and not hi:
        return "A+"
    for g, t in (("A", 90), ("B", 80), ("C", 70), ("D", 60), ("E", 50)):
        if score >= t:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def score_bar(score: float, width: int = 20) -> str:
    n = int(round(width * max(0, min(100, score)) / 100))
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * n, clr) + color("░" * (width - n), C.DIM)
