from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
import csv
import io
import json
import re

from .identity_constants import __author__, __edition__, __version__, __website__
from .colour_design_system import C, color
from .finding_model import RULES, SEVERITIES, _SARIF_LEVEL
from .rendering import top_actions
from .save_clipboard import offer_save
from .ui_primitives import ask

# ═══════════════════════════════════════════════════════════════
# EXPORTS — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════


def report_to_txt(rep: Dict[str, Any]) -> str:
    out = io.StringIO()
    w = out.write
    w("OGitSrv — Self-Hosted Git Server Configuration Audit\n")
    w(f"Version : {__edition__}\nAuthor  : {__author__}  ({__website__})\n")
    w(f"Date    : {rep['generated']}\nHost    : {rep['host']}\n")
    w(f"Score   : {rep['score']}/100   Grade: {rep['grade']}\n")
    w("Counts  : " + ", ".join(f"{s}={rep['counts'][s]}" for s in SEVERITIES) + "\n")
    w("=" * 70 + "\n\nFiles:\n")
    for f in rep["files"]:
        w(f"  [{f['kind']}] {f['path']}  {f.get('mode', '')} {f.get('owner', '')}\n")
    w("\nFindings:\n")
    for f in rep["findings"]:
        w(f"\n[{f['severity'].upper()}] {f['rule']} {f['title']}\n")
        w(f"  File       : {f['file']}:{f['line']}\n")
        w(f"  Evidence   : {f['evidence']}\n")
        if f.get("detail"):
            w(f"  Detail     : {f['detail']}\n")
        w(f"  CWE/ATT&CK : {f['cwe']} / {f['attack']}\n")
        w(f"  Fix        : {f['remediation']}\n")
    if not rep["findings"]:
        w("  none\n")
    return out.getvalue()

def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(rep: Dict[str, Any]) -> str:
    L: List[str] = []
    L.append("# OGitSrv — Git Server Configuration Audit")
    L.append("")
    L.append(f"*{__edition__} — {__website__} — generated {rep['generated']}*")
    L.append("")
    L.append(f"**Score:** {rep['score']}/100 &nbsp; **Grade:** {rep['grade']}")
    L.append("")
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for s in SEVERITIES:
        L.append(f"| {s} | {rep['counts'][s]} |")
    L.append("")
    L.append("## Files")
    L.append("")
    for f in rep["files"]:
        L.append(f"- `{f['path']}` — {f['kind']} {f.get('mode', '')}")
    L.append("")
    L.append("## Findings")
    L.append("")
    L.append("| Severity | Rule | File:Line | Title | Evidence | CWE | ATT&CK |")
    L.append("|---|---|---|---|---|---|---|")
    for f in rep["findings"]:
        L.append("| " + " | ".join(_md_esc(x) for x in (
            f["severity"], f["rule"], f"{f['file']}:{f['line']}", f["title"], f["evidence"],
            f["cwe"], f["attack"])) + " |")
    L.append("")
    L.append("## Remediation")
    L.append("")
    for f in top_actions(rep, 999):
        L.append(f"- **{f['rule']}** {_md_esc(f['title'])}: {_md_esc(f['remediation'])}")
    L.append("")
    return "\n".join(L)

def report_to_json(rep: Dict[str, Any]) -> str:
    return json.dumps(rep, indent=2, default=str)

def report_to_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["severity", "rule", "platform", "category", "file", "line", "title",
                 "evidence", "detail", "cwe", "attack", "remediation"])
    for f in rep["findings"]:
        wr.writerow([f["severity"], f["rule"], f["platform"], f["category"], f["file"], f["line"],
                     f["title"], f["evidence"], f.get("detail", ""), f["cwe"], f["attack"],
                     f["remediation"]])
    return buf.getvalue()

def report_to_sarif(rep: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in rep["findings"]})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r.title.title())[:60],
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {"text": r.remediation, "markdown": f"**Remediation:** {r.remediation}"},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
            "properties": {
                "security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                      "low": "3.0", "info": "0.0"}[r.severity],
                "tags": ["security", r.platform, r.category, r.cwe, "ATT&CK:" + r.attack],
            },
        })
    results = []
    for f in rep["findings"]:
        loc: Dict[str, Any] = {"physicalLocation": {
            "artifactLocation": {"uri": Path(f["file"]).as_posix()}}}
        if f["line"]:
            loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
        results.append({
            "ruleId": f["rule"], "ruleIndex": used.index(f["rule"]),
            "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['title']} — {f['evidence']}"},
            "locations": [loc],
            "properties": {"severity": f["severity"], "cwe": f["cwe"], "attack": f["attack"]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OGitSrv", "version": __version__,
                                "informationUri": f"https://{__website__}", "rules": rules}},
            "results": results,
            "properties": {"score": rep["score"], "grade": rep["grade"]},
        }],
    }
    return json.dumps(sarif, indent=2)

EXPORTERS = {
    "txt":   (report_to_txt, ".txt"),
    "md":    (report_to_md, ".md"),
    "json":  (report_to_json, ".json"),
    "csv":   (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}

def offer_export(rep: Dict[str, Any]) -> None:
    """Format picker → save chooser."""
    print()
    try:
        if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
            return
    except EOFError:
        return
    print()
    keys = list(EXPORTERS)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    ch = ask("Format", "1")
    try:
        fmt = keys[int(ch) - 1]
    except (ValueError, IndexError):
        fmt = "txt"
    fn, ext = EXPORTERS[fmt]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    offer_save(fn(rep), f"ogitsrv-{ts}{ext}", ask_first=False)
