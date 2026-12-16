from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional
import os

from .identity_constants import __author__, __edition__, __license__, __website__
from .audit_context import Audit
from .audit_driver import audit_paths, audit_text, build_report
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import DEMO_EXPECTED, run_demo
from .exports import offer_export
from .finding_model import PLATFORMS, RULES, SEVERITIES, sev_label
from .hardened_templates import TEMPLATES
from .parsers import STANDARD_LOCATIONS, TYPE_ALIASES
from .rendering import render_grade, render_report, top_actions
from .rule_catalogue_views import explain_text, render_rules
from .save_clipboard import offer_save
from .ui_primitives import ask, err, hint, info, menu_choice, ok, print_header, section, spinner_run, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST.clear()
    _LAST.update(rep)

def _audit_interactive(targets: List[str], kind: Optional[str] = None) -> None:
    rep = spinner_run(lambda: audit_paths(targets, kind), "auditing")
    _remember(rep)
    render_report(rep)
    top = top_actions(rep, 5)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print(f"  │ {i}. {sev_label(x['severity'])} {x['rule']} {x['title']}")
    offer_export(rep)

def module_audit_path() -> None:
    print_header("Audit a Config File or Directory")
    hint("Gitea/Forgejo app.ini, gitlab.rb, gitolite.conf, .gitolite.rc, git-daemon unit, cgitrc")
    raw = ask("Path (file or directory)")
    if not raw:
        err("No path entered."); return
    paths = [x.strip().strip("'\"") for x in raw.split(",") if x.strip()]
    kind = ask("Force type (blank = auto: gitea|gitlab|gitolite|gitolite-rc|gitdaemon|cgit)")
    if kind and kind.lower() not in TYPE_ALIASES:
        err(f"Unknown type '{kind}'."); return
    _audit_interactive(paths, kind or None)

def module_discover() -> None:
    print_header("Auto-discover Standard Locations")
    found = [p for p in STANDARD_LOCATIONS if os.path.isfile(p)]
    for p in STANDARD_LOCATIONS:
        mark = color("✔", C.GREEN) if p in found else color("·", C.DIM)
        print(f"  {mark} {p}")
    print()
    if not found:
        warn("No standard Git server configuration found on this host.")
        hint("Use option [1] with an explicit path (e.g. a copied /etc tree).")
        return
    _audit_interactive(found)

def module_paste() -> None:
    print_header("Audit Pasted Configuration")
    kind = ask("Type (gitea|gitlab|gitolite|gitolite-rc|gitdaemon|cgit, blank = auto)")
    if kind and kind.lower() not in TYPE_ALIASES:
        err(f"Unknown type '{kind}'."); return
    info("Paste the configuration, then a line containing only 'EOF' (or Ctrl-D).")
    lines: List[str] = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == "EOF":
            break
        lines.append(ln)
    text = "\n".join(lines)
    if not text.strip():
        err("Nothing pasted."); return
    a = Audit()
    k = audit_text(a, "<pasted>", text, kind or None, perms=False)
    if not k:
        warn("Could not detect the format — specify the type.")
    rep = build_report(a, ["<pasted>"], [], 0.0)
    _remember(rep)
    render_report(rep)
    offer_export(rep)

def module_rules() -> None:
    print_header("Rule Catalogue")
    opts = {str(i): v for i, v in enumerate(["all"] + list(PLATFORMS), 1)}
    ch = menu_choice(opts, "Platform")
    if not ch:
        return
    plat = opts[ch]
    render_rules(None if plat == "all" else plat)

def module_explain() -> None:
    print_header("Explain a Rule")
    rid = ask("Rule ID (e.g. GTE-014)").upper()
    txt = explain_text(rid)
    if not txt:
        err(f"Unknown rule '{rid}'.")
        near = [r for r in RULES if r.startswith(rid[:3])][:10]
        if near:
            hint("Try: " + ", ".join(near))
        return
    print()
    for ln in txt.splitlines():
        print("  " + ln)

def module_templates() -> None:
    print_header("Hardened Configuration Templates")
    keys = list(TEMPLATES)
    opts = {str(i): PLATFORMS[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    k = keys[int(ch) - 1]
    print()
    print(color(TEMPLATES[k], C.DIM))
    names = {"gitea": "app.ini.hardened", "gitlab": "gitlab.rb.hardened",
             "gitolite": "gitolite.hardened.txt", "gitdaemon": "git-daemon.service.hardened",
             "cgit": "cgitrc.hardened"}
    offer_save(TEMPLATES[k], names[k])

def module_demo() -> None:
    print_header("Demo / Self-test")
    rep, missed, leaks = spinner_run(run_demo, "running demo")
    _remember(rep)
    render_report(rep, verbose=False)
    section("Self-test")
    if missed:
        err(f"Missed {len(missed)} expected detection(s): {', '.join(missed)}")
    else:
        ok(f"All {len(DEMO_EXPECTED)} expected detections fired.")
    if leaks:
        err(f"Unmasked secrets in output: {len(leaks)}")
    else:
        ok("All demo secrets masked in every export format.")
    offer_export(rep)

def module_export_last() -> None:
    print_header("Export Last Report")
    if not _LAST:
        warn("No report yet — run an audit first.")
        return
    render_grade(_LAST)
    offer_export(dict(_LAST))

def module_settings() -> None:
    print_header("Settings")
    while True:
        print()
        items = list(_DEFAULT_CONFIG.keys())
        for i, k in enumerate(items, 1):
            print(f"  {color('[' + str(i) + ']', C.GREEN)} {k:<20} {color(str(CONFIG[k]), C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)} Reset to defaults")
        print(f"  {color('[B]', C.RED)} Back")
        ch = ask("Setting", "B").upper()
        if ch == "B":
            return
        if ch == "R":
            CONFIG.clear()
            CONFIG.update(_DEFAULT_CONFIG)
            if save_config(CONFIG):
                ok("Defaults restored.")
            continue
        try:
            key = items[int(ch) - 1]
        except (ValueError, IndexError):
            err("Invalid choice."); continue
        cur = CONFIG[key]
        if isinstance(cur, bool):
            CONFIG[key] = not cur
        elif key in ("min_severity", "fail_on"):
            choices = SEVERITIES + (["none"] if key == "fail_on" else [])
            v = ask(f"{key} ({'/'.join(choices)})", str(cur)).lower()
            if v not in choices:
                err("Invalid value."); continue
            CONFIG[key] = v
        elif isinstance(cur, int):
            v = ask(f"{key}", str(cur))
            if not v.isdigit() or not 1 <= int(v) <= 100000:
                err("Enter a positive integer."); continue
            CONFIG[key] = int(v)
        else:
            CONFIG[key] = ask(f"{key}", str(cur))
        if save_config(CONFIG):
            ok(f"{key} = {CONFIG[key]}  (saved to {_CONFIG_FILE})")

def module_about() -> None:
    print_header("About OGitSrv")
    print()
    info(f"Version : {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Coverage")
    by = Counter(r.platform for r in RULES.values())
    for k, name in PLATFORMS.items():
        print(f"  │ {name:<44} {color(str(by.get(k, 0)), C.CYAN)} rules")
    print()
    section("Scoring")
    print("  │ 100 − Σ penalty (critical 25, high 12, medium 5, low 2; repeats diminish)")
    print("  │ any critical caps the score at 49 (F); ≥3 highs cap it at 69 (D)")
    print("  │ A+ ≥97 with no high/critical · A ≥90 · B ≥80 · C ≥70 · D ≥60 · E ≥50 · F")
    print()
    hint("OGitSrv is read-only and offline: it never connects to the server or modifies files.")
    hint("It audits SERVER configuration only; scan repositories for secrets with OGitSec.")
    hint("Secret values are always masked in screen output and every export format.")
