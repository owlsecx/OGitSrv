from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import argparse
import json
import os
import sys

from .identity_constants import __edition__
from .audit_driver import audit_paths
from .config import CONFIG
from .demo_selftest import DEMO_EXPECTED, run_demo
from .exports import EXPORTERS
from .finding_model import PLATFORMS, RULES, SEVERITIES, sev_at_least
from .hardened_templates import TEMPLATES
from .parsers import STANDARD_LOCATIONS, TYPE_ALIASES
from .rendering import render_report
from .rule_catalogue_views import explain_text, list_rules_text, render_rules

# ═══════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OGitSrv /etc/gitea/app.ini
  OGitSrv /etc/gitlab/gitlab.rb --format sarif -o gitlab.sarif
  OGitSrv /srv/etc-backup --fail-on high
  OGitSrv --discover --format md -o report.md
  OGitSrv --type gitdaemon /etc/systemd/system/git-daemon.service
  OGitSrv --list-rules --platform gitea
  OGitSrv --explain GTE-014
  OGitSrv --template gitea > app.ini.hardened
  OGitSrv --demo

exit codes: 0 ok · 1 error · 2 --fail-on threshold hit · 3 --demo missed a detection
"""

def _emit(text: str, output: Optional[str]) -> int:
    if output:
        try:
            p = Path(output).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written: {p}", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {output}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0

def _fail_gate(rep: Dict[str, Any], level: str) -> bool:
    if not level or level == "none":
        return False
    return any(sev_at_least(f["severity"], level) for f in rep["findings"])

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OGitSrv", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OGitSrv — offline, read-only auditor for self-hosted Git server configuration")
    parser.add_argument("paths", nargs="*", help="config files or directories to audit")
    parser.add_argument("-t", "--type", choices=sorted(set(TYPE_ALIASES)),
                        help="force parser type (default: auto-detect)")
    parser.add_argument("--discover", action="store_true", help="audit standard system locations")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="output format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--fail-on", choices=SEVERITIES + ["none"],
                        help="exit 2 if a finding at/above this severity exists")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--platform", choices=list(PLATFORMS), help="filter --list-rules")
    parser.add_argument("--explain", metavar="RULE", help="explain a rule ID")
    parser.add_argument("--template", choices=list(TEMPLATES), help="print a hardened template")
    parser.add_argument("--demo", action="store_true", help="self-test on built-in insecure samples")
    parser.add_argument("-q", "--quiet", action="store_true", help="hide remediation text")
    parser.add_argument("--version", action="version", version=f"OGitSrv {__edition__}")
    args = parser.parse_args(argv)

    if args.min_severity:
        CONFIG["min_severity"] = args.min_severity
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.quiet:
        CONFIG["show_remediation"] = False
    fmt = "json" if args.json else args.format
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")

    if args.list_rules:
        if fmt == "json":
            return _emit(json.dumps([r.as_dict() for r in RULES.values()
                                     if not args.platform or r.platform == args.platform],
                                    indent=2), args.output)
        if args.output or not sys.stdout.isatty():
            return _emit(list_rules_text(args.platform), args.output)
        render_rules(args.platform)
        return 0
    if args.explain:
        txt = explain_text(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule '{args.explain}'", file=sys.stderr)
            return 1
        if fmt == "json":
            return _emit(json.dumps(RULES[args.explain.upper()].as_dict(), indent=2), args.output)
        return _emit(txt, args.output)
    if args.template:
        return _emit(TEMPLATES[args.template], args.output)

    if args.demo:
        rep, missed, leaks = run_demo()
        if fmt:
            _emit(EXPORTERS[fmt][0](rep), args.output)
        else:
            render_report(rep, verbose=False)
        print(f"[demo] {len(rep['findings'])} findings, {len({f['rule'] for f in rep['findings']})} "
              f"distinct rules, score {rep['score']} grade {rep['grade']}", file=sys.stderr)
        if leaks:
            print(f"[demo] FAIL: {len(leaks)} secret(s) unmasked in output", file=sys.stderr)
            return 3
        if missed:
            print(f"[demo] FAIL: missed {', '.join(missed)}", file=sys.stderr)
            return 3
        print(f"[demo] OK: all {len(DEMO_EXPECTED)} expected detections fired; secrets masked",
              file=sys.stderr)
        return 0

    targets = list(args.paths)
    if args.discover:
        targets += [p for p in STANDARD_LOCATIONS if os.path.isfile(p)]
    if not targets:
        parser.print_help()
        return 0
    rep = audit_paths(targets, args.type)
    if not rep["files"]:
        print("[ERROR] no readable configuration files found", file=sys.stderr)
        return 1
    rc = 0
    if fmt or args.output:
        rc = _emit(EXPORTERS[fmt or "txt"][0](rep), args.output)
    else:
        render_report(rep, verbose=not args.quiet)
    if rc == 0 and _fail_gate(rep, fail_on):
        print(f"[FAIL] findings at or above '{fail_on}' — score {rep['score']} grade {rep['grade']}",
              file=sys.stderr)
        rc = 2
    return rc
