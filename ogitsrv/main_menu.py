from __future__ import annotations

import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_audit_path, module_demo, module_discover, module_explain, module_export_last, module_paste, module_rules, module_settings, module_templates
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Path",          "file or directory of server configs"),
    ("2",  C.GREEN,   "Auto-discover",       "standard /etc and service locations"),
    ("3",  C.CYAN,    "Audit Pasted Config", "paste app.ini / gitlab.rb / cgitrc ..."),
    ("4",  C.CYAN,    "Rule Catalogue",      "all rules with severity, CWE, ATT&CK"),
    ("5",  C.CYAN,    "Explain Rule",        "details & remediation for a rule ID"),
    ("6",  C.MAGENTA, "Hardened Templates",  "Gitea, GitLab, gitolite, daemon, cgit"),
    ("7",  C.MAGENTA, "Demo / Self-test",    "audit built-in insecure samples"),
    ("8",  C.BLUE,    "Export Last Report",  "TXT / MD / JSON / CSV / SARIF"),
    ("S",  C.YELLOW,  "Settings",            "severity floor, fail-on, perms ..."),
    ("A",  C.YELLOW,  "About",               "version, coverage & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1": module_audit_path,
    "2": module_discover,
    "3": module_paste,
    "4": module_rules,
    "5": module_explain,
    "6": module_templates,
    "7": module_demo,
    "8": module_export_last,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
