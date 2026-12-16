from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL & SEVERITIES
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]
_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEV_PENALTY: Dict[str, int] = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
_SEV_COLOR: Dict[str, str] = {
    "critical": C.BG_RED + C.WHITE + C.BOLD,
    "high":     C.RED + C.BOLD,
    "medium":   C.ORANGE,
    "low":      C.YELLOW,
    "info":     C.BLUE,
}
_SARIF_LEVEL: Dict[str, str] = {"critical": "error", "high": "error", "medium": "warning",
                                "low": "note", "info": "note"}

PLATFORMS: Dict[str, str] = {
    "gitea":     "Gitea / Forgejo (app.ini)",
    "gitlab":    "GitLab Omnibus (gitlab.rb)",
    "gitolite":  "gitolite (gitolite.conf / .gitolite.rc)",
    "gitdaemon": "git-daemon (systemd / xinetd / defaults)",
    "cgit":      "cgit (cgitrc)",
    "generic":   "Generic (file permissions, parsing)",
}

def sev_label(sev: str) -> str:
    s = sev.lower()
    return color(f" {s.upper():<8} ", _SEV_COLOR.get(s, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

class Rule:
    __slots__ = ("rid", "platform", "severity", "category", "title", "cwe", "attack",
                 "description", "remediation")

    def __init__(self, rid: str, platform: str, severity: str, category: str, title: str,
                 cwe: str, attack: str, description: str, remediation: str) -> None:
        self.rid = rid
        self.platform = platform
        self.severity = severity
        self.category = category
        self.title = title
        self.cwe = cwe
        self.attack = attack
        self.description = description
        self.remediation = remediation

    def as_dict(self) -> Dict[str, str]:
        return {k: getattr(self, k) for k in self.__slots__}

RULES: Dict[str, Rule] = {}

_ATTACK_NAMES: Dict[str, str] = {
    "T1190":     "Exploit Public-Facing Application",
    "T1078":     "Valid Accounts",
    "T1078.001": "Valid Accounts: Default Accounts",
    "T1136":     "Create Account",
    "T1110":     "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1552":     "Unsecured Credentials",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1557":     "Adversary-in-the-Middle",
    "T1040":     "Network Sniffing",
    "T1213":     "Data from Information Repositories",
    "T1213.003": "Data from Information Repositories: Code Repositories",
    "T1059":     "Command and Scripting Interpreter",
    "T1090":     "Proxy",
    "T1046":     "Network Service Discovery",
    "T1499":     "Endpoint Denial of Service",
    "T1068":     "Exploitation for Privilege Escalation",
    "T1565":     "Data Manipulation",
    "T1565.001": "Data Manipulation: Stored Data Manipulation",
    "T1195":     "Supply Chain Compromise",
    "T1195.002": "Supply Chain Compromise: Compromise Software Supply Chain",
    "T1606":     "Forge Web Credentials",
    "T1539":     "Steal Web Session Cookie",
    "T1556":     "Modify Authentication Process",
    "T1562":     "Impair Defenses",
    "T1562.008": "Impair Defenses: Disable or Modify Cloud Logs",
    "T1592":     "Gather Victim Host Information",
    "T1589":     "Gather Victim Identity Information",
    "T1222":     "File and Directory Permissions Modification",
    "T1005":     "Data from Local System",
    "T1021.004": "Remote Services: SSH",
    "T1199":     "Trusted Relationship",
    "T1505":     "Server Software Component",
    "T1505.003": "Server Software Component: Web Shell",
}

def R(rid: str, platform: str, severity: str, category: str, title: str, cwe: str,
      attack: str, description: str, remediation: str) -> None:
    if rid in RULES:
        raise ValueError(f"duplicate rule id {rid}")
    RULES[rid] = Rule(rid, platform, severity, category, title, cwe, attack,
                      description, remediation)
