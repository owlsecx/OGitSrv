from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json
import os
import re

from .config import CONFIG
from .secret_handling import is_secret_key

# ═══════════════════════════════════════════════════════════════
# PARSERS
# ═══════════════════════════════════════════════════════════════


class ParsedConfig:
    """Normalised view: key -> (value, line).  Keys are 'section.KEY' for INI."""

    def __init__(self, path: str, kind: str, text: str) -> None:
        self.path = path
        self.kind = kind
        self.text = text
        self.values: Dict[str, Tuple[str, int]] = {}
        self.sections: Dict[str, int] = {}
        self.blocks: List[Dict[str, Any]] = []
        self.errors: List[str] = []

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        v = self.values.get(key)
        return v[0] if v else default

    def line(self, key: str) -> int:
        v = self.values.get(key)
        if v:
            return v[1]
        sec = key.split(".", 1)[0] if "." in key else ""
        return self.sections.get(sec, 0)

    def has(self, key: str) -> bool:
        return key in self.values

    def find(self, pattern: str) -> List[Tuple[str, str, int]]:
        rx = re.compile(pattern, re.I)
        return [(k, v, ln) for k, (v, ln) in self.values.items() if rx.search(k)]

def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"', "`"):
        return v[1:-1]
    return v

def parse_gitea_ini(path: str, text: str) -> ParsedConfig:
    """Parse Gitea/Forgejo app.ini (go-ini semantics, case-insensitive keys)."""
    pc = ParsedConfig(path, "gitea", text)
    section = ""
    pc.sections[""] = 1
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = re.match(r"^\[([^\]]+)\]", line)
        if m:
            section = m.group(1).strip().lower()
            pc.sections.setdefault(section, i)
            continue
        if "=" not in line:
            if ":" in line:
                k, v = line.split(":", 1)
            else:
                pc.errors.append(f"line {i}: unparsable '{line[:40]}'")
                continue
        else:
            k, v = line.split("=", 1)
        k = k.strip().upper()
        v = _unquote(v.split(" ;", 1)[0].split(" #", 1)[0]) if not is_secret_key(k) else _unquote(v)
        full = f"{section}.{k}" if section else k
        pc.values[full] = (v, i)
    return pc

_RB_ASSIGN_RE = re.compile(
    r"^\s*([a-z_][a-z0-9_]*)((?:\[['\"][^'\"]+['\"]\])*)\s*=\s*(.+?)\s*$", re.I)
_RB_CALL_RE = re.compile(r"^\s*([a-z_]+_url|external_url)\s+['\"]([^'\"]+)['\"]", re.I)

def _rb_value(v: str) -> str:
    v = v.strip()
    if "#" in v and not v.startswith(("'", '"')):
        v = v.split("#", 1)[0].strip()
    return _unquote(v)

def parse_gitlab_rb(path: str, text: str) -> ParsedConfig:
    """Parse the subset of Ruby used in /etc/gitlab/gitlab.rb.

    gitlab_rails['ldap_servers'] = YAML.load <<-EOS ... EOS heredocs and multi-line
    hashes are captured as one raw value so that nested settings can be regex-checked.
    """
    pc = ParsedConfig(path, "gitlab", text)
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        ln = i + 1
        s = raw.strip()
        i += 1
        if not s or s.startswith("#"):
            continue
        m = _RB_CALL_RE.match(s)
        if m:
            pc.values[m.group(1).lower()] = (m.group(2), ln)
            continue
        m = _RB_ASSIGN_RE.match(s)
        if not m:
            continue
        base, subs, val = m.group(1).lower(), m.group(2), m.group(3)
        keys = re.findall(r"\[['\"]([^'\"]+)['\"]\]", subs)
        key = ".".join([base] + [k.lower() for k in keys])
        # multi-line constructs: heredoc, open hash/array, begin…end
        hd = re.search(r"<<[-~]?['\"]?([A-Z_]+)['\"]?", val)
        if hd:
            end = hd.group(1)
            body = []
            while i < len(lines) and lines[i].strip() != end:
                body.append(lines[i])
                i += 1
            i += 1
            val = "\n".join(body)
        else:
            depth = val.count("{") + val.count("[") - val.count("}") - val.count("]")
            buf = [val]
            while depth > 0 and i < len(lines):
                nxt = lines[i].split("#", 1)[0] if not lines[i].strip().startswith("#") else ""
                buf.append(nxt)
                depth += nxt.count("{") + nxt.count("[") - nxt.count("}") - nxt.count("]")
                i += 1
            val = "\n".join(buf)
        pc.values[key] = (_rb_value(val) if "\n" not in val else val, ln)
    return pc

def parse_gitolite_conf(path: str, text: str) -> ParsedConfig:
    """Parse gitolite.conf into repo blocks with (perm, refex, members, line) rules."""
    pc = ParsedConfig(path, "gitolite", text)
    groups: Dict[str, List[str]] = {}
    current: Optional[Dict[str, Any]] = None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^(@[\w.-]+)\s*=\s*(.+)$", line)
        if m:
            groups.setdefault(m.group(1), []).extend(m.group(2).split())
            continue
        m = re.match(r"^repo\s+(.+)$", line)
        if m:
            current = {"repos": m.group(1).split(), "rules": [], "config": {}, "line": i}
            pc.blocks.append(current)
            continue
        m = re.match(r"^(RW\+?C?D?M?|R|C|-)\s*([^=]*?)\s*=\s*(.+)$", line)
        if m and current is not None:
            current["rules"].append({"perm": m.group(1), "refex": m.group(2).strip(),
                                     "members": m.group(3).split(), "line": i})
            continue
        m = re.match(r"^config\s+([\w.]+)\s*=\s*(.*)$", line)
        if m and current is not None:
            current["config"][m.group(1)] = (m.group(2), i)
            continue
        m = re.match(r"^option\s+([\w.]+)\s*=\s*(.*)$", line)
        if m and current is not None:
            current["config"]["option." + m.group(1)] = (m.group(2), i)
            continue
        if line.startswith("include") or line.startswith("subconf"):
            pc.values["include." + str(i)] = (line, i)
            continue
    pc.values["__groups__"] = (json.dumps(groups), 0)
    return pc

def parse_gitolite_rc(path: str, text: str) -> ParsedConfig:
    """Parse the Perl %RC hash in ~/.gitolite.rc (key => value, ENABLE list)."""
    pc = ParsedConfig(path, "gitolite-rc", text)
    enable: List[Tuple[str, int]] = []
    in_enable = False
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        code = s.split("#", 1)[0].strip()
        if re.match(r"^ENABLE\s*=>\s*\[", code):
            in_enable = True
            code = code.split("[", 1)[1]
        if in_enable:
            for it in re.findall(r"['\"]([^'\"]+)['\"]", code):
                enable.append((it.strip(), i))
            if "]" in code:
                in_enable = False
            continue
        m = re.match(r"^([A-Z_]+)\s*=>\s*(.+?),?\s*$", code)
        if m:
            pc.values[m.group(1)] = (_unquote(m.group(2).rstrip(",").strip()), i)
    for name, ln in enable:
        pc.values["ENABLE." + name.split()[0]] = (name, ln)
    return pc

def parse_git_daemon(path: str, text: str) -> ParsedConfig:
    """Parse git-daemon invocations from systemd units, xinetd, sysv defaults or scripts."""
    pc = ParsedConfig(path, "gitdaemon", text)
    joined = re.sub(r"\\\s*\n", " ", text)
    args: List[Tuple[str, int]] = []
    user = ""
    user_line = 0
    has_cmd = False
    for i, raw in enumerate(joined.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
            continue
        m = re.match(r"^(User|user)\s*=\s*(\S+)", s)
        if m:
            user, user_line = m.group(2), i
            continue
        if re.search(r"git[- ]daemon|server_args|GIT_DAEMON_OPTIONS|DAEMON_ARGS|ExecStart", s):
            for a in re.findall(r"--[\w-]+(?:=\S+)?", s):
                args.append((a.strip("'\""), i))
            if re.search(r"git[- ]daemon", s):
                has_cmd = True
        m = re.match(r"^(GIT_DAEMON_USER|DAEMON_USER)\s*=\s*['\"]?(\w+)", s)
        if m:
            user, user_line = m.group(2), i
        if re.match(r"^(GIT_DAEMON_ENABLE|GIT_DAEMON_START)\s*=\s*['\"]?(false|no|0)", s, re.I):
            pc.values["__disabled__"] = ("true", i)
    for a, ln in args:
        k, _, v = a.partition("=")
        key = k.lower()
        if key in ("--enable", "--disable", "--forbid-override", "--allow-override"):
            key = f"{key}={v}"
            v = "true"
        pc.values[key] = (v or "true", ln)
        pc.blocks.append({"arg": a, "line": ln})
    if user:
        pc.values["__user__"] = (user, user_line)
    pc.values["__has_cmd__"] = ("true" if has_cmd or args else "false", 0)
    return pc

def parse_cgitrc(path: str, text: str) -> ParsedConfig:
    pc = ParsedConfig(path, "cgit", text)
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip().lower()
        if k.startswith("repo."):
            pc.blocks.append({"key": k, "value": v.strip(), "line": i})
            if k in ("repo.url", "repo.path"):
                continue
        pc.values[k] = (v.strip(), i)
    return pc

_PARSERS = {
    "gitea":       parse_gitea_ini,
    "gitlab":      parse_gitlab_rb,
    "gitolite":    parse_gitolite_conf,
    "gitolite-rc": parse_gitolite_rc,
    "gitdaemon":   parse_git_daemon,
    "cgit":        parse_cgitrc,
}

TYPE_ALIASES = {
    "gitea": "gitea", "forgejo": "gitea", "app.ini": "gitea", "ini": "gitea",
    "gitlab": "gitlab", "gitlab.rb": "gitlab", "omnibus": "gitlab",
    "gitolite": "gitolite", "gitolite.conf": "gitolite",
    "gitolite-rc": "gitolite-rc", "rc": "gitolite-rc", ".gitolite.rc": "gitolite-rc",
    "gitdaemon": "gitdaemon", "git-daemon": "gitdaemon", "daemon": "gitdaemon",
    "cgit": "cgit", "cgitrc": "cgit",
}

def detect_kind(path: str, text: str) -> Optional[str]:
    """Classify a config file by name first, then by content fingerprints."""
    name = os.path.basename(path).lower()
    if name in ("app.ini", "app.example.ini", "forgejo.ini", "gitea.ini") or name.endswith("app.ini"):
        return "gitea"
    if name.endswith("gitlab.rb"):
        return "gitlab"
    if name in ("gitolite.conf",) or name.endswith("gitolite.conf"):
        return "gitolite"
    if name in (".gitolite.rc", "gitolite.rc"):
        return "gitolite-rc"
    if name.startswith("cgitrc") or name == "cgit.conf":
        return "cgit"
    if "git-daemon" in name or name in ("git", "git-daemon.conf") and "server_args" in text:
        return "gitdaemon"
    head = text[:20000]
    if re.search(r"^\s*gitlab_rails\[|^\s*external_url\s+['\"]", head, re.M):
        return "gitlab"
    if re.search(r"^\s*\[(security|server|service|repository|database)\]", head, re.M | re.I) and \
            re.search(r"INSTALL_LOCK|ROOT_URL|APP_NAME|RUN_USER|SECRET_KEY", head, re.I):
        return "gitea"
    if re.search(r"%RC\s*=\s*\(", head) or re.search(r"GIT_CONFIG_KEYS\s*=>", head):
        return "gitolite-rc"
    if re.search(r"^\s*repo\s+\S+", head, re.M) and re.search(r"^\s*(RW\+?|R)\s*=", head, re.M):
        return "gitolite"
    if re.search(r"git[- ]daemon", head) and re.search(r"--(export-all|base-path|reuseaddr|enable)", head):
        return "gitdaemon"
    if re.search(r"^\s*(scan-path|clone-url|clone-prefix|virtual-root|cache-root)\s*=", head, re.M):
        return "cgit"
    return None

_KNOWN_NAMES = ("app.ini", "gitlab.rb", "gitolite.conf", ".gitolite.rc", "cgitrc",
                "gitlab-secrets.json", "secret_key", "internal_token", "jwt_secret",
                "lfs_jwt_secret")

def _candidate(name: str) -> bool:
    n = name.lower()
    if n in _KNOWN_NAMES or n.endswith(("app.ini", "gitlab.rb", "cgitrc")):
        return True
    if "git-daemon" in n or (n.startswith("git") and n.endswith((".service", ".socket"))):
        return True
    return n in ("git", "git-daemon") or n.startswith("gitea") and n.endswith(".ini")

def discover_files(target: str) -> List[str]:
    """Expand a file or directory into the list of candidate config files."""
    p = Path(target).expanduser()
    if p.is_file():
        return [str(p)]
    if not p.is_dir():
        return []
    out: List[str] = []
    max_depth = int(CONFIG.get("max_depth", 6))
    max_files = int(CONFIG.get("max_files", 300))
    base_depth = len(p.resolve().parts)
    for root, dirs, files in os.walk(p, followlinks=False):
        depth = len(Path(root).resolve().parts) - base_depth
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "repositories",
                                                "data", "lfs", "__pycache__")]
        if depth >= max_depth:
            dirs[:] = []
        for fn in sorted(files):
            if _candidate(fn):
                out.append(os.path.join(root, fn))
                if len(out) >= max_files:
                    return out
    return out

STANDARD_LOCATIONS = [
    "/etc/gitea/app.ini", "/etc/forgejo/app.ini", "/var/lib/gitea/custom/conf/app.ini",
    "/var/lib/forgejo/custom/conf/app.ini", "/data/gitea/conf/app.ini",
    "/etc/gitlab/gitlab.rb", "/etc/gitlab/gitlab-secrets.json",
    "/var/lib/gitolite/.gitolite.rc", "/home/git/.gitolite.rc",
    "/var/lib/gitolite/.gitolite/conf/gitolite.conf", "/home/git/.gitolite/conf/gitolite.conf",
    "/etc/systemd/system/git-daemon.service", "/lib/systemd/system/git-daemon.service",
    "/usr/lib/systemd/system/git-daemon@.service", "/etc/xinetd.d/git",
    "/etc/default/git-daemon", "/etc/sv/git-daemon/run", "/etc/cgitrc",
]
