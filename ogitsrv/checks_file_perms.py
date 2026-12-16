from __future__ import annotations

from typing import Any, Dict, Optional
import os
import pwd
import re
import stat

from .audit_context import Audit
from .checks_cgit import check_cgit
from .checks_gitdaemon import check_git_daemon
from .checks_gitea import check_gitea
from .checks_gitlab import check_gitlab
from .checks_gitolite import check_gitolite, check_gitolite_rc

# ═══════════════════════════════════════════════════════════════
# CHECKS — FILE PERMISSIONS
# ═══════════════════════════════════════════════════════════════


_SERVICE_USERS = {"root", "git", "gitea", "forgejo", "gitlab", "gitolite", "gitolite3", "gitdaemon",
                  "nobody", "www-data", "cgit", "_gitea", "_git"}

def _owner_name(uid: int) -> str:
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError):
        return str(uid)

def check_permissions(a: Audit, path: str, text: str, kind: Optional[str]) -> Dict[str, Any]:
    info_d: Dict[str, Any] = {}
    try:
        st = os.stat(path)
    except OSError:
        return info_d
    mode = stat.S_IMODE(st.st_mode)
    owner = _owner_name(st.st_uid)
    info_d = {"mode": f"{mode:04o}", "owner": owner}
    has_secret = bool(re.search(
        r"(SECRET_KEY|INTERNAL_TOKEN|JWT_SECRET|PASSWD|password|secret|token)\s*(=|=>|:)\s*\S",
        "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith(("#", ";"))),
        re.I))
    name = os.path.basename(path).lower()
    secret_file = name in ("gitlab-secrets.json", "secret_key", "internal_token", "jwt_secret",
                           "lfs_jwt_secret") or name.endswith((".key", "_secret"))
    if mode & 0o002:
        a.add("GEN-002", path, 0, f"mode {mode:04o}")
    elif mode & 0o020:
        a.add("GEN-003", path, 0, f"mode {mode:04o}")
    if secret_file and mode & 0o044:
        a.add("GEN-006", path, 0, f"mode {mode:04o}")
    elif has_secret and mode & 0o004:
        a.add("GEN-001", path, 0, f"mode {mode:04o} (secrets present)")
    if owner not in _SERVICE_USERS and not owner.isdigit() and st.st_uid != os.getuid():
        a.add("GEN-004", path, 0, f"owner {owner}")
    return info_d

_CHECKERS = {
    "gitea":       check_gitea,
    "gitlab":      check_gitlab,
    "gitolite":    check_gitolite,
    "gitolite-rc": check_gitolite_rc,
    "gitdaemon":   check_git_daemon,
    "cgit":        check_cgit,
}
