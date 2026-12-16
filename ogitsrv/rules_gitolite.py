from __future__ import annotations

from .finding_model import R

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE — GITOLITE
# ═══════════════════════════════════════════════════════════════


R("GTL-001", "gitolite", "critical", "access", "@all may force-push (RW+ = @all)",
  "CWE-732", "T1565.001",
  "A repo grants RW+ to @all: every key holder can rewrite history and delete branches.",
  "Grant RW+ only to maintainers; use RW for developers and protect main with '-' rules.")
R("GTL-002", "gitolite", "high", "access", "@all has write access (RW = @all)",
  "CWE-732", "T1565.001",
  "Any gitolite user can push to the repository.",
  "Grant write per team groups.")
R("GTL-003", "gitolite", "medium", "access", "Repository exposed to daemon/gitweb (anonymous read)",
  "CWE-200", "T1213.003",
  "'R = daemon' / 'R = gitweb' or 'R = @all' with daemon publishes the repo to unauthenticated "
  "git:// or web readers.",
  "Remove daemon/gitweb readers for non-public repositories.")
R("GTL-004", "gitolite", "critical", "access", "gitolite-admin writable by @all or broad group",
  "CWE-269", "T1078",
  "Write access to gitolite-admin is full control of the server (keys, rules, and often code exec).",
  "Restrict gitolite-admin RW+ to named administrators.")
R("GTL-005", "gitolite", "medium", "access", "Wildcard repo creation open to @all (C = @all)",
  "CWE-269", "T1136",
  "Any user can create arbitrarily named repositories.",
  "Restrict C to trusted groups.")
R("GTL-006", "gitolite", "high", "rce", "GIT_CONFIG_KEYS allows any key",
  "CWE-94", "T1059",
  ".gitolite.rc GIT_CONFIG_KEYS = '.*' lets admins of wild repos set core.hooksPath, "
  "core.sshCommand etc. → command execution as the git user.",
  "Set GIT_CONFIG_KEYS to a narrow list (e.g. 'gitweb\\.(owner|description|category)').")
R("GTL-007", "gitolite", "medium", "perms", "UMASK makes repositories world-readable",
  "CWE-276", "T1005",
  "UMASK 0022/0002 makes all repositories readable by every local user.",
  "Use UMASK => 0077 (or 0027 if gitweb/daemon run under a shared group).")
R("GTL-008", "gitolite", "medium", "rce", "Risky gitolite features enabled",
  "CWE-250", "T1059",
  "ENABLE includes 'Shell', 'sudo', 'create' or 'D' — shell access or delegated destructive commands.",
  "Remove the feature unless strictly needed; audit who is listed for Shell.")
R("GTL-009", "gitolite", "high", "rce", "LOCAL_CODE loaded from the admin repo",
  "CWE-94", "T1505",
  "LOCAL_CODE => \"$rc{GL_ADMIN_BASE}/local\" executes code pushed to gitolite-admin; any admin-repo "
  "writer gains a shell.",
  "Point LOCAL_CODE at a root-owned directory outside the admin repo.")
R("GTL-010", "gitolite", "low", "audit", "Gitolite log disabled",
  "CWE-778", "T1562",
  "LOG_DEST / GL_LOGFILE is empty or 'none'.",
  "Keep the default log (~/.gitolite/logs) or LOG_DEST => 'syslog,normal'.")
