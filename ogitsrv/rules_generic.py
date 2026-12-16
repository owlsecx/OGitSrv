from __future__ import annotations

from .finding_model import R

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE — GENERIC
# ═══════════════════════════════════════════════════════════════


R("GEN-001", "generic", "high", "perms", "Config containing secrets is world-readable",
  "CWE-732", "T1552.001",
  "Any local user can read secrets/tokens/passwords from the file.",
  "chmod 0640 (app.ini, owner root group git) or 0600 (gitlab.rb, gitlab-secrets.json).")
R("GEN-002", "generic", "critical", "perms", "Config file is world-writable",
  "CWE-732", "T1222",
  "Any local user can alter the server configuration (e.g. enable hooks, change auth).",
  "chmod o-w and verify ownership.")
R("GEN-003", "generic", "medium", "perms", "Config file is group-writable",
  "CWE-732", "T1222",
  "Members of the owning group can change configuration.",
  "chmod g-w unless the service must write (Gitea installer only).")
R("GEN-004", "generic", "medium", "perms", "Config owned by unexpected unprivileged user",
  "CWE-282", "T1222",
  "The file is owned by a non-root, non-service account that could modify it.",
  "chown root:<service-group>.")
R("GEN-005", "generic", "info", "parse", "File could not be classified or parsed",
  "CWE-1059", "T1592",
  "OGitSrv could not recognise the file type; pass --type to force a parser.",
  "Use --type gitea|gitlab|gitolite|gitolite-rc|gitdaemon|cgit.")
R("GEN-006", "generic", "high", "perms", "Secrets file world/group readable",
  "CWE-732", "T1552.001",
  "gitlab-secrets.json, Gitea secret/token URI files or similar key files are readable beyond the owner.",
  "chmod 0600 / 0400.")
