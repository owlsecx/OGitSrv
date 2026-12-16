from __future__ import annotations

from .finding_model import R

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE — GIT-DAEMON
# ═══════════════════════════════════════════════════════════════


R("GDM-001", "gitdaemon", "high", "exposure", "git-daemon --export-all",
  "CWE-200", "T1213.003",
  "--export-all serves every repository under the path, ignoring git-daemon-export-ok markers.",
  "Remove --export-all and touch git-daemon-export-ok only in public repositories.")
R("GDM-002", "gitdaemon", "critical", "access", "Anonymous push enabled (receive-pack)",
  "CWE-306", "T1565.001",
  "--enable=receive-pack lets anyone on the network push to exported repositories over the "
  "unauthenticated git:// protocol.",
  "Never enable receive-pack on git-daemon; push over SSH or HTTPS.")
R("GDM-003", "gitdaemon", "medium", "exposure", "No --base-path / --strict-paths",
  "CWE-22", "T1005",
  "Without --base-path and --strict-paths clients may request arbitrary repository paths on the host.",
  "Use --base-path=/srv/git --strict-paths with an explicit directory whitelist.")
R("GDM-004", "gitdaemon", "low", "exposure", "--informative-errors",
  "CWE-209", "T1592",
  "Detailed errors reveal which paths exist on the server.",
  "Remove --informative-errors.")
R("GDM-005", "gitdaemon", "low", "dos", "upload-archive enabled",
  "CWE-400", "T1499",
  "--enable=upload-archive allows anonymous clients to make the server build archives (CPU/IO).",
  "Disable upload-archive unless needed.")
R("GDM-006", "gitdaemon", "medium", "transport", "git:// listens on all interfaces",
  "CWE-319", "T1557",
  "git-daemon has no authentication or encryption; listening on all interfaces exposes "
  "content to tampering in transit.",
  "Bind --listen to a specific address or prefer HTTPS smart-HTTP for public read access.")
R("GDM-007", "gitdaemon", "high", "privilege", "git-daemon runs as root",
  "CWE-250", "T1068",
  "The unit/xinetd service runs as root and no --user/--group drop is configured.",
  "Run as a dedicated unprivileged user (User=gitdaemon or --user=nobody --group=nogroup).")
R("GDM-008", "gitdaemon", "low", "dos", "No connection limit",
  "CWE-770", "T1499",
  "--max-connections is 0 or not set, allowing connection floods.",
  "Set --max-connections=32 (or appropriate) and --timeout/--init-timeout.")
R("GDM-009", "gitdaemon", "low", "exposure", "--user-path serves home directories",
  "CWE-200", "T1005",
  "--user-path exposes ~user/public_git (or the given subdir) of every account.",
  "Remove --user-path unless every user understands the exposure.")
R("GDM-010", "gitdaemon", "low", "dos", "No --timeout / --init-timeout",
  "CWE-400", "T1499",
  "Idle connections are never closed.",
  "Set --timeout=60 --init-timeout=10.")
