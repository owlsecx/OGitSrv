from __future__ import annotations

from .finding_model import R

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE — CGIT
# ═══════════════════════════════════════════════════════════════


R("CGT-001", "cgit", "medium", "transport", "Clone URLs advertise plain HTTP / git://",
  "CWE-319", "T1557",
  "clone-url / clone-prefix uses http:// or git:// — users clone over unauthenticated channels.",
  "Advertise https:// and ssh:// clone URLs.")
R("CGT-002", "cgit", "medium", "exposure", "enable-git-config=1",
  "CWE-15", "T1565",
  "Per-repo git config can set cgit options (including filters) — repo writers control cgit.",
  "Set enable-git-config=0.")
R("CGT-003", "cgit", "high", "exposure", "scan-path covers system or home directories",
  "CWE-552", "T1005",
  "scan-path=/, /home, /root or /var exposes every repository-like directory found.",
  "Scan only a dedicated tree such as /srv/git/public.")
R("CGT-004", "cgit", "high", "rce", "enable-filter-overrides=1",
  "CWE-94", "T1059",
  "Repositories may override filters — repo config can make cgit execute arbitrary commands.",
  "Set enable-filter-overrides=0.")
R("CGT-005", "cgit", "low", "rce", "External filters configured",
  "CWE-78", "T1059",
  "source-filter / about-filter / email-filter / auth-filter run external programs on "
  "attacker-supplied content; keep them reviewed and sandboxed.",
  "Use lua: filters or audited scripts owned by root, mode 0755.")
R("CGT-006", "cgit", "low", "dos", "Caching disabled",
  "CWE-400", "T1499",
  "cache-size=0 makes every request regenerate pages (expensive log/blame).",
  "Set cache-size=1000 and a cache-root on local disk.")
R("CGT-007", "cgit", "low", "dos", "Snapshots for all formats enabled",
  "CWE-400", "T1499",
  "snapshots=all lets anonymous users request tar.gz/xz/zstd/zip of any commit.",
  "Limit snapshots to tar.gz or disable.")
R("CGT-008", "cgit", "low", "privacy", "Author e-mails displayed",
  "CWE-359", "T1589",
  "noplainemail=0 shows committer e-mail addresses.",
  "Set noplainemail=1.")
R("CGT-009", "cgit", "low", "dos", "No max-blob-size",
  "CWE-400", "T1499",
  "Large blobs are rendered without limit.",
  "Set max-blob-size=512 (KiB).")
R("CGT-010", "cgit", "low", "exposure", "Dumb HTTP clone enabled",
  "CWE-200", "T1213.003",
  "enable-http-clone=1 serves objects for every listed repo through cgit's dumb HTTP endpoint.",
  "Set enable-http-clone=0 and serve git via git-http-backend with auth.")
