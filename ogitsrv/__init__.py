# OGitSrv — Self-Hosted Git Server Auditor
# Audits self-hosted Git server configurations off disk (read-only):
# Gitea, Forgejo, GitLab Omnibus, gitolite, git-daemon and cgit. Parsers
# build a model, then per-server rule catalogues check exposure, auth,
# registration, SSH/HTTP access, secrets and file permissions. Findings
# map to CWE / MITRE ATT&CK with a score, an A–F grade, hardened
# templates and TXT / MD / JSON / CSV / SARIF export. Standard library
# only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

# The per-server rule catalogues register themselves into the shared
# RULES table as a side effect of being imported. Import them here (in
# source order) so the catalogue is fully populated before any audit,
# --list-rules or --explain runs.
from . import (  # noqa: E402,F401
    rules_gitea,
    rules_gitlab,
    rules_gitolite,
    rules_gitdaemon,
    rules_cgit,
    rules_generic,
)
