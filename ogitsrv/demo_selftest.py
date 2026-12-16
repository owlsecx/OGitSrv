from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
import json
import os
import shutil
import tempfile

from .audit_driver import audit_paths
from .exports import report_to_csv, report_to_md, report_to_sarif

# ═══════════════════════════════════════════════════════════════
# DEMO — INSECURE SAMPLES & SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_GITEA = """APP_NAME = Demo Gitea
RUN_MODE = dev

[server]
PROTOCOL         = http
HTTP_ADDR        = 0.0.0.0
ROOT_URL         = http://git.demo.example/
ENABLE_PPROF     = true
LFS_START_SERVER = true
LFS_JWT_SECRET   = shortjwt
START_SSH_SERVER = true
SSH_SERVER_CIPHERS = aes128-cbc, arcfour, aes256-ctr
SSH_SERVER_MACS    = hmac-md5, hmac-sha2-256
MINIMUM_KEY_SIZE_CHECK = false

[security]
INSTALL_LOCK      = false
SECRET_KEY        = changeme
INTERNAL_TOKEN    = abc123abc123
DISABLE_GIT_HOOKS = false
MIN_PASSWORD_LENGTH = 6

[service]
DISABLE_REGISTRATION   = false
REQUIRE_SIGNIN_VIEW    = false
ENABLE_CAPTCHA         = false
ENABLE_REVERSE_PROXY_AUTHENTICATION = true

[repository]
DEFAULT_PRIVATE         = public
ENABLE_PUSH_CREATE_USER = true

[webhook]
ALLOWED_HOST_LIST = *
SKIP_TLS_VERIFY   = true

[migrations]
ALLOW_LOCALNETWORKS = true
ALLOWED_DOMAINS     = *, file:///srv

[session]
COOKIE_SECURE = false
SAME_SITE     = none

[cors]
ENABLED           = true
ALLOW_DOMAIN      = *
ALLOW_CREDENTIALS = true

[database]
DB_TYPE  = postgres
HOST     = 10.0.0.12:5432
PASSWD   = SuperSecretDbPass1
SSL_MODE = disable

[log]
LEVEL = Debug

[metrics]
ENABLED = true
"""

_DEMO_GITEA_EXTRA = """
[security]
REVERSE_PROXY_TRUSTED_PROXIES = *
"""

_DEMO_GITLAB = """external_url 'http://gitlab.demo.example'
registry_external_url 'http://registry.demo.example'
gitlab_rails['gitlab_signup_enabled'] = true
gitlab_rails['initial_root_password'] = "Password123!"
gitlab_rails['store_initial_root_password'] = true
gitlab_rails['require_two_factor_authentication'] = false
gitlab_rails['allow_local_requests_from_web_hooks_and_services'] = true
gitlab_rails['outbound_local_requests_allowlist'] = ['0.0.0.0/0']
gitlab_rails['monitoring_whitelist'] = ['0.0.0.0/0']
gitlab_rails['trusted_proxies'] = ['0.0.0.0/0']
gitlab_rails['smtp_enable'] = true
gitlab_rails['smtp_password'] = "smtp-pass-1234"
gitlab_rails['smtp_openssl_verify_mode'] = 'none'
gitlab_rails['rack_attack_git_basic_auth'] = {
  'enabled' => false,
  'maxretry' => 10
}
gitlab_rails['ldap_enabled'] = true
gitlab_rails['ldap_servers'] = YAML.load <<-EOS
  main:
    label: 'LDAP'
    host: 'ldap.demo.example'
    port: 389
    encryption: 'plain'
    password: 'ldapbind-secret'
EOS
nginx['ssl_protocols'] = "TLSv1 TLSv1.1 TLSv1.2"
nginx['custom_gitlab_server_config'] = "add_header Access-Control-Allow-Origin *;"
postgresql['listen_address'] = '*'
postgresql['trust_auth_cidr_addresses'] = ['127.0.0.1/32', '10.0.0.0/8']
redis['bind'] = '0.0.0.0'
prometheus['listen_address'] = '0.0.0.0:9090'
gitlab_workhorse['pprof_listen_addr'] = "0.0.0.0:6060"
"""

_DEMO_GITOLITE = """@devs = alice bob
repo gitolite-admin
    RW+ = @all
repo testing
    RW+ = @all
repo public-docs
    R   = @all daemon
repo CREATOR/..*
    C   = @all
"""

_DEMO_GITOLITE_RC = """%RC = (
    UMASK           =>  0022,
    GIT_CONFIG_KEYS =>  '.*',
    LOCAL_CODE      =>  "$rc{GL_ADMIN_BASE}/local",
    ENABLE => [
        'help', 'desc', 'info',
        'Shell alice',
        'D',
    ],
);
"""

_DEMO_DAEMON = """[Unit]
Description=Git Daemon

[Service]
ExecStart=/usr/bin/git daemon --reuseaddr --export-all --enable=receive-pack \\
    --informative-errors /srv/git
User=root

[Install]
WantedBy=multi-user.target
"""

_DEMO_CGIT = """cache-size=0
scan-path=/home
enable-git-config=1
enable-filter-overrides=1
clone-url=http://git.demo.example/$CGIT_REPO_URL git://git.demo.example/$CGIT_REPO_URL
snapshots=all
source-filter=/usr/local/bin/highlight.sh
"""

_DEMO_FILES = [
    ("gitea/app.ini", _DEMO_GITEA + _DEMO_GITEA_EXTRA, 0o666),
    ("gitlab/gitlab.rb", _DEMO_GITLAB, 0o644),
    ("gitolite/conf/gitolite.conf", _DEMO_GITOLITE, 0o644),
    ("gitolite/.gitolite.rc", _DEMO_GITOLITE_RC, 0o644),
    ("systemd/git-daemon.service", _DEMO_DAEMON, 0o644),
    ("cgit/cgitrc", _DEMO_CGIT, 0o644),
]

DEMO_EXPECTED = [
    "GTE-001", "GTE-002", "GTE-003", "GTE-004", "GTE-005", "GTE-006", "GTE-010", "GTE-012",
    "GTE-014", "GTE-016", "GTE-017", "GTE-018", "GTE-019", "GTE-020", "GTE-021", "GTE-022",
    "GTE-023", "GTE-025", "GTE-026", "GTE-028", "GTE-029", "GTE-031", "GTE-034", "GTE-035",
    "GTE-040", "GTE-041", "GTE-044", "GTE-051",
    "GLB-001", "GLB-002", "GLB-003", "GLB-004", "GLB-005", "GLB-006", "GLB-007", "GLB-010",
    "GLB-011", "GLB-012", "GLB-013", "GLB-014", "GLB-015", "GLB-016", "GLB-017", "GLB-020",
    "GLB-021", "GLB-023", "GLB-024", "GLB-027", "GLB-028",
    "GTL-001", "GTL-003", "GTL-004", "GTL-005", "GTL-006", "GTL-007", "GTL-008", "GTL-009",
    "GDM-001", "GDM-002", "GDM-003", "GDM-004", "GDM-006", "GDM-007", "GDM-008",
    "CGT-001", "CGT-002", "CGT-003", "CGT-004", "CGT-005", "CGT-006", "CGT-007",
    "GEN-002",
]

_DEMO_SECRETS = ["changeme", "abc123abc123", "SuperSecretDbPass1", "Password123!",
                 "smtp-pass-1234", "ldapbind-secret", "shortjwt"]

def run_demo() -> Tuple[Dict[str, Any], List[str], List[str]]:
    """Write insecure samples to a temp dir, audit them, verify detections + masking."""
    tmp = tempfile.mkdtemp(prefix="ogitsrv-demo-")
    try:
        for rel, body, mode in _DEMO_FILES:
            fp = Path(tmp) / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(body, encoding="utf-8")
            os.chmod(fp, mode)
        rep = audit_paths([tmp])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    got = {f["rule"] for f in rep["findings"]}
    missed = [r for r in DEMO_EXPECTED if r not in got]
    blob = json.dumps(rep) + report_to_sarif(rep) + report_to_csv(rep) + report_to_md(rep)
    leaks = [s for s in _DEMO_SECRETS if s in blob]
    for f in rep["findings"]:
        f["file"] = f["file"].replace(tmp, "<demo>")
    for f in rep["files"]:
        f["path"] = f["path"].replace(tmp, "<demo>")
    rep["targets"] = ["<demo>"]
    return rep, missed, leaks
