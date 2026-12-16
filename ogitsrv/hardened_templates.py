from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


TEMPLATE_GITEA = """; ──────────────────────────────────────────────────────────────
; OGitSrv hardened baseline — Gitea / Forgejo app.ini
; Generate secrets:  gitea generate secret SECRET_KEY > /etc/gitea/secret_key
;                    gitea generate secret INTERNAL_TOKEN > /etc/gitea/internal_token
;                    gitea generate secret JWT_SECRET > /etc/gitea/jwt_secret
;                    gitea generate secret LFS_JWT_SECRET > /etc/gitea/lfs_jwt_secret
; Permissions:       chown root:git /etc/gitea/app.ini && chmod 0640 /etc/gitea/app.ini
;                    chmod 0400 /etc/gitea/*secret* /etc/gitea/internal_token
; ──────────────────────────────────────────────────────────────
APP_NAME = Git
RUN_MODE = prod
RUN_USER = git

[server]
PROTOCOL               = http
HTTP_ADDR              = 127.0.0.1
HTTP_PORT              = 3000
ROOT_URL               = https://git.example.com/
DOMAIN                 = git.example.com
OFFLINE_MODE           = true
ENABLE_PPROF           = false
LFS_START_SERVER       = true
LFS_JWT_SECRET_URI     = file:/etc/gitea/lfs_jwt_secret
START_SSH_SERVER       = false
DISABLE_SSH            = false
SSH_DOMAIN             = git.example.com
MINIMUM_KEY_SIZE_CHECK = true
; if START_SSH_SERVER = true:
; SSH_LISTEN_HOST        = 192.0.2.10
; SSH_SERVER_CIPHERS     = chacha20-poly1305@openssh.com, aes256-gcm@openssh.com, aes128-gcm@openssh.com
; SSH_SERVER_KEY_EXCHANGES = curve25519-sha256, ecdh-sha2-nistp384
; SSH_SERVER_MACS        = hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com

[ssh.minimum_key_sizes]
ED25519 = 256
ECDSA   = 256
RSA     = 3072
DSA     = -1

[security]
INSTALL_LOCK                    = true
SECRET_KEY_URI                  = file:/etc/gitea/secret_key
INTERNAL_TOKEN_URI              = file:/etc/gitea/internal_token
DISABLE_GIT_HOOKS               = true
DISABLE_WEBHOOKS                = false
MIN_PASSWORD_LENGTH             = 12
PASSWORD_COMPLEXITY             = lower,upper,digit
PASSWORD_CHECK_PWN              = true
PASSWORD_HASH_ALGO              = pbkdf2_hi
LOGIN_REMEMBER_DAYS             = 14
CSRF_COOKIE_HTTP_ONLY           = true
TWO_FACTOR_AUTH                 = enforced
REVERSE_PROXY_TRUSTED_PROXIES   = 127.0.0.1/32

[service]
DISABLE_REGISTRATION              = true
REQUIRE_SIGNIN_VIEW               = true
REGISTER_EMAIL_CONFIRM            = true
ENABLE_CAPTCHA                    = true
EMAIL_DOMAIN_ALLOWLIST            = example.com
DEFAULT_KEEP_EMAIL_PRIVATE        = true
DEFAULT_ALLOW_CREATE_ORGANIZATION = false
DEFAULT_USER_VISIBILITY           = limited
DEFAULT_ORG_VISIBILITY            = limited
ENABLE_BASIC_AUTHENTICATION       = false
ENABLE_REVERSE_PROXY_AUTHENTICATION = false

[service.explore]
REQUIRE_SIGNIN_VIEW = true
DISABLE_USERS_PAGE  = true

[repository]
DEFAULT_PRIVATE         = private
FORCE_PRIVATE           = false
ENABLE_PUSH_CREATE_USER = false
ENABLE_PUSH_CREATE_ORG  = false

[webhook]
ALLOWED_HOST_LIST = external
SKIP_TLS_VERIFY   = false

[migrations]
ALLOW_LOCALNETWORKS = false
BLOCKED_DOMAINS     = localhost, *.internal, *.local

[mirror]
MIN_INTERVAL     = 10m
DEFAULT_INTERVAL = 8h

[session]
PROVIDER      = db
COOKIE_SECURE = true
SAME_SITE     = lax

[cors]
ENABLED = false

[api]
ENABLE_SWAGGER = false

[metrics]
ENABLED = false
; TOKEN = <random bearer token> if enabled

[oauth2]
JWT_SECRET_URI = file:/etc/gitea/jwt_secret

[oauth2_client]
ENABLE_AUTO_REGISTRATION = false
ACCOUNT_LINKING          = login

[openid]
ENABLE_OPENID_SIGNIN = false
ENABLE_OPENID_SIGNUP = false

[ui]
SHOW_USER_EMAIL = false

[actions]
ENABLED             = true
DEFAULT_ACTIONS_URL = self

[database]
DB_TYPE  = postgres
HOST     = /run/postgresql
SSL_MODE = verify-full

[mailer]
ENABLED     = true
PROTOCOL    = smtps
SKIP_VERIFY = false

[log]
MODE              = console, file
LEVEL             = Info
ENABLE_ACCESS_LOG = true
"""

TEMPLATE_GITLAB = """# ──────────────────────────────────────────────────────────────
# OGitSrv hardened snippet — /etc/gitlab/gitlab.rb  (chmod 0600 root:root)
# Apply with: gitlab-ctl reconfigure
# ──────────────────────────────────────────────────────────────
external_url 'https://gitlab.example.com'
registry_external_url 'https://registry.example.com'
letsencrypt['enable'] = true

nginx['redirect_http_to_https'] = true
nginx['ssl_protocols'] = "TLSv1.2 TLSv1.3"
nginx['hsts_max_age'] = 63072000
nginx['hsts_include_subdomains'] = true

gitlab_rails['store_initial_root_password'] = false
gitlab_rails['gitlab_default_can_create_group'] = false
gitlab_rails['usage_ping_enabled'] = false
gitlab_rails['session_expire_delay'] = 1440
gitlab_rails['trusted_proxies'] = ['10.0.0.5/32']
gitlab_rails['monitoring_whitelist'] = ['127.0.0.0/8', '10.0.0.20/32']

# SSRF protection (keep false; allow-list only what integrations must reach)
gitlab_rails['allow_local_requests_from_web_hooks_and_services'] = false
gitlab_rails['allow_local_requests_from_system_hooks'] = false
# gitlab_rails['outbound_local_requests_allowlist'] = ['ci.internal.example.com']
gitlab_rails['import_sources'] = ['github', 'gitlab_project']

gitlab_rails['rack_attack_git_basic_auth'] = {
  'enabled' => true,
  'ip_whitelist' => ["127.0.0.1"],
  'maxretry' => 10,
  'findtime' => 60,
  'bantime' => 3600
}

# OmniAuth
gitlab_rails['omniauth_block_auto_created_users'] = true
gitlab_rails['omniauth_auto_link_user'] = false

# SMTP over TLS with verification
gitlab_rails['smtp_enable'] = true
gitlab_rails['smtp_tls'] = true
gitlab_rails['smtp_openssl_verify_mode'] = 'peer'

# LDAP — always TLS
# gitlab_rails['ldap_servers'] = { 'main' => { 'encryption' => 'simple_tls',
#   'verify_certificates' => true, ... } }

# Data stores on loopback / unix sockets
postgresql['listen_address'] = nil
postgresql['trust_auth_cidr_addresses'] = ['127.0.0.1/32']
redis['bind'] = '127.0.0.1'
prometheus['listen_address'] = 'localhost:9090'
node_exporter['listen_address'] = 'localhost:9100'

# UI settings to enforce after reconfigure (Admin > Settings):
#   Sign-up restrictions: disabled or admin approval + allowed domains
#   Sign-in restrictions: Require 2FA for all users
#   Visibility: default project/snippet/group = Private, restrict Public
#   Network: enable user & IP rate limits
"""

TEMPLATE_GITOLITE = """# ──────────────────────────────────────────────────────────────
# OGitSrv hardened baseline — gitolite
# ──────────────────────────────────────────────────────────────
# ~/.gitolite.rc (excerpt)
%RC = (
    UMASK           =>  0077,
    GIT_CONFIG_KEYS =>  'gitweb\\.(owner|description|category)',
    LOG_EXTRA       =>  1,
    ROLES => { READERS => 1, WRITERS => 1, },
    # LOCAL_CODE    =>  "/etc/gitolite/local",     # root-owned, not in gitolite-admin
    ENABLE => [
        'help', 'desc', 'info', 'perms', 'writable',
        'ssh-authkeys', 'git-config', 'daemon', 'gitweb',
    ],
);

# conf/gitolite.conf
@admins     = alice bob
@developers = carol dave

repo gitolite-admin
    RW+     =   @admins

repo product/..*
    C       =   @admins
    RW+     =   @admins
    -   main  = @developers
    RW      =   @developers
    R       =   @readers
"""

TEMPLATE_DAEMON = """# ──────────────────────────────────────────────────────────────
# OGitSrv hardened baseline — /etc/systemd/system/git-daemon.service
# Read-only public mirrors only; push via SSH/HTTPS.
# Mark each public repo with: touch <repo>.git/git-daemon-export-ok
# ──────────────────────────────────────────────────────────────
[Unit]
Description=Git daemon (read-only, public repositories)
After=network.target

[Service]
User=gitdaemon
Group=gitdaemon
ExecStart=/usr/bin/git daemon --reuseaddr --base-path=/srv/git/public --strict-paths \\
    --listen=192.0.2.10 --max-connections=32 --timeout=60 --init-timeout=10 \\
    --disable=receive-pack --forbid-override=receive-pack /srv/git/public
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/srv/git/public
PrivateTmp=true

[Install]
WantedBy=multi-user.target
"""

TEMPLATE_CGIT = """# ──────────────────────────────────────────────────────────────
# OGitSrv hardened baseline — /etc/cgitrc
# ──────────────────────────────────────────────────────────────
cache-root=/var/cache/cgit
cache-size=1000
max-blob-size=512
max-repo-count=100
enable-git-config=0
enable-filter-overrides=0
enable-http-clone=0
enable-index-owner=0
noplainemail=1
snapshots=tar.gz
source-filter=/usr/lib/cgit/filters/syntax-highlighting.py
about-filter=/usr/lib/cgit/filters/about-formatting.sh
clone-url=https://git.example.com/$CGIT_REPO_URL ssh://git@git.example.com/$CGIT_REPO_URL
section-from-path=1
scan-path=/srv/git/public
"""

TEMPLATES = {"gitea": TEMPLATE_GITEA, "gitlab": TEMPLATE_GITLAB, "gitolite": TEMPLATE_GITOLITE,
             "gitdaemon": TEMPLATE_DAEMON, "cgit": TEMPLATE_CGIT}
