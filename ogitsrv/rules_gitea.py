from __future__ import annotations

from .finding_model import R

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE — GITEA / FORGEJO
# ═══════════════════════════════════════════════════════════════


R("GTE-001", "gitea", "critical", "install", "INSTALL_LOCK is false — web installer exposed",
  "CWE-1188", "T1190",
  "With [security] INSTALL_LOCK=false (or unset) the /install wizard stays reachable. Anyone "
  "who reaches the instance can re-run setup, point it at their own database and create the "
  "first administrator account.",
  "Set [security] INSTALL_LOCK = true immediately after the initial installation.")
R("GTE-002", "gitea", "critical", "secrets", "SECRET_KEY missing, default or weak",
  "CWE-1391", "T1606",
  "SECRET_KEY encrypts 2FA secrets, OAuth tokens and remember-me cookies. An empty, short, "
  "low-entropy or well-known default key lets an attacker forge cookies or decrypt stored "
  "secrets.",
  "Generate a key with `gitea generate secret SECRET_KEY` and store it via SECRET_KEY_URI = "
  "file:/etc/gitea/secret_key (mode 0400).")
R("GTE-003", "gitea", "high", "secrets", "INTERNAL_TOKEN weak or stored inline",
  "CWE-798", "T1552.001",
  "INTERNAL_TOKEN authenticates the SSH hook/serv commands to the internal API. A weak or "
  "leaked token allows bypassing repository permission checks via the private API.",
  "Regenerate with `gitea generate secret INTERNAL_TOKEN` and use INTERNAL_TOKEN_URI = "
  "file:/etc/gitea/internal_token instead of an inline value.")
R("GTE-004", "gitea", "high", "registration", "Open self-registration enabled",
  "CWE-284", "T1136",
  "[service] DISABLE_REGISTRATION is false (the Gitea default). Anyone can create an account, "
  "gaining access to every 'limited'/'internal' repository and to the API surface.",
  "Set [service] DISABLE_REGISTRATION = true, or ALLOW_ONLY_EXTERNAL_REGISTRATION = true with "
  "a trusted IdP.")
R("GTE-005", "gitea", "medium", "visibility", "Anonymous browsing allowed (REQUIRE_SIGNIN_VIEW=false)",
  "CWE-200", "T1213.003",
  "Unauthenticated visitors can browse explore pages, user lists, public repositories and "
  "issues. On internal servers this leaks source code and organisation structure.",
  "Set [service] REQUIRE_SIGNIN_VIEW = true (or 'expensive' on Gitea 1.23+ as a minimum).")
R("GTE-006", "gitea", "medium", "registration", "Registration open without CAPTCHA",
  "CWE-804", "T1136",
  "Self-registration is enabled but ENABLE_CAPTCHA is false. Bots can mass-create accounts for "
  "spam, abuse of Actions runners or credential stuffing.",
  "Set [service] ENABLE_CAPTCHA = true with CAPTCHA_TYPE = hcaptcha/recaptcha/turnstile, or close "
  "registration.")
R("GTE-007", "gitea", "medium", "registration", "Registration does not require e-mail confirmation",
  "CWE-287", "T1136",
  "REGISTER_EMAIL_CONFIRM=false lets users register with addresses they do not own, enabling "
  "impersonation and bypassing domain allow-lists.",
  "Set [service] REGISTER_EMAIL_CONFIRM = true and configure [mailer].")
R("GTE-008", "gitea", "medium", "registration", "No sign-up domain allow-list",
  "CWE-284", "T1136",
  "Registration is open and EMAIL_DOMAIN_ALLOWLIST (formerly EMAIL_DOMAIN_WHITELIST) is empty, "
  "so any e-mail domain may sign up.",
  "Set [service] EMAIL_DOMAIN_ALLOWLIST = example.com,corp.example.com.")
R("GTE-009", "gitea", "low", "registration", "New users may create organisations by default",
  "CWE-269", "T1136",
  "DEFAULT_ALLOW_CREATE_ORGANIZATION=true lets every new account create organisations, which can "
  "be used to impersonate teams.",
  "Set [service] DEFAULT_ALLOW_CREATE_ORGANIZATION = false.")
R("GTE-010", "gitea", "medium", "visibility", "New repositories default to public",
  "CWE-276", "T1213.003",
  "[repository] DEFAULT_PRIVATE = public creates repositories publicly unless the user notices "
  "the checkbox; accidental code exposure is common.",
  "Set [repository] DEFAULT_PRIVATE = private (and FORCE_PRIVATE = true on internal servers).")
R("GTE-011", "gitea", "low", "visibility", "Users / organisations default to public visibility",
  "CWE-276", "T1589",
  "DEFAULT_USER_VISIBILITY or DEFAULT_ORG_VISIBILITY is public, exposing member lists and "
  "profile data to anonymous visitors.",
  "Set [service] DEFAULT_USER_VISIBILITY = limited and DEFAULT_ORG_VISIBILITY = limited.")
R("GTE-012", "gitea", "high", "transport", "Web UI served over plain HTTP",
  "CWE-319", "T1557",
  "ROOT_URL uses http:// (or PROTOCOL=http on a non-loopback HTTP_ADDR) so passwords, tokens, "
  "session cookies and git-over-HTTP credentials cross the network in clear text.",
  "Terminate TLS (PROTOCOL = https with CERT_FILE/KEY_FILE, ENABLE_ACME, or a reverse proxy) "
  "and set ROOT_URL = https://git.example.com/.")
R("GTE-013", "gitea", "high", "transport", "Obsolete TLS version allowed",
  "CWE-327", "T1557",
  "[server] SSL_MIN_VERSION allows TLS 1.0/1.1 which are deprecated (RFC 8996).",
  "Set [server] SSL_MIN_VERSION = TLSv1.2 (or TLSv1.3).")
R("GTE-014", "gitea", "critical", "ssrf", "Webhooks may target any host (ALLOWED_HOST_LIST=*)",
  "CWE-918", "T1090",
  "[webhook] ALLOWED_HOST_LIST = * (or 'all') allows any user with repo admin rights to make "
  "the server send requests to loopback, link-local (169.254.169.254 cloud metadata) and "
  "internal networks — a classic SSRF pivot.",
  "Set [webhook] ALLOWED_HOST_LIST = external (default) or an explicit list of hostnames.")
R("GTE-015", "gitea", "high", "ssrf", "Webhook allow-list includes private / loopback ranges",
  "CWE-918", "T1090",
  "ALLOWED_HOST_LIST contains 'private', 'loopback' or RFC1918 CIDRs, letting webhooks reach "
  "internal services.",
  "Restrict ALLOWED_HOST_LIST to 'external' plus the specific internal hosts you trust.")
R("GTE-016", "gitea", "medium", "ssrf", "Webhook TLS verification disabled",
  "CWE-295", "T1557",
  "[webhook] SKIP_TLS_VERIFY = true sends webhook payloads (often with secrets) to endpoints "
  "without certificate validation.",
  "Set [webhook] SKIP_TLS_VERIFY = false and trust internal CAs via the system store.")
R("GTE-017", "gitea", "high", "ssrf", "Migrations may fetch from local networks",
  "CWE-918", "T1090",
  "[migrations] ALLOW_LOCALNETWORKS = true lets users 'migrate' or mirror from 127.0.0.1 and "
  "internal hosts, reading internal Git/HTTP services and probing the network.",
  "Set [migrations] ALLOW_LOCALNETWORKS = false and use ALLOWED_DOMAINS for trusted sources.")
R("GTE-018", "gitea", "high", "ssrf", "Migration/mirror allow-list permits local paths or wildcard",
  "CWE-73", "T1005",
  "[migrations] ALLOWED_DOMAINS contains '*', localhost, file:// or absolute paths, or "
  "[repository] allows importing from local server paths — users can clone arbitrary "
  "directories on the server.",
  "Remove wildcard/local entries; keep BLOCKED_DOMAINS for internal names and never grant "
  "'allow import local' to non-admins.")
R("GTE-019", "gitea", "critical", "rce", "Git hooks editable by users (DISABLE_GIT_HOOKS=false)",
  "CWE-94", "T1059",
  "With DISABLE_GIT_HOOKS=false any user granted 'may create git hooks' can run arbitrary shell "
  "commands as the Gitea service account.",
  "Set [security] DISABLE_GIT_HOOKS = true (default since 1.13).")
R("GTE-020", "gitea", "high", "debug", "pprof profiling endpoint enabled",
  "CWE-215", "T1592",
  "[server] ENABLE_PPROF = true starts a Go pprof listener exposing heap, goroutines and command "
  "line, and allows CPU-exhaustion profiling requests.",
  "Set [server] ENABLE_PPROF = false in production.")
R("GTE-021", "gitea", "medium", "debug", "Verbose / debug logging or dev RUN_MODE",
  "CWE-532", "T1552",
  "RUN_MODE=dev, [log] LEVEL=Trace/Debug or [database] LOG_SQL=true writes SQL, tokens and "
  "request details to logs and enables developer behaviour.",
  "Use RUN_MODE = prod, [log] LEVEL = Info and [database] LOG_SQL = false.")
R("GTE-022", "gitea", "high", "session", "Session cookie not marked Secure",
  "CWE-614", "T1539",
  "[session] COOKIE_SECURE = false (or unset with an http ROOT_URL) lets browsers send the "
  "session cookie over HTTP where it can be sniffed.",
  "Set [session] COOKIE_SECURE = true (requires HTTPS).")
R("GTE-023", "gitea", "medium", "session", "Session cookie SameSite=None",
  "CWE-1275", "T1539",
  "[session] SAME_SITE = none sends session cookies on cross-site requests, widening CSRF "
  "exposure.",
  "Set [session] SAME_SITE = lax (default) or strict.")
R("GTE-024", "gitea", "low", "session", "Long remember-me lifetime",
  "CWE-613", "T1539",
  "[security] LOGIN_REMEMBER_DAYS is very large; stolen remember cookies stay valid for months.",
  "Set LOGIN_REMEMBER_DAYS = 7 to 30.")
R("GTE-025", "gitea", "high", "auth", "Reverse-proxy header authentication trusts everyone",
  "CWE-290", "T1556",
  "ENABLE_REVERSE_PROXY_AUTHENTICATION is on and REVERSE_PROXY_TRUSTED_PROXIES is '*' or "
  "wide — any client that reaches Gitea directly can spoof X-WEBAUTH-USER and log in as any user.",
  "Restrict REVERSE_PROXY_TRUSTED_PROXIES to the proxy IPs and bind Gitea to localhost.")
R("GTE-026", "gitea", "medium", "auth", "Weak password policy",
  "CWE-521", "T1110.001",
  "MIN_PASSWORD_LENGTH is below the recommended length and/or PASSWORD_COMPLEXITY is off.",
  "Set [security] MIN_PASSWORD_LENGTH = 12+, PASSWORD_COMPLEXITY = lower,upper,digit and "
  "PASSWORD_CHECK_PWN = true.")
R("GTE-027", "gitea", "medium", "auth", "Weak password hashing algorithm",
  "CWE-916", "T1110",
  "PASSWORD_HASH_ALGO is set to a weakened variant (e.g. pbkdf2 with low iterations, "
  "argon2 with tiny memory, or bcrypt$4).",
  "Use PASSWORD_HASH_ALGO = pbkdf2_hi or argon2 with default parameters.")
R("GTE-028", "gitea", "medium", "2fa", "Two-factor authentication is not enforced",
  "CWE-308", "T1078",
  "[security] TWO_FACTOR_AUTH is not 'enforced' (Gitea 1.23+/Forgejo). Accounts protected only "
  "by a password are vulnerable to stuffing and phishing.",
  "Set [security] TWO_FACTOR_AUTH = enforced, or enforce MFA at the IdP for SSO-only logins.")
R("GTE-029", "gitea", "high", "cors", "Permissive CORS for the API",
  "CWE-942", "T1190",
  "[cors] ENABLED = true with ALLOW_DOMAIN = * (and possibly ALLOW_CREDENTIALS = true) lets any "
  "website call the API in the user's browser context.",
  "Disable [cors] or set ALLOW_DOMAIN to explicit origins and ALLOW_CREDENTIALS = false.")
R("GTE-030", "gitea", "medium", "exposure", "LFS served to anonymous users",
  "CWE-200", "T1213.003",
  "LFS_START_SERVER = true while REQUIRE_SIGNIN_VIEW = false; LFS objects of public repos and "
  "the LFS locks API are reachable anonymously.",
  "Require sign-in, or ensure LFS repositories are private.")
R("GTE-031", "gitea", "high", "secrets", "LFS_JWT_SECRET weak or default",
  "CWE-1391", "T1606",
  "A weak LFS_JWT_SECRET allows forging LFS authorisation tokens to read/write large objects.",
  "Generate with `gitea generate secret LFS_JWT_SECRET` and use LFS_JWT_SECRET_URI.")
R("GTE-032", "gitea", "low", "exposure", "Package registry reachable anonymously",
  "CWE-200", "T1195.002",
  "[packages] ENABLED with anonymous browsing exposes container/npm/maven packages, often "
  "containing internal build artefacts.",
  "Require sign-in or disable [packages] if unused.")
R("GTE-033", "gitea", "low", "exposure", "Swagger API explorer enabled",
  "CWE-200", "T1592",
  "[api] ENABLE_SWAGGER = true publishes the full API specification, easing reconnaissance.",
  "Set [api] ENABLE_SWAGGER = false in production.")
R("GTE-034", "gitea", "high", "ssh", "Built-in SSH server allows weak algorithms",
  "CWE-327", "T1557",
  "SSH_SERVER_CIPHERS / KEY_EXCHANGES / MACS include CBC, arcfour, 3DES, SHA-1 key exchange or "
  "MD5/SHA-1/96-bit MACs.",
  "Use chacha20-poly1305@openssh.com, aes256-gcm@openssh.com; curve25519-sha256; "
  "hmac-sha2-256-etm@openssh.com.")
R("GTE-035", "gitea", "medium", "ssh", "SSH minimum key size check weakened",
  "CWE-326", "T1021.004",
  "MINIMUM_KEY_SIZE_CHECK = false, or [ssh.minimum_key_sizes] allows RSA < 3072 / DSA keys.",
  "Set MINIMUM_KEY_SIZE_CHECK = true, RSA = 3072, DSA = -1 (disabled), ECDSA = 256, ED25519 = 256.")
R("GTE-036", "gitea", "medium", "ssh", "Built-in SSH server listens on all interfaces",
  "CWE-1327", "T1046",
  "START_SSH_SERVER = true with SSH_LISTEN_HOST unset/0.0.0.0 exposes the Go SSH daemon on "
  "every interface.",
  "Bind SSH_LISTEN_HOST to the intended interface and firewall the port.")
R("GTE-037", "gitea", "high", "secrets", "OAuth2 JWT_SECRET weak or default",
  "CWE-1391", "T1606",
  "[oauth2] JWT_SECRET signs OAuth2 access tokens issued by Gitea; a weak key allows forging "
  "tokens for any user.",
  "Generate with `gitea generate secret JWT_SECRET` and use JWT_SECRET_URI.")
R("GTE-038", "gitea", "medium", "registration", "External login auto-registration enabled",
  "CWE-287", "T1136",
  "[oauth2_client] ENABLE_AUTO_REGISTRATION or [openid] ENABLE_OPENID_SIGNUP lets anyone with an "
  "account at the external provider create a local account.",
  "Disable auto-registration or restrict the provider (group claims / REQUIRED_CLAIM_NAME).")
R("GTE-039", "gitea", "high", "auth", "OAuth2 account linking by e-mail (ACCOUNT_LINKING=auto)",
  "CWE-287", "T1078",
  "[oauth2_client] ACCOUNT_LINKING = auto with USERNAME = email links external identities to "
  "existing local accounts with the same e-mail — an attacker controlling that e-mail at "
  "another provider takes over the account.",
  "Use ACCOUNT_LINKING = login (requires password confirmation) or disabled.")
R("GTE-040", "gitea", "medium", "database", "Database connection without TLS",
  "CWE-319", "T1040",
  "[database] SSL_MODE = disable (postgres) or no TLS for a remote MySQL host sends credentials "
  "and repository metadata in clear text.",
  "Use SSL_MODE = verify-full (postgres) / true (mysql) for non-local databases.")
R("GTE-041", "gitea", "low", "secrets", "Database password stored inline in app.ini",
  "CWE-256", "T1552.001",
  "[database] PASSWD is present in clear text. Combined with loose file permissions this is a "
  "direct credential leak.",
  "Use a local socket with peer auth, or restrict app.ini to 0640 root:git.")
R("GTE-042", "gitea", "medium", "mailer", "Mailer TLS disabled or unverified",
  "CWE-295", "T1557",
  "[mailer] PROTOCOL = smtp (clear text) or SKIP_VERIFY/IS_TLS_ENABLED misconfigured exposes "
  "password-reset links and SMTP credentials.",
  "Use PROTOCOL = smtps or smtp+starttls and SKIP_VERIFY = false.")
R("GTE-043", "gitea", "low", "privacy", "User e-mail addresses shown publicly",
  "CWE-359", "T1589",
  "[ui] SHOW_USER_EMAIL = true or [service] DEFAULT_KEEP_EMAIL_PRIVATE = false discloses e-mail "
  "addresses to other users / anonymous visitors.",
  "Set DEFAULT_KEEP_EMAIL_PRIVATE = true and SHOW_USER_EMAIL = false.")
R("GTE-044", "gitea", "medium", "exposure", "Metrics endpoint without token",
  "CWE-306", "T1592",
  "[metrics] ENABLED = true without TOKEN exposes /metrics (repo, user, issue counts, Go runtime) "
  "to anyone.",
  "Set [metrics] TOKEN to a random bearer token or protect /metrics at the proxy.")
R("GTE-045", "gitea", "low", "supply", "Actions resolve 'uses:' from github.com",
  "CWE-829", "T1195.002",
  "[actions] DEFAULT_ACTIONS_URL = github fetches third-party actions from GitHub at runtime; "
  "a compromised action runs on your runners.",
  "Use DEFAULT_ACTIONS_URL = self and mirror vetted actions internally; pin by commit SHA.")
R("GTE-046", "gitea", "medium", "session", "CSRF cookie readable by JavaScript",
  "CWE-1004", "T1539",
  "[security] CSRF_COOKIE_HTTP_ONLY = false exposes the CSRF token cookie to scripts.",
  "Set CSRF_COOKIE_HTTP_ONLY = true.")
R("GTE-047", "gitea", "low", "audit", "Access log disabled",
  "CWE-778", "T1562",
  "[log] ENABLE_ACCESS_LOG is false; HTTP access is not recorded, hindering incident response.",
  "Set [log] ENABLE_ACCESS_LOG = true and ship logs to a SIEM.")
R("GTE-048", "gitea", "low", "dos", "Mirror sync interval very short",
  "CWE-400", "T1499",
  "[mirror] MIN_INTERVAL / DEFAULT_INTERVAL below 10m lets users schedule frequent pulls that "
  "load the server and upstreams.",
  "Keep MIN_INTERVAL >= 10m and DEFAULT_INTERVAL >= 8h.")
R("GTE-049", "gitea", "low", "auth", "HTTP basic authentication with passwords allowed",
  "CWE-308", "T1110",
  "[service] ENABLE_BASIC_AUTHENTICATION = true (default) accepts username/password on the API "
  "and git-over-HTTP, a brute-force target that skips the web login rate limits.",
  "Set ENABLE_BASIC_AUTHENTICATION = false and require personal access tokens.")
R("GTE-050", "gitea", "low", "secrets", "SECRET_KEY stored inline instead of SECRET_KEY_URI",
  "CWE-256", "T1552.001",
  "Keeping secrets inline in app.ini means every copy/backup of the config leaks them.",
  "Move secrets to files referenced by *_URI = file:/path (mode 0400).")
R("GTE-051", "gitea", "medium", "admin", "Users may push-to-create repositories / orgs",
  "CWE-269", "T1565.001",
  "ENABLE_PUSH_CREATE_USER / ENABLE_PUSH_CREATE_ORG = true creates repositories on first push, "
  "often public by default and bypassing review.",
  "Set both to false unless explicitly required.")
R("GTE-052", "gitea", "medium", "admin", "Admin-only settings delegated (ALLOW_ADMIN... / local import)",
  "CWE-269", "T1005",
  "[admin] DEFAULT_EMAIL_NOTIFICATIONS / [repository] settings indicate local-path imports "
  "('ALLOW_IMPORT_LOCAL' style keys) enabled for new users, letting them clone server paths.",
  "Never enable local-path import by default; grant per-admin only.")
R("GTE-053", "gitea", "medium", "transport", "Gitea listens on all interfaces over HTTP behind a proxy",
  "CWE-1327", "T1190",
  "HTTP_ADDR is 0.0.0.0 with PROTOCOL=http while ROOT_URL is https — the proxy can be bypassed "
  "by connecting to the backend port directly.",
  "Bind HTTP_ADDR = 127.0.0.1 (or a unix socket) when a reverse proxy terminates TLS.")
R("GTE-054", "gitea", "info", "secrets", "Inline secret detected (masked)",
  "CWE-312", "T1552.001",
  "A secret-like value is present in the configuration. Values are shown masked.",
  "Prefer *_URI file references or environment injection; restrict file permissions.")
R("GTE-055", "gitea", "low", "exposure", "Explore / user directory visible anonymously",
  "CWE-200", "T1589",
  "[service.explore] REQUIRE_SIGNIN_VIEW = false or DISABLE_USERS_PAGE = false lists all users "
  "to anonymous visitors.",
  "Set [service.explore] REQUIRE_SIGNIN_VIEW = true and DISABLE_USERS_PAGE = true.")
R("GTE-056", "gitea", "medium", "auth", "Login rate limiting / lockout not configured at proxy",
  "CWE-307", "T1110",
  "Gitea has no built-in account lockout; with password login enabled and no [security] "
  "or proxy-level limits indicated, brute force is unbounded.",
  "Add fail2ban on Gitea's 'Failed authentication attempt' log line or proxy limit_req.")
