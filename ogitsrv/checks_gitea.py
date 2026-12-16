from __future__ import annotations

import re

from .audit_context import Audit
from .config import CONFIG
from .parsers import ParsedConfig
from .secret_handling import is_secret_key, mask_secret, secret_weakness
from .value_helpers import _PRIVATE_RE, duration_seconds, falsy, is_any_addr, is_loopback, to_int, truthy

# ═══════════════════════════════════════════════════════════════
# CHECKS — GITEA / FORGEJO
# ═══════════════════════════════════════════════════════════════


_WEAK_SSH_ALGOS = re.compile(
    r"(-cbc\b|arcfour|3des|blowfish|cast128|diffie-hellman-group1-sha1|"
    r"diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|hmac-md5|"
    r"hmac-sha1\b|hmac-sha1-96|-96\b|umac-64|ssh-dss)", re.I)

def _gitea_secret(a: Audit, pc: ParsedConfig, key: str, uri_key: str, rid: str,
                  label: str, required: bool) -> None:
    val = pc.get(key)
    uri = pc.get(uri_key)
    ln = pc.line(key) or pc.line(uri_key)
    if uri:
        return
    if val is None:
        if required:
            a.add(rid, pc.path, ln, f"{label} not set (no {uri_key.split('.')[-1]} either)")
        return
    reason = secret_weakness(val)
    if reason:
        a.add(rid, pc.path, ln, f"{label} = {mask_secret(val)}", reason)
    elif rid == "GTE-002":
        a.add("GTE-050", pc.path, ln, f"{label} = {mask_secret(val)}")
    elif rid in ("GTE-003",):
        a.add("GTE-054", pc.path, ln, f"{label} = {mask_secret(val)}", "prefer INTERNAL_TOKEN_URI")

def check_gitea(a: Audit, pc: ParsedConfig) -> None:
    p = pc.path
    g = pc.get
    min_pw = int(CONFIG.get("min_password_len", 12))

    # ── install / secrets ──
    il = g("security.INSTALL_LOCK")
    if il is None or not truthy(il):
        a.add("GTE-001", p, pc.line("security.INSTALL_LOCK"),
              f"INSTALL_LOCK = {il if il is not None else '<unset, default false>'}")
    _gitea_secret(a, pc, "security.SECRET_KEY", "security.SECRET_KEY_URI", "GTE-002",
                  "SECRET_KEY", True)
    _gitea_secret(a, pc, "security.INTERNAL_TOKEN", "security.INTERNAL_TOKEN_URI", "GTE-003",
                  "INTERNAL_TOKEN", False)
    lfs_on = truthy(g("server.LFS_START_SERVER", "false"))
    if lfs_on:
        _gitea_secret(a, pc, "server.LFS_JWT_SECRET", "server.LFS_JWT_SECRET_URI", "GTE-031",
                      "LFS_JWT_SECRET", False)
    oauth_on = g("oauth2.ENABLED", g("oauth2.ENABLE", "true"))
    if truthy(oauth_on) or oauth_on is None:
        _gitea_secret(a, pc, "oauth2.JWT_SECRET", "oauth2.JWT_SECRET_URI", "GTE-037",
                      "JWT_SECRET", False)

    # ── registration ──
    reg_closed = truthy(g("service.DISABLE_REGISTRATION", "false"))
    ext_only = truthy(g("service.ALLOW_ONLY_EXTERNAL_REGISTRATION", "false"))
    if not reg_closed and not ext_only:
        v = g("service.DISABLE_REGISTRATION")
        a.add("GTE-004", p, pc.line("service.DISABLE_REGISTRATION"),
              f"DISABLE_REGISTRATION = {v if v is not None else '<unset, default false>'}")
        if not truthy(g("service.ENABLE_CAPTCHA", "false")):
            a.add("GTE-006", p, pc.line("service.ENABLE_CAPTCHA"),
                  f"ENABLE_CAPTCHA = {g('service.ENABLE_CAPTCHA', '<unset, default false>')}")
        if not truthy(g("service.REGISTER_EMAIL_CONFIRM", "false")) and \
                not truthy(g("service.REGISTER_MANUAL_CONFIRM", "false")):
            a.add("GTE-007", p, pc.line("service.REGISTER_EMAIL_CONFIRM"),
                  f"REGISTER_EMAIL_CONFIRM = {g('service.REGISTER_EMAIL_CONFIRM', '<unset>')}")
        allow = g("service.EMAIL_DOMAIN_ALLOWLIST") or g("service.EMAIL_DOMAIN_WHITELIST")
        if not allow or allow.strip() in ("*", ""):
            a.add("GTE-008", p, pc.line("service.EMAIL_DOMAIN_ALLOWLIST"),
                  f"EMAIL_DOMAIN_ALLOWLIST = {allow or '<empty>'}")
    if truthy(g("service.DEFAULT_ALLOW_CREATE_ORGANIZATION", "true")) and not reg_closed:
        a.add("GTE-009", p, pc.line("service.DEFAULT_ALLOW_CREATE_ORGANIZATION"),
              f"DEFAULT_ALLOW_CREATE_ORGANIZATION = "
              f"{g('service.DEFAULT_ALLOW_CREATE_ORGANIZATION', '<unset, default true>')}")
    for k in ("oauth2_client.ENABLE_AUTO_REGISTRATION", "openid.ENABLE_OPENID_SIGNUP"):
        if truthy(g(k, "false")):
            a.add("GTE-038", p, pc.line(k), f"{k.split('.')[-1]} = {g(k)}")
    if (g("oauth2_client.ACCOUNT_LINKING", "login") or "").lower() == "auto":
        a.add("GTE-039", p, pc.line("oauth2_client.ACCOUNT_LINKING"), "ACCOUNT_LINKING = auto",
              f"USERNAME = {g('oauth2_client.USERNAME', 'nickname')}")

    # ── visibility ──
    signin_view = (g("service.REQUIRE_SIGNIN_VIEW", "false") or "").lower()
    anon = signin_view not in ("true", "1", "expensive")
    if anon and not truthy(signin_view):
        a.add("GTE-005", p, pc.line("service.REQUIRE_SIGNIN_VIEW"),
              f"REQUIRE_SIGNIN_VIEW = {g('service.REQUIRE_SIGNIN_VIEW', '<unset, default false>')}")
    dp = (g("repository.DEFAULT_PRIVATE", "last") or "").lower()
    if dp == "public" and not truthy(g("repository.FORCE_PRIVATE", "false")):
        a.add("GTE-010", p, pc.line("repository.DEFAULT_PRIVATE"), "DEFAULT_PRIVATE = public")
    for k in ("service.DEFAULT_USER_VISIBILITY", "service.DEFAULT_ORG_VISIBILITY"):
        if (g(k, "public") or "").lower() == "public" and pc.has(k):
            a.add("GTE-011", p, pc.line(k), f"{k.split('.')[-1]} = public")
    if anon:
        if truthy(g("service.explore.REQUIRE_SIGNIN_VIEW", "false")) is False and \
                not truthy(g("service.explore.DISABLE_USERS_PAGE", "false")):
            a.add("GTE-055", p, pc.line("service.explore.REQUIRE_SIGNIN_VIEW"),
                  "explore pages / users list visible anonymously")
        if lfs_on:
            a.add("GTE-030", p, pc.line("server.LFS_START_SERVER"),
                  "LFS_START_SERVER = true with anonymous access")
        if truthy(g("packages.ENABLED", "true")):
            a.add("GTE-032", p, pc.line("packages.ENABLED"),
                  f"[packages] ENABLED = {g('packages.ENABLED', '<unset, default true>')}")

    # ── transport ──
    root_url = g("server.ROOT_URL", "") or ""
    proto = (g("server.PROTOCOL", "http") or "http").lower()
    http_addr = g("server.HTTP_ADDR", "0.0.0.0") or "0.0.0.0"
    https = root_url.lower().startswith("https://") or proto == "https" or \
        truthy(g("server.ENABLE_ACME", g("server.ENABLE_LETSENCRYPT", "false")))
    if root_url.lower().startswith("http://") and not re.match(
            r"http://(localhost|127\.)", root_url.lower()):
        a.add("GTE-012", p, pc.line("server.ROOT_URL"), f"ROOT_URL = {root_url}")
    elif not root_url and proto == "http" and not is_loopback(http_addr):
        a.add("GTE-012", p, pc.line("server.PROTOCOL"),
              f"PROTOCOL = {proto}, HTTP_ADDR = {http_addr}, no ROOT_URL")
    if root_url.lower().startswith("https://") and proto == "http" and is_any_addr(http_addr):
        a.add("GTE-053", p, pc.line("server.HTTP_ADDR"),
              f"HTTP_ADDR = {http_addr} (PROTOCOL=http behind https ROOT_URL)")
    smv = (g("server.SSL_MIN_VERSION", "") or "").lower()
    if smv in ("tlsv1.0", "tlsv1", "tlsv1.1", "tls1.0", "tls1.1", "ssl30", "sslv3"):
        a.add("GTE-013", p, pc.line("server.SSL_MIN_VERSION"), f"SSL_MIN_VERSION = {smv}")

    # ── webhooks / SSRF ──
    ahl = g("webhook.ALLOWED_HOST_LIST")
    if ahl is not None:
        items = [x.strip().lower() for x in re.split(r"[,\s]+", ahl) if x.strip()]
        if "*" in items or "all" in items or "0.0.0.0/0" in items or "::/0" in items:
            a.add("GTE-014", p, pc.line("webhook.ALLOWED_HOST_LIST"), f"ALLOWED_HOST_LIST = {ahl}")
        else:
            bad = [x for x in items if x in ("private", "loopback") or _PRIVATE_RE.search(x)]
            if bad:
                a.add("GTE-015", p, pc.line("webhook.ALLOWED_HOST_LIST"),
                      f"ALLOWED_HOST_LIST includes {', '.join(bad)}")
    if truthy(g("webhook.SKIP_TLS_VERIFY", "false")):
        a.add("GTE-016", p, pc.line("webhook.SKIP_TLS_VERIFY"), "SKIP_TLS_VERIFY = true")
    if truthy(g("migrations.ALLOW_LOCALNETWORKS", "false")):
        a.add("GTE-017", p, pc.line("migrations.ALLOW_LOCALNETWORKS"), "ALLOW_LOCALNETWORKS = true")
    ad = g("migrations.ALLOWED_DOMAINS")
    if ad:
        bad = [x.strip() for x in ad.split(",") if x.strip() in ("*", "**") or
               re.match(r"(localhost|127\.|file:|/|\[::1\])", x.strip(), re.I)]
        if bad:
            a.add("GTE-018", p, pc.line("migrations.ALLOWED_DOMAINS"),
                  f"ALLOWED_DOMAINS includes {', '.join(bad)}")
    for k, v, ln in pc.find(r"(ALLOW_IMPORT_LOCAL|ALLOW_LOCAL_PATH|IMPORT_LOCAL_PATHS?|LOCAL_PATH_MIGRATION)$"):
        if truthy(v):
            a.add("GTE-052", p, ln, f"{k} = {v}")
            a.add("GTE-018", p, ln, f"{k} = {v} (local-path import)")
    for k in ("mirror.MIN_INTERVAL", "mirror.DEFAULT_INTERVAL"):
        v = g(k)
        if v:
            secs = duration_seconds(v)
            if secs is not None and secs < 600:
                a.add("GTE-048", p, pc.line(k), f"{k.split('.')[-1]} = {v}")

    # ── RCE / debug ──
    if falsy(g("security.DISABLE_GIT_HOOKS", "true")):
        a.add("GTE-019", p, pc.line("security.DISABLE_GIT_HOOKS"), "DISABLE_GIT_HOOKS = false")
    if truthy(g("server.ENABLE_PPROF", "false")):
        a.add("GTE-020", p, pc.line("server.ENABLE_PPROF"), "ENABLE_PPROF = true")
    rm = (g("RUN_MODE", "prod") or "prod").lower()
    lvl = (g("log.LEVEL", "info") or "info").lower()
    if rm in ("dev", "development"):
        a.add("GTE-021", p, pc.line("RUN_MODE"), f"RUN_MODE = {rm}")
    if lvl in ("trace", "debug"):
        a.add("GTE-021", p, pc.line("log.LEVEL"), f"[log] LEVEL = {lvl}")
    if truthy(g("database.LOG_SQL", "false")):
        a.add("GTE-021", p, pc.line("database.LOG_SQL"), "LOG_SQL = true")
    if pc.has("log.ENABLE_ACCESS_LOG") and falsy(g("log.ENABLE_ACCESS_LOG")):
        a.add("GTE-047", p, pc.line("log.ENABLE_ACCESS_LOG"), "ENABLE_ACCESS_LOG = false")
    elif not pc.has("log.ENABLE_ACCESS_LOG"):
        a.add("GTE-047", p, pc.line("log.ENABLE_ACCESS_LOG"), "ENABLE_ACCESS_LOG <unset, default false>")
    if truthy(g("api.ENABLE_SWAGGER", "true")):
        a.add("GTE-033", p, pc.line("api.ENABLE_SWAGGER"),
              f"ENABLE_SWAGGER = {g('api.ENABLE_SWAGGER', '<unset, default true>')}")
    if truthy(g("metrics.ENABLED", "false")) and not g("metrics.TOKEN"):
        a.add("GTE-044", p, pc.line("metrics.ENABLED"), "[metrics] ENABLED = true, TOKEN empty")

    # ── session / cookies ──
    cs = g("session.COOKIE_SECURE")
    if cs is None:
        if not https:
            a.add("GTE-022", p, pc.line("session"), "COOKIE_SECURE <unset> with non-HTTPS ROOT_URL")
    elif falsy(cs):
        a.add("GTE-022", p, pc.line("session.COOKIE_SECURE"), "COOKIE_SECURE = false")
    if (g("session.SAME_SITE", "lax") or "").lower() == "none":
        a.add("GTE-023", p, pc.line("session.SAME_SITE"), "SAME_SITE = none")
    lrd = to_int(g("security.LOGIN_REMEMBER_DAYS", "7"))
    if lrd > 30:
        a.add("GTE-024", p, pc.line("security.LOGIN_REMEMBER_DAYS"), f"LOGIN_REMEMBER_DAYS = {lrd}")
    if pc.has("security.CSRF_COOKIE_HTTP_ONLY") and falsy(g("security.CSRF_COOKIE_HTTP_ONLY")):
        a.add("GTE-046", p, pc.line("security.CSRF_COOKIE_HTTP_ONLY"), "CSRF_COOKIE_HTTP_ONLY = false")

    # ── auth ──
    if truthy(g("service.ENABLE_REVERSE_PROXY_AUTHENTICATION", "false")) or \
            truthy(g("service.ENABLE_REVERSE_PROXY_AUTHENTICATION_API", "false")):
        tp = g("security.REVERSE_PROXY_TRUSTED_PROXIES", "127.0.0.0/8,::1/128") or ""
        if "*" in tp or "0.0.0.0/0" in tp or "::/0" in tp:
            a.add("GTE-025", p, pc.line("security.REVERSE_PROXY_TRUSTED_PROXIES"),
                  f"REVERSE_PROXY_TRUSTED_PROXIES = {tp}")
    mpl = to_int(g("security.MIN_PASSWORD_LENGTH", "8"))
    cx = (g("security.PASSWORD_COMPLEXITY", "off") or "off").lower()
    if mpl < min_pw or cx in ("off", "", "none"):
        a.add("GTE-026", p, pc.line("security.MIN_PASSWORD_LENGTH"),
              f"MIN_PASSWORD_LENGTH = {mpl}, PASSWORD_COMPLEXITY = {cx}")
    algo = (g("security.PASSWORD_HASH_ALGO", "pbkdf2") or "").lower()
    if re.match(r"^(md5|sha1|sha256)$", algo) or re.search(r"bcrypt\$[0-9]$", algo) or \
            re.search(r"pbkdf2\$\d{1,4}\$", algo) or re.search(r"argon2\$\d+\$\d{1,4}\$", algo):
        a.add("GTE-027", p, pc.line("security.PASSWORD_HASH_ALGO"), f"PASSWORD_HASH_ALGO = {algo}")
    tfa = (g("security.TWO_FACTOR_AUTH", "") or "").lower()
    if tfa != "enforced":
        a.add("GTE-028", p, pc.line("security.TWO_FACTOR_AUTH"),
              f"TWO_FACTOR_AUTH = {tfa or '<unset>'}")
    if truthy(g("service.ENABLE_BASIC_AUTHENTICATION", "true")):
        a.add("GTE-049", p, pc.line("service.ENABLE_BASIC_AUTHENTICATION"),
              f"ENABLE_BASIC_AUTHENTICATION = "
              f"{g('service.ENABLE_BASIC_AUTHENTICATION', '<unset, default true>')}")
        if not truthy(g("service.DISABLE_PASSWORD_SIGNIN_FORM", "false")) and \
                not any(k.startswith("ratelimit") or "RATE_LIMIT" in k for k in pc.values):
            a.add("GTE-056", p, pc.line("service"), "password login without documented rate limits")

    # ── CORS ──
    if truthy(g("cors.ENABLED", "false")):
        dom = g("cors.ALLOW_DOMAIN", "*") or "*"
        if "*" in dom:
            cred = g("cors.ALLOW_CREDENTIALS", "false")
            a.add("GTE-029", p, pc.line("cors.ALLOW_DOMAIN") or pc.line("cors.ENABLED"),
                  f"ALLOW_DOMAIN = {dom}, ALLOW_CREDENTIALS = {cred}")

    # ── SSH ──
    ssh_builtin = truthy(g("server.START_SSH_SERVER", "false"))
    for k in ("server.SSH_SERVER_CIPHERS", "server.SSH_SERVER_KEY_EXCHANGES", "server.SSH_SERVER_MACS"):
        v = g(k)
        if v and _WEAK_SSH_ALGOS.search(v):
            weak = sorted({m.group(0) for m in _WEAK_SSH_ALGOS.finditer(v)})
            a.add("GTE-034", p, pc.line(k), f"{k.split('.')[-1]} contains {', '.join(weak)}")
    if pc.has("server.MINIMUM_KEY_SIZE_CHECK") and falsy(g("server.MINIMUM_KEY_SIZE_CHECK")):
        a.add("GTE-035", p, pc.line("server.MINIMUM_KEY_SIZE_CHECK"), "MINIMUM_KEY_SIZE_CHECK = false")
    rsa = g("ssh.minimum_key_sizes.RSA")
    if rsa is not None and 0 < to_int(rsa) < 3072:
        a.add("GTE-035", p, pc.line("ssh.minimum_key_sizes.RSA"), f"RSA minimum = {rsa}")
    dsa = g("ssh.minimum_key_sizes.DSA")
    if dsa is not None and to_int(dsa) > 0:
        a.add("GTE-035", p, pc.line("ssh.minimum_key_sizes.DSA"), f"DSA allowed ({dsa})")
    if ssh_builtin and is_any_addr(g("server.SSH_LISTEN_HOST", "") or ""):
        a.add("GTE-036", p, pc.line("server.START_SSH_SERVER"),
              f"SSH_LISTEN_HOST = {g('server.SSH_LISTEN_HOST', '<unset, all interfaces>')}")

    # ── database / mailer / privacy / supply chain ──
    dbt = (g("database.DB_TYPE", "") or "").lower()
    host = g("database.HOST", "") or ""
    if dbt in ("postgres", "postgresql") and (g("database.SSL_MODE", "disable") or "").lower() \
            in ("disable", "allow", "prefer") and host and not is_loopback(host.split(":")[0]):
        a.add("GTE-040", p, pc.line("database.SSL_MODE"),
              f"SSL_MODE = {g('database.SSL_MODE', 'disable')} to {host}")
    if dbt == "mysql" and host and not is_loopback(host.split(":")[0]) and \
            not truthy(g("database.SSL_MODE", "false")):
        a.add("GTE-040", p, pc.line("database.HOST"), f"MySQL to {host} without SSL_MODE")
    pw = g("database.PASSWD")
    if pw:
        a.add("GTE-041", p, pc.line("database.PASSWD"), f"PASSWD = {mask_secret(pw)}")
    if truthy(g("mailer.ENABLED", "false")):
        mp = (g("mailer.PROTOCOL", "") or "").lower()
        if mp == "smtp" or truthy(g("mailer.SKIP_VERIFY", "false")):
            a.add("GTE-042", p, pc.line("mailer.PROTOCOL"),
                  f"PROTOCOL = {mp or '?'}, SKIP_VERIFY = {g('mailer.SKIP_VERIFY', 'false')}")
    if truthy(g("ui.SHOW_USER_EMAIL", "true")) and pc.has("ui.SHOW_USER_EMAIL"):
        a.add("GTE-043", p, pc.line("ui.SHOW_USER_EMAIL"), "SHOW_USER_EMAIL = true")
    if pc.has("service.DEFAULT_KEEP_EMAIL_PRIVATE") and falsy(g("service.DEFAULT_KEEP_EMAIL_PRIVATE")):
        a.add("GTE-043", p, pc.line("service.DEFAULT_KEEP_EMAIL_PRIVATE"),
              "DEFAULT_KEEP_EMAIL_PRIVATE = false")
    if truthy(g("actions.ENABLED", "false")) and \
            (g("actions.DEFAULT_ACTIONS_URL", "github") or "github").lower().startswith(("github", "https://github")):
        a.add("GTE-045", p, pc.line("actions.DEFAULT_ACTIONS_URL") or pc.line("actions.ENABLED"),
              f"DEFAULT_ACTIONS_URL = {g('actions.DEFAULT_ACTIONS_URL', '<unset, default github>')}")
    for k in ("repository.ENABLE_PUSH_CREATE_USER", "repository.ENABLE_PUSH_CREATE_ORG"):
        if truthy(g(k, "false")):
            a.add("GTE-051", p, pc.line(k), f"{k.split('.')[-1]} = true")

    # ── generic inline secrets not covered above ──
    covered = {"security.SECRET_KEY", "security.INTERNAL_TOKEN", "server.LFS_JWT_SECRET",
               "oauth2.JWT_SECRET", "database.PASSWD"}
    for k, (v, ln) in pc.values.items():
        if k in covered or k.endswith("_URI") or not v:
            continue
        leaf = k.split(".")[-1]
        if is_secret_key(leaf) and not re.search(r"(_URI|_PATH|_FILE|_NAME|_TYPE|LENGTH|"
                                                 r"COMPLEXITY|ALGO|DAYS|CHECK|EXPIRE)", leaf):
            a.add("GTE-054", p, ln, f"{k} = {mask_secret(v)}")
