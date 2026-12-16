from __future__ import annotations

import re

from .audit_context import Audit
from .parsers import ParsedConfig
from .secret_handling import mask_secret, secret_weakness
from .value_helpers import falsy, is_any_addr, is_loopback, to_int, truthy

# ═══════════════════════════════════════════════════════════════
# CHECKS — GITLAB OMNIBUS
# ═══════════════════════════════════════════════════════════════


_GL_SECRET_KEYS = re.compile(
    r"(password|passwd|secret|token|key_base|aws_secret_access_key|private_key|api_key|"
    r"client_secret|bind_dn_password|registration_token)", re.I)
_GL_KEYBASE = ("gitlab_rails.secret_key_base", "gitlab_rails.otp_key_base",
               "gitlab_rails.db_key_base", "gitlab_rails.openid_connect_signing_key",
               "gitlab_rails.encrypted_settings_key_base")
_WEAK_CIPHERS = re.compile(r"(RC4|3DES|DES-CBC|NULL|EXPORT|MD5|aNULL|eNULL|ADH|PSK)", re.I)

def _gl_listen(v: str) -> bool:
    s = (v or "").strip().strip("'\"")
    host = s.rsplit(":", 1)[0] if ":" in s and not s.startswith("[") else s
    return is_any_addr(s) or is_any_addr(host)

def check_gitlab(a: Audit, pc: ParsedConfig) -> None:
    p = pc.path
    g = pc.get

    ext = g("external_url", "") or ""
    if ext.lower().startswith("http://"):
        a.add("GLB-001", p, pc.line("external_url"), f"external_url '{ext}'")
    for k in ("registry_external_url",):
        v = g(k)
        if v and v.lower().startswith("http://"):
            a.add("GLB-024", p, pc.line(k), f"{k} '{v}'")
    for k in ("pages_external_url",):
        v = g(k)
        if v and v.lower().startswith("http://"):
            a.add("GLB-025", p, pc.line(k), f"{k} '{v}'")
    for k in ("gitlab_rails.gitlab_signup_enabled", "gitlab_rails.signup_enabled"):
        if truthy(g(k, "false")):
            a.add("GLB-002", p, pc.line(k), f"{k} = true")

    irp = g("gitlab_rails.initial_root_password")
    if irp:
        a.add("GLB-003", p, pc.line("gitlab_rails.initial_root_password"),
              f"initial_root_password = {mask_secret(irp)}", secret_weakness(irp, 12) or "")
    if truthy(g("gitlab_rails.store_initial_root_password", "false")):
        a.add("GLB-004", p, pc.line("gitlab_rails.store_initial_root_password"),
              "store_initial_root_password = true")
    r2fa = g("gitlab_rails.require_two_factor_authentication")
    if r2fa is not None and falsy(r2fa):
        a.add("GLB-005", p, pc.line("gitlab_rails.require_two_factor_authentication"),
              "require_two_factor_authentication = false")

    # rack attack / throttling
    rk = g("gitlab_rails.rack_attack_git_basic_auth")
    if rk is not None and re.search(r"['\"]enabled['\"]\s*=>\s*false", rk):
        a.add("GLB-006", p, pc.line("gitlab_rails.rack_attack_git_basic_auth"),
              "rack_attack_git_basic_auth enabled => false")
    rk2 = g("gitlab_rails.rack_attack_git_basic_auth.enabled")
    if rk2 is not None and falsy(rk2):
        a.add("GLB-006", p, pc.line("gitlab_rails.rack_attack_git_basic_auth.enabled"),
              "rack_attack_git_basic_auth['enabled'] = false")
    for k, v, ln in pc.find(r"^gitlab_rails\.throttle_(un)?authenticated_.*enabled$"):
        if falsy(v):
            a.add("GLB-032", p, ln, f"{k} = {v}")

    # nginx TLS
    sp = g("nginx.ssl_protocols", "") or ""
    if re.search(r"TLSv1(\.1)?(\s|$|')", sp) or "SSLv3" in sp:
        a.add("GLB-007", p, pc.line("nginx.ssl_protocols"), f"ssl_protocols = {sp}")
    sc = g("nginx.ssl_ciphers", "") or ""
    weak = [m for m in _WEAK_CIPHERS.findall(sc)]
    if weak and not all(re.search("!" + re.escape(w), sc) for w in weak):
        a.add("GLB-031", p, pc.line("nginx.ssl_ciphers"),
              f"ssl_ciphers contains {', '.join(sorted(set(weak)))}")
    if pc.has("nginx.redirect_http_to_https") and falsy(g("nginx.redirect_http_to_https")) \
            and ext.lower().startswith("https://"):
        a.add("GLB-008", p, pc.line("nginx.redirect_http_to_https"), "redirect_http_to_https = false")
    if pc.has("nginx.hsts_max_age") and to_int(g("nginx.hsts_max_age")) == 0:
        a.add("GLB-026", p, pc.line("nginx.hsts_max_age"), "hsts_max_age = 0")
    csc = g("nginx.custom_gitlab_server_config", "") or ""
    if re.search(r"Access-Control-Allow-Origin\s+['\"]?(\*|\$http_origin)", csc, re.I):
        a.add("GLB-027", p, pc.line("nginx.custom_gitlab_server_config"),
              "add_header Access-Control-Allow-Origin * / $http_origin")

    # visibility
    for k, v, ln in pc.find(r"^gitlab_rails\.(default_(project|snippet|group)_visibility|"
                            r"gitlab_default_projects_visibility|default_visibility)$"):
        if (v or "").lower() in ("public", "20"):
            a.add("GLB-009", p, ln, f"{k} = {v}")
    if truthy(g("gitlab_rails.gitlab_default_can_create_group", "false")):
        a.add("GLB-029", p, pc.line("gitlab_rails.gitlab_default_can_create_group"),
              "gitlab_default_can_create_group = true")

    # SSRF
    for k in ("gitlab_rails.allow_local_requests_from_web_hooks_and_services",
              "gitlab_rails.allow_local_requests_from_system_hooks",
              "gitlab_rails.allow_local_requests_from_hooks_and_services"):
        if truthy(g(k, "false")):
            a.add("GLB-010", p, pc.line(k), f"{k.split('.')[-1]} = true")
    ol = g("gitlab_rails.outbound_local_requests_allowlist") or \
        g("gitlab_rails.outbound_local_requests_whitelist")
    if ol and re.search(r"0\.0\.0\.0/0|['\"]\*['\"]|::/0|10\.0\.0\.0/8|192\.168\.0\.0/16|172\.16\.0\.0/12", ol):
        a.add("GLB-011", p, pc.line("gitlab_rails.outbound_local_requests_allowlist"),
              f"outbound_local_requests_allowlist = {ol.strip()[:80]}")
    isrc = g("gitlab_rails.import_sources", "") or ""
    if re.search(r"['\"]git['\"]", isrc):
        a.add("GLB-034", p, pc.line("gitlab_rails.import_sources"), "import_sources includes 'git'")

    # monitoring / exporters / pprof
    for k, v, ln in pc.find(r"monitoring_whitelist$|monitoring\.ip_whitelist$|monitoring_allowlist$"):
        if re.search(r"0\.0\.0\.0/0|::/0", v or ""):
            a.add("GLB-012", p, ln, f"{k} = {v.strip()[:80]}")
    for k, v, ln in pc.find(r"^(prometheus|node_exporter|redis_exporter|postgres_exporter|"
                            r"gitlab_exporter|alertmanager|pgbouncer_exporter)\.(listen_address|"
                            r"web_listen_address|listen)$"):
        if _gl_listen(v):
            a.add("GLB-013", p, ln, f"{k} = {v}")
    for k, v, ln in pc.find(r"pprof|debug_addr|debug_listen"):
        vv = (v or "").strip().strip("'\"")
        if vv and not falsy(vv) and not re.match(r"^(127\.|localhost|\[::1\]|::1)", vv):
            a.add("GLB-014", p, ln, f"{k} = {vv}")

    # mailer
    if truthy(g("gitlab_rails.smtp_enable", "false")):
        if (pc.has("gitlab_rails.smtp_enable_starttls_auto") and falsy(g("gitlab_rails.smtp_enable_starttls_auto"))
                and not truthy(g("gitlab_rails.smtp_tls", "false"))) or \
                (g("gitlab_rails.smtp_openssl_verify_mode", "peer") or "").lower() == "none":
            a.add("GLB-015", p, pc.line("gitlab_rails.smtp_enable"),
                  f"starttls_auto = {g('gitlab_rails.smtp_enable_starttls_auto', '?')}, "
                  f"tls = {g('gitlab_rails.smtp_tls', '?')}, "
                  f"verify = {g('gitlab_rails.smtp_openssl_verify_mode', 'peer')}")

    # LDAP
    ld = g("gitlab_rails.ldap_servers", "") or ""
    if ld and truthy(g("gitlab_rails.ldap_enabled", "true")):
        if re.search(r"encryption['\"]?\s*(=>|:)\s*['\"]?plain", ld) or \
                re.search(r"verify_certificates['\"]?\s*(=>|:)\s*false", ld):
            a.add("GLB-017", p, pc.line("gitlab_rails.ldap_servers"),
                  "ldap encryption 'plain' or verify_certificates false")
        for m in re.finditer(r"password['\"]?\s*(?:=>|:)\s*['\"]([^'\"]+)['\"]", ld):
            a.add("GLB-016", p, pc.line("gitlab_rails.ldap_servers"),
                  f"ldap bind password = {mask_secret(m.group(1))}")

    # OmniAuth
    sso = g("gitlab_rails.omniauth_allow_single_sign_on", "") or ""
    if sso and not falsy(sso) and sso.strip() not in ("[]",):
        if falsy(g("gitlab_rails.omniauth_block_auto_created_users", "true")):
            a.add("GLB-018", p, pc.line("gitlab_rails.omniauth_block_auto_created_users"),
                  f"allow_single_sign_on = {sso.strip()[:60]}, block_auto_created_users = false")
    al = g("gitlab_rails.omniauth_auto_link_user", "") or ""
    if al and not falsy(al) and al.strip() != "[]":
        a.add("GLB-019", p, pc.line("gitlab_rails.omniauth_auto_link_user"),
              f"omniauth_auto_link_user = {al.strip()[:60]}")

    # data stores
    pla = g("postgresql.listen_address")
    if pla and is_any_addr(pla):
        a.add("GLB-020", p, pc.line("postgresql.listen_address"), f"listen_address = {pla}")
    ta = g("postgresql.trust_auth_cidr_addresses", "") or ""
    for cidr in re.findall(r"['\"]([^'\"]+)['\"]", ta):
        if not re.match(r"^(127\.0\.0\.1/32|127\.0\.0\.0/8|::1/128|localhost)$", cidr):
            a.add("GLB-021", p, pc.line("postgresql.trust_auth_cidr_addresses"),
                  f"trust_auth_cidr_addresses includes {cidr}")
    md = g("postgresql.md5_auth_cidr_addresses", "") or ""
    if re.search(r"0\.0\.0\.0/0|::/0", md):
        a.add("GLB-022", p, pc.line("postgresql.md5_auth_cidr_addresses"),
              "md5_auth_cidr_addresses includes 0.0.0.0/0")
    rb = g("redis.bind")
    if rb and not is_loopback(rb) and not g("redis.password"):
        a.add("GLB-023", p, pc.line("redis.bind"), f"redis bind = {rb}, no password")

    tp = g("gitlab_rails.trusted_proxies", "") or ""
    if re.search(r"0\.0\.0\.0/0|::/0", tp):
        a.add("GLB-028", p, pc.line("gitlab_rails.trusted_proxies"), "trusted_proxies includes 0.0.0.0/0")
    if (g("gitlab_workhorse.listen_network", "unix") or "").lower() == "tcp" and \
            _gl_listen(g("gitlab_workhorse.listen_addr", "0.0.0.0") or ""):
        a.add("GLB-030", p, pc.line("gitlab_workhorse.listen_addr"),
              f"workhorse tcp {g('gitlab_workhorse.listen_addr', '<unset>')}")
    for k in ("puma.listen", "unicorn.listen"):
        v = g(k)
        if v and _gl_listen(v):
            a.add("GLB-030", p, pc.line(k), f"{k} = {v}")

    sed = to_int(g("gitlab_rails.session_expire_delay", "-1"))
    if sed > 10080:
        a.add("GLB-033", p, pc.line("gitlab_rails.session_expire_delay"), f"session_expire_delay = {sed}")
    if truthy(g("gitlab_sshd.enable", "false")):
        if truthy(g("gitlab_sshd.proxy_protocol", "false")) and \
                (g("gitlab_sshd.proxy_policy", "use") or "use").lower() != "require":
            a.add("GLB-036", p, pc.line("gitlab_sshd.proxy_protocol"),
                  f"proxy_protocol = true, proxy_policy = {g('gitlab_sshd.proxy_policy', 'use')}")
    if truthy(g("gitlab_rails.usage_ping_enabled", "false")):
        a.add("GLB-037", p, pc.line("gitlab_rails.usage_ping_enabled"), "usage_ping_enabled = true")

    # secrets
    for k in _GL_KEYBASE:
        v = g(k)
        if v:
            why = secret_weakness(v, 64)
            a.add("GLB-035", p, pc.line(k), f"{k.split('.')[-1]} = {mask_secret(v)}",
                  why or "inline key base — keep in gitlab-secrets.json")
    for k, (v, ln) in pc.values.items():
        if k in _GL_KEYBASE or k == "gitlab_rails.initial_root_password" or "\n" in v:
            continue
        leaf = k.split(".")[-1]
        if _GL_SECRET_KEYS.search(leaf) and v and not falsy(v) and \
                not re.search(r"(_file|_path|_mode|enabled|length|expire|_dir)$", leaf):
            a.add("GLB-016", p, ln, f"{k} = {mask_secret(v)}", secret_weakness(v, 16) or "")
