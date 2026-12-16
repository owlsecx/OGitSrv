from __future__ import annotations

from .finding_model import R

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE — GITLAB OMNIBUS
# ═══════════════════════════════════════════════════════════════


R("GLB-001", "gitlab", "high", "transport", "external_url uses plain HTTP",
  "CWE-319", "T1557",
  "external_url 'http://…' serves the GitLab UI, API, git-over-HTTP and container registry auth "
  "without TLS.",
  "Use external_url 'https://gitlab.example.com' with letsencrypt['enable'] = true or your own "
  "certificate.")
R("GLB-002", "gitlab", "high", "registration", "Sign-up enabled",
  "CWE-284", "T1136",
  "gitlab_rails['gitlab_signup_enabled'] = true allows anyone to register (new GitLab instances "
  "also default to sign-up ON in Admin > Settings).",
  "Disable sign-up or require admin approval and restrict allowed domains.")
R("GLB-003", "gitlab", "high", "admin", "initial_root_password stored in gitlab.rb",
  "CWE-798", "T1078.001",
  "A plaintext initial root password left in gitlab.rb is readable by anyone with config access "
  "and is often reused.",
  "Remove gitlab_rails['initial_root_password'] after first reconfigure and rotate the root password.")
R("GLB-004", "gitlab", "medium", "admin", "Initial root password persisted to disk",
  "CWE-256", "T1552.001",
  "gitlab_rails['store_initial_root_password'] = true writes /etc/gitlab/initial_root_password.",
  "Set store_initial_root_password = false and delete the file after first login.")
R("GLB-005", "gitlab", "high", "2fa", "Two-factor authentication explicitly not required",
  "CWE-308", "T1078",
  "gitlab_rails['require_two_factor_authentication'] = false.",
  "Enable 'Require all users to set up two-factor authentication' (Admin > Settings > Sign-in) "
  "and set require_two_factor_authentication = true.")
R("GLB-006", "gitlab", "medium", "ratelimit", "Rack::Attack git basic-auth throttling disabled",
  "CWE-307", "T1110",
  "gitlab_rails['rack_attack_git_basic_auth'] enabled = false removes IP banning on repeated "
  "failed git-over-HTTP logins.",
  "Enable rack_attack_git_basic_auth with maxretry 10, findtime 60, bantime 3600.")
R("GLB-007", "gitlab", "high", "transport", "nginx allows TLS 1.0/1.1",
  "CWE-327", "T1557",
  "nginx['ssl_protocols'] includes TLSv1 or TLSv1.1.",
  "Set nginx['ssl_protocols'] = 'TLSv1.2 TLSv1.3'.")
R("GLB-008", "gitlab", "medium", "transport", "HTTP is not redirected to HTTPS",
  "CWE-319", "T1557",
  "nginx['redirect_http_to_https'] = false keeps a clear-text listener serving content.",
  "Set nginx['redirect_http_to_https'] = true.")
R("GLB-009", "gitlab", "medium", "visibility", "Default project visibility is public",
  "CWE-276", "T1213.003",
  "The default project/snippet/group visibility is configured as public.",
  "Set default visibility to private and restrict 'public' in Admin > Settings > Visibility.")
R("GLB-010", "gitlab", "high", "ssrf", "Webhooks/integrations may reach the local network",
  "CWE-918", "T1090",
  "allow_local_requests_from_web_hooks_and_services (or _system_hooks) = true enables SSRF to "
  "internal services, Redis, metadata endpoints.",
  "Keep these false; use outbound_local_requests_allowlist for specific hosts.")
R("GLB-011", "gitlab", "critical", "ssrf", "Outbound local-request allow-list is a wildcard",
  "CWE-918", "T1090",
  "outbound_local_requests_allowlist contains 0.0.0.0/0, * or whole RFC1918 ranges, defeating "
  "SSRF protection entirely.",
  "List only specific hostnames/IPs that integrations must reach.")
R("GLB-012", "gitlab", "high", "exposure", "Monitoring endpoints open to the world",
  "CWE-284", "T1592",
  "gitlab_rails['monitoring_whitelist'] contains 0.0.0.0/0 — /-/metrics, /-/readiness and "
  "/-/liveness expose internals to everyone.",
  "Restrict monitoring_whitelist to 127.0.0.0/8 and your Prometheus hosts.")
R("GLB-013", "gitlab", "medium", "exposure", "Prometheus / exporters bound to all interfaces",
  "CWE-1327", "T1046",
  "prometheus / node_exporter / redis_exporter / postgres_exporter listen_address is 0.0.0.0 or ':port'.",
  "Bind exporters to localhost or firewall them.")
R("GLB-014", "gitlab", "high", "debug", "pprof / debug listener enabled",
  "CWE-215", "T1592",
  "A *pprof* listen address is configured on a non-loopback interface (workhorse, gitaly, "
  "registry debug) exposing profiling and memory data.",
  "Remove pprof listeners or bind them to 127.0.0.1.")
R("GLB-015", "gitlab", "medium", "mailer", "SMTP without TLS or certificate verification",
  "CWE-295", "T1557",
  "smtp_tls / smtp_enable_starttls_auto disabled or smtp_openssl_verify_mode = 'none'.",
  "Enable STARTTLS/TLS and set smtp_openssl_verify_mode = 'peer'.")
R("GLB-016", "gitlab", "medium", "secrets", "Plaintext credential in gitlab.rb (masked)",
  "CWE-256", "T1552.001",
  "A password/secret/token is stored inline in gitlab.rb.",
  "Use gitlab-ctl set-*-password helpers, encrypted credentials or external secret files, and "
  "keep gitlab.rb at 0600 root:root.")
R("GLB-017", "gitlab", "high", "auth", "LDAP without encryption or certificate verification",
  "CWE-319", "T1040",
  "An LDAP server uses encryption 'plain' or verify_certificates false; bind credentials and user "
  "passwords cross the network in clear text or to an unverified peer.",
  "Use encryption 'simple_tls' or 'start_tls' with verify_certificates true.")
R("GLB-018", "gitlab", "medium", "registration", "OmniAuth auto-creates unblocked users",
  "CWE-287", "T1136",
  "omniauth_allow_single_sign_on enabled and omniauth_block_auto_created_users = false — anyone "
  "with an account at the provider becomes an active GitLab user.",
  "Set omniauth_block_auto_created_users = true or limit providers/groups.")
R("GLB-019", "gitlab", "high", "auth", "OmniAuth auto-links users by e-mail",
  "CWE-287", "T1078",
  "omniauth_auto_link_user links external identities to existing accounts by e-mail; with a "
  "weak provider this is account takeover.",
  "Disable auto-linking or restrict to a trusted SAML/OIDC provider with verified e-mail.")
R("GLB-020", "gitlab", "high", "database", "PostgreSQL listens beyond localhost",
  "CWE-1327", "T1046",
  "postgresql['listen_address'] is '*' or 0.0.0.0.",
  "Leave listen_address unset (unix socket) or bind to the private interface with firewalling.")
R("GLB-021", "gitlab", "critical", "database", "PostgreSQL trust auth for non-local networks",
  "CWE-287", "T1078",
  "postgresql['trust_auth_cidr_addresses'] includes non-loopback ranges — passwordless DB login.",
  "Restrict trust auth to 127.0.0.1/32; use md5/scram for remote clients.")
R("GLB-022", "gitlab", "high", "database", "PostgreSQL password auth open to 0.0.0.0/0",
  "CWE-284", "T1110",
  "postgresql['md5_auth_cidr_addresses'] includes 0.0.0.0/0.",
  "Restrict to the specific application host CIDRs.")
R("GLB-023", "gitlab", "high", "database", "Redis bound to network without password",
  "CWE-306", "T1190",
  "redis['bind'] is non-loopback and redis['password'] is unset — session store and job queue "
  "are open (Redis RCE primitives).",
  "Bind Redis to 127.0.0.1 / unix socket or set a strong redis['password'] and firewall.")
R("GLB-024", "gitlab", "high", "transport", "Container registry served over HTTP",
  "CWE-319", "T1557",
  "registry_external_url uses http:// — image pulls/pushes and registry tokens are clear text.",
  "Use an https registry_external_url.")
R("GLB-025", "gitlab", "medium", "transport", "GitLab Pages served over HTTP",
  "CWE-319", "T1557",
  "pages_external_url uses http:// or pages_nginx redirect disabled.",
  "Use https pages_external_url and gitlab_pages['external_https'].")
R("GLB-026", "gitlab", "medium", "transport", "HSTS disabled",
  "CWE-523", "T1557",
  "nginx['hsts_max_age'] = 0 disables Strict-Transport-Security.",
  "Set nginx['hsts_max_age'] = 63072000 and include_subdomains where possible.")
R("GLB-027", "gitlab", "high", "cors", "Wildcard CORS header injected via nginx",
  "CWE-942", "T1190",
  "custom_gitlab_server_config adds Access-Control-Allow-Origin * (or reflects $http_origin).",
  "Remove custom CORS headers; GitLab sets correct CORS for the API itself.")
R("GLB-028", "gitlab", "high", "auth", "trusted_proxies includes any address",
  "CWE-348", "T1556",
  "gitlab_rails['trusted_proxies'] contains 0.0.0.0/0 — clients can spoof X-Forwarded-For, "
  "bypassing IP restrictions and rate limits.",
  "List only real reverse-proxy addresses.")
R("GLB-029", "gitlab", "low", "admin", "All users may create top-level groups",
  "CWE-269", "T1136",
  "gitlab_default_can_create_group = true.",
  "Set gitlab_rails['gitlab_default_can_create_group'] = false.")
R("GLB-030", "gitlab", "medium", "transport", "Workhorse/Puma listen on a network interface",
  "CWE-1327", "T1190",
  "gitlab_workhorse listen_network tcp with 0.0.0.0, or puma['listen'] 0.0.0.0, bypasses nginx.",
  "Use unix sockets (default) or bind to 127.0.0.1.")
R("GLB-031", "gitlab", "high", "transport", "nginx permits weak ciphers",
  "CWE-327", "T1557",
  "nginx['ssl_ciphers'] includes RC4, 3DES, NULL, EXPORT, MD5 or aNULL.",
  "Use the Omnibus default cipher list or Mozilla 'intermediate'.")
R("GLB-032", "gitlab", "medium", "ratelimit", "Unauthenticated / authenticated throttling disabled",
  "CWE-770", "T1499",
  "throttle_unauthenticated_* or throttle_authenticated_* explicitly disabled in gitlab.rb.",
  "Enable user and IP rate limits (Admin > Settings > Network > User and IP rate limits).")
R("GLB-033", "gitlab", "low", "session", "Very long session lifetime",
  "CWE-613", "T1539",
  "session_expire_delay exceeds 7 days (10080 minutes).",
  "Use 1440 minutes or less for interactive sessions.")
R("GLB-034", "gitlab", "medium", "exposure", "Repository import from arbitrary URL enabled",
  "CWE-918", "T1090",
  "import_sources includes 'git' (Repository by URL) — combined with local-request settings "
  "this is an SSRF/mirroring vector.",
  "Limit import_sources to required providers.")
R("GLB-035", "gitlab", "high", "secrets", "Rails secret / key base weak or inline",
  "CWE-1391", "T1606",
  "secret_key_base, otp_key_base or db_key_base set in gitlab.rb is short or low entropy — "
  "cookie forging / OTP secret decryption.",
  "Let Omnibus generate keys in /etc/gitlab/gitlab-secrets.json (0600) and back them up securely.")
R("GLB-036", "gitlab", "medium", "ssh", "GitLab SSHD (gitlab-sshd) proxy protocol / weak settings",
  "CWE-290", "T1021.004",
  "gitlab_sshd proxy_protocol enabled without proxy_policy 'require', or listening on 0.0.0.0:22 "
  "next to OpenSSH.",
  "Use proxy_policy 'require' with trusted LB only; review gitlab_sshd listen address.")
R("GLB-037", "gitlab", "low", "privacy", "Usage ping / service ping enabled",
  "CWE-359", "T1592",
  "usage_ping_enabled = true sends instance metadata to the vendor.",
  "Set gitlab_rails['usage_ping_enabled'] = false on sensitive networks.")
