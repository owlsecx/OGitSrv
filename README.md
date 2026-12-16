<h1 align="center">🦉 OGitSrv</h1>

<p align="center"><b>Self-Hosted Git Server Auditor</b><br/>
Gitea · Forgejo · GitLab Omnibus · gitolite · git-daemon · cgit — permissions · score · SARIF · hardening</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OGitSrv/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit Git server configurations only on hosts you own or are permitted to assess. OGitSrv is read-only and never connects to a running server. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OGitSrv audits **self-hosted Git server** configurations **off disk** across six
common setups — **Gitea**, **Forgejo**, **GitLab Omnibus**, **gitolite**,
**git-daemon** and **cgit**. Parsers build a model, then a per-server rule
catalogue checks exposure, authentication, open registration, SSH / HTTP access,
webhook SSRF, secrets handling (masking & strength) and file permissions.
Findings map to **CWE** and **MITRE ATT&CK**, carry a score and an A–F grade,
and come with hardened configuration templates. Reports export to TXT, Markdown,
JSON, CSV and SARIF.

## 💭 Why I built this

A self-hosted Git server is the crown jewels — every repo, token and CI secret
in one place — and each flavour hides its risks differently: Gitea's
`INSTALL_LOCK`, GitLab's outbound-request allow-list, gitolite's `@all` grants,
git-daemon's `export-all`. Auditing by hand means knowing six config formats and
every footgun in each. I wanted one offline tool that reads them all, knows the
rule catalogue cold, maps each gap to CWE/ATT&CK, grades it, hands back a
hardened template, and emits SARIF for CI — without ever touching a live server.

## ✨ Features

- **Six servers** — Gitea, Forgejo, GitLab Omnibus, gitolite, git-daemon, cgit
- **Checks** — exposure, auth, open registration, SSH/HTTP access, webhook SSRF, secrets, file permissions
- **Secret handling** — masking & strength assessment
- **CWE + MITRE ATT&CK** mapping, score, A–F grade, hardened templates
- Export: **TXT · Markdown · JSON · CSV · SARIF**
- Interactive menu TUI and a full non-interactive CLI, `--demo` self-test

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OGitSrv.git
cd OGitSrv
pip install .          # installs the `OGitSrv` command
# or: python3 -m ogitsrv
```

## 🚀 Usage

```bash
OGitSrv                                            # interactive menu
OGitSrv --path /etc/gitea/app.ini --server gitea    # audit a config file
OGitSrv --path /etc/gitlab/gitlab.rb --server gitlab --format sarif
OGitSrv --demo --format json                        # self-test on built-in samples
OGitSrv --list-rules                                # show the rule catalogue
OGitSrv --explain GTE-001                           # explain a rule
```

## 🗂️ Project layout

A Python package (`ogitsrv/`): `colour_design_system`, `banner`, `ui_primitives`,
`config`, `finding_model`, the per-server rule catalogues (`rules_gitea`,
`rules_gitlab`, `rules_gitolite`, `rules_gitdaemon`, `rules_cgit`,
`rules_generic` — imported eagerly in `__init__` to populate the shared rule
table), `save_clipboard`, `secret_handling`, `value_helpers`, `parsers`,
`audit_context`, the per-server check modules (`checks_gitea`, `checks_gitlab`,
`checks_gitolite`, `checks_gitdaemon`, `checks_cgit`, `checks_file_perms`),
`audit_driver`, `scoring`, `rendering`, `exports`, `hardened_templates`,
`demo_selftest`, `rule_catalogue_views`, `interactive_modules`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
