# RudraX Security Workbench

A self-hosted, authorization-gated lab for API and web security testing. It
carries your tools — Burp Suite, OWASP ZAP, Caido, Nuclei, Schemathesis, OAST —
behind one authenticated session, records who authorized the engagement, and
keeps the evidence.

Status: the backend, frontend, scope engine and the tool integrations listed
below are built and tested. The broader "pluggable sandboxed lab" direction
(user-installable tool modules, stronger per-tool isolation) is planned, not
built — see [ROADMAP.md](ROADMAP.md) for exactly where that line sits.

> **Test only what you are authorized to test.** RudraX records an
> authorization reference and enforces scope on its own operations; it cannot
> make an unauthorized engagement lawful. See [SECURITY.md](SECURITY.md).

One Rust binary carries the backend, the embedded frontend and its own schema;
SQLite holds the data. It is built to run on a small VM (2 OCPU / 12 GB) behind
nginx.

RudraX is a **workbench**, not a scanner. It records who authorized an
engagement and against what, enforces that record on every operation it
performs itself, keeps evidence, and gates access to the third-party tools you
already use.

## What it actually does

| Area | What RudraX does | What it does not do |
| --- | --- | --- |
| Authorization | Stores the engagement reference, permitted methods and validity window; refuses managed operations without a valid one | Judge whether the authorization is genuine |
| Scope | Evaluates every managed request and tool run against include/exclude rules; permanently denies loopback, link-local, cloud metadata and its own host | Filter traffic you generate inside Burp, ZAP or Caido |
| API workspace | Imports OpenAPI 2/3, GraphQL SDL and protobuf descriptors; sends scoped requests and keeps full request/response evidence | Fetch a spec by URL (that would be a server-side request primitive) |
| Managed runs | Runs Nuclei, Schemathesis and interactsh in resource-limited containers, one at a time, and imports results as **unverified** | Decide that tool output is a real finding |
| Vendor tools | Gates Burp (via VNC/noVNC), ZAP (Webswing) and Caido behind this session | Constrain what those tools do once open |
| Findings | Manual entry, tool import with deduplication, triage, verification state and per-finding history | Verify anything on your behalf |
| Reports | JSON, CSV and HTML carrying the engagement reference, authorization window and scope in force; bodies redacted | Export raw evidence |

Two boundaries are worth stating plainly, because they are easy to assume away:

- **Scope enforcement covers RudraX's own operations only.** Burp, ZAP and
  Caido reach the network directly. Set scope inside those tools as well, and
  restrict the host's egress.
- **Imported tool output is unverified.** It lands marked as such and should be
  confirmed by hand before it reaches a report.

## Requirements

- Linux x86-64 or arm64
- Rust 1.80+ and Node 22+ to build (nothing but the binary to run)
- Optional: Docker, for managed Nuclei / Schemathesis / interactsh runs
- Optional: Burp Suite, ZAP, Caido, for their workspaces

Every tool is probed at runtime. A missing one degrades that single workspace
and reports why; it never stops the service.

## Build

```sh
./scripts/build.sh
```

The frontend is built first and embedded into the binary by `rust-embed`.
Building the Rust side without a `frontend/dist` produces a binary that serves
the API but no UI, so the script refuses to continue if the frontend build
produced nothing.

Artifact: `backend/target/release/rudrax` (single file, no runtime deps).

## Install

```sh
sudo ./scripts/install.sh
sudo nano /etc/rudrax/rudrax.env     # set RUDRAX_PUBLIC_BASE
sudo systemctl start rudrax
sudo journalctl -u rudrax -n 40 --no-pager   # read the first-run token
```

Then put nginx in front of it using `deploy/nginx-rudrax.conf` and obtain a
certificate for the same hostname. The backend binds to loopback only, so
without a proxy nothing is reachable from outside the host.

The installer is re-runnable for upgrades and never touches an existing
database, master key or env file.

## First run

With no account in the database, setup is open and a one-time token is printed
to the journal and written to `RUDRAX_SECRETS_DIR/setup.token`. It proves host
access, and is destroyed once the administrator account exists.

After signing in, enrol a TOTP authenticator before recording an engagement.
Admin accounts are required to present a second factor.

## Configuration

Everything is environment-driven; there are no config files to parse and no
flags. `deploy/rudrax.env.example` documents each setting. The ones that matter
most:

| Variable | Default | Why it matters |
| --- | --- | --- |
| `RUDRAX_PUBLIC_BASE` | `https://rudrax.example.com` | Builds report links and TOTP enrolment URIs; a wrong value labels the wrong origin in authenticator apps |
| `RUDRAX_SECURE_COOKIES` | `true` | Over plain HTTP the browser drops the session cookie; only disable for a local test |
| `RUDRAX_SECRETS_DIR` | `/etc/rudrax/secrets` | Kept outside the data directory so routine backups do not copy the key protecting their contents |
| `RUDRAX_MAX_CONCURRENT_RUNS` | `1` | A scanner competing with the panel on 2 OCPUs makes both slow |
| `RUDRAX_OAST_ENABLED` | `false` | Out-of-band testing sends target hostnames to a public interactsh server |

## Security model

- **Sessions**: HttpOnly, SameSite=Lax, Secure cookies; 45-minute idle and
  12-hour absolute lifetime; every mutation requires a CSRF header.
- **Passwords**: Argon2id. Login attempts are throttled per username and per IP.
- **MFA**: TOTP with single-use recovery codes. A password-only session cannot
  read project data — it is not a session until the second factor is satisfied.
- **Secrets at rest**: credentials are sealed with a master key held in
  `RUDRAX_SECRETS_DIR`, never written into run arguments or logs.
- **Roles**: viewer (read), operator (test and triage), admin (users, audit).
- **Audit**: every consequential action, including refusals, with actor, IP and
  outcome.
- **Fail closed**: no authorization record, or an out-of-scope target, means the
  operation is refused and audited as denied.

Back up `/etc/rudrax/secrets/master.key` separately from `/var/lib/rudrax`.
Losing it makes the sealed credentials in the database unrecoverable; backing
both up to the same place defeats the separation.

## Layout

```
backend/     Rust service: routes, scope engine, runner, ingest, reports
frontend/    Svelte 5 + TypeScript, built to static assets and embedded
deploy/      systemd unit, env example, nginx vhost
scripts/     build.sh, install.sh
docs/        operator notes
```

## Verification

```sh
cd backend && cargo test --bin rudrax     # 85 unit tests
./scripts/build.sh                        # includes svelte-check
```

The end-to-end flow (setup, MFA, scope enforcement, findings, reports, audit,
event stream) was exercised against a running instance; `docs/VERIFICATION.md`
records what was checked and what remains untested.

## Third-party tools

RudraX integrates these; it does not bundle or redistribute any of them. You
install them yourself and their own licences apply.

| Tool | Licence | How RudraX uses it |
| --- | --- | --- |
| [Burp Suite](https://portswigger.net/burp) | Proprietary (PortSwigger) | Its own desktop UI, exposed over an authenticated VNC/noVNC workspace |
| [OWASP ZAP](https://www.zaproxy.org/) | Apache-2.0 | Webswing UI workspace and report import |
| [Caido](https://caido.io/) | Proprietary | Its own web UI behind the session gate |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | MIT | Managed runs in a resource-limited container |
| [Schemathesis](https://github.com/schemathesis/schemathesis) | MIT | Managed schema-conformance runs |
| [interactsh](https://github.com/projectdiscovery/interactsh) | MIT | Out-of-band (OAST) listener, off by default |

## Contributing

Issues and pull requests are welcome — start with
[CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilities in RudraX itself go to the
private channel in [SECURITY.md](SECURITY.md), not a public issue.

## Licence

Apache-2.0. Copyright 2026 Neelverse Studios Pvt Ltd. See [LICENSE](LICENSE).

## Who builds this

Developed by [Lalit Pandit](https://lalitpandit.in) at
[Neelverse Studios Pvt Ltd](https://neelverse.org).

Other work from the same team:

- [News Darpan](https://newsdarpan.in) — a fully autonomous newsroom solution.
- [RudraX Army](https://rudrax.cloud/army) — 349 AI agents, 32 categories,
  9 tactical squads, one command.
