# Verification record

What was actually executed against a running instance, and what was not. This
exists so nobody reads a green test count as broader coverage than it is.

Instance under test: debug binary, fresh SQLite database, bound to
`127.0.0.1:8799`, `RUDRAX_SECURE_COOKIES=false` (plain HTTP loopback).

## Automated checks

| Suite | Count | Result |
| --- | --- | --- |
| `cargo test --bin rudrax` | 85 | pass |
| `svelte-check` (frontend types) | 0 errors, 23 warnings | pass |
| `scripts/smoke.py` (core flow) | 52 assertions | pass |
| `scripts/smoke_mfa.py` (MFA, roles, event stream) | 36 assertions | pass |
| `scripts/build.sh` (full pipeline) | end to end | pass |

`scripts/build.sh` was executed start to finish: toolchain check, frontend
build, `svelte-check`, 85 backend tests, release link, embedded-asset
verification and a `--version` smoke of the linked binary. Its embed guard was
also checked against a negative control (a nonexistent asset name must fail it),
so a passing guard means the assets really are in the binary.

The 23 frontend warnings are Svelte 5 deprecation notices (`class:` directives
and `{@const}` in runes mode) plus two a11y notes on the split-pane handle.
They do not affect behaviour; the handle is keyboard-operable and carries
`role="separator"` with the ARIA value attributes.

## What the end-to-end suites exercised

Core flow (`scripts/smoke.py`):

- First-run setup is open on an empty database; the token is single-use, and a
  second setup attempt is refused.
- Wrong credentials give 401 without disclosing which half was wrong.
- A mutation without the CSRF header is refused with 403.
- **Fail-closed**: a managed send and a tool run are both refused on a project
  with no authorization record.
- Scope rules accept include and exclude entries, and refuse to include
  `169.254.169.254`, `127.0.0.1` and `localhost`.
- Scope decisions: in-scope allowed; excluded host refused; unlisted host
  refused; cloud metadata refused; a method outside the authorization refused.
- An excluded host is still refused at send time, after authorization exists.
- A manual finding is recorded and starts `verified`.
- A Nuclei JSONL report imports, lands `unverified`, and a re-import is
  deduplicated rather than duplicated.
- Triage writes an entry to the finding's history.
- JSON, CSV and HTML reports export; the HTML names the engagement reference
  and states the scope that was in force.
- All six tools report with an integration note; the three proxy tools state
  the scope boundary explicitly; OAST is off.
- `auth.login`, `project.created`, `finding.created` and `report.generated` are
  audited, and refusals are audited as `denied`.
- The embedded SPA is served at `/`; a missing asset 404s instead of returning
  the HTML shell.
- Logout invalidates the session.

MFA, roles and event stream (`scripts/smoke_mfa.py`):

- An operator can sign in but is refused the audit log and user creation.
- TOTP enrolment issues a secret, a QR PNG and an `otpauth://` URI naming the
  account; a wrong confirmation code does not enable MFA.
- A real RFC 6238 code (computed in the test, not supplied by the server)
  completes enrolment and returns recovery codes.
- After enrolment, login reports `mfa_required`, and a password-only session is
  refused project data — it is not a session until the factor is satisfied.
- A wrong TOTP code is refused; the correct one completes sign-in.
- A recovery code works exactly once, decrements the remaining count, and
  cannot be replayed; TOTP still works afterwards.
- Sessions are listed with exactly one marked current.
- The WebSocket at `/api/events` upgrades for an authenticated session and
  sends its opening frame; an unauthenticated upgrade is refused.
- An admin can clear another user's MFA and the response reports the sessions
  that were revoked.

## Bugs found and fixed during verification

Found by execution, not by reading:

1. `findings` INSERT named a `reported_by` column that does not exist in the
   schema (it is `created_by`), so **every** finding write — manual and
   imported — returned 500. Two call sites.
2. The verification update wrote `verified_by` and `verified_at`, neither of
   which exists. Provenance already lives in `finding_events` with actor and
   timestamp, so the phantom columns were dropped rather than added.
3. `db::connect(&cfg)` was passed a `Config` where a `&Path` was expected.
4. `Config` was missing the `log_level` and `log_json` fields `main.rs` read.
5. A findings detail query used a 19-element tuple; sqlx implements `FromRow`
   for tuples only up to arity 16. Replaced with a named struct.
6. `rudrax --version` would have started the server and blocked, because
   arguments were ignored entirely. The installer calls it, so it now parses
   `--version` / `--help` before any startup work.
7. `scripts/build.sh` failed at the first step with "cargo not found": rustup
   puts cargo on PATH from a login shell profile only, and a build script gets
   a non-interactive shell. It now sources `~/.cargo/env` when needed.
8. The same script's embedded-frontend check was decorative. It grepped the
   stripped binary for a crate name that is never present, printed
   `embedded frontend: 0` on a perfectly good build, and `grep -c` returning 1
   also triggered the `|| echo unknown` fallback, so it printed both. It now
   greps for the hashed asset filenames vite just emitted and exits non-zero
   when they are absent.

A schema-versus-SQL sweep across all 17 tables was run after (1) and (2) to
confirm no other INSERT, UPDATE or single-table SELECT references a column that
does not exist.

## Not tested

Honest gaps, in rough order of how much they matter:

- **Managed tool runs end-to-end.** No Docker images were pulled, so Nuclei,
  Schemathesis and interactsh were never actually executed. The launch path,
  profile validation, authorization and scope gating were exercised; container
  execution, output streaming and report parsing against real tool output were
  not. Report *parsing* was tested with a hand-written Nuclei JSONL record.
- **Burp, ZAP and Caido workspaces.** None of the three is installed on this
  host. Health probing and the gate UI were exercised against the
  "not installed" path only; the embedded vendor UI was never loaded.
- **Browser UI.** The frontend compiles, type-checks and is served, but no
  interaction was driven through a real browser. Layout, keyboard shortcuts,
  the command palette and the CodeMirror editors are unverified visually.
- **Retention and cleanup.** The age-out path for request history and run logs
  was not run against aged data.
- **Behaviour under TLS and behind nginx.** Everything above ran on plain HTTP
  over loopback with `RUDRAX_SECURE_COOKIES=false`. The Secure-cookie path and
  the WebSocket through the proxy are untested.
- **Upgrade over an existing database.** `install.sh` claims to preserve data;
  that claim has not been exercised with a populated instance.
- **Concurrency.** Single-client tests only. The run-slot semaphore and SQLite
  write contention under parallel operators are unverified.

## Reproducing

```sh
# terminal 1
cd backend && RUDRAX_DATA_DIR=/tmp/rx/data RUDRAX_SECRETS_DIR=/tmp/rx/secrets \
  RUDRAX_BIND=127.0.0.1:8799 RUDRAX_SECURE_COOKIES=false \
  RUDRAX_PUBLIC_BASE=http://127.0.0.1:8799 ./target/debug/rudrax

# terminal 2
python3 scripts/smoke.py /tmp/rx/secrets/setup.token
python3 scripts/smoke_mfa.py
```

Both suites need a fresh database: `smoke.py` asserts that setup is still open,
and `smoke_mfa.py` depends on the account `smoke.py` creates.
