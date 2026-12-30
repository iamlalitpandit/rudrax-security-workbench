# Contributing

Thanks for wanting to help. This document covers how to build the project, what
a reviewable change looks like, and the rules that are not negotiable because
they protect the people using RudraX against real targets.

## Ground rules

- **Authorized testing only.** Do not submit code, templates or examples whose
  purpose is to attack systems the operator has no authorization for, to evade
  detection, or to pivot beyond an agreed scope.
- **Fail closed.** A change that lets a managed operation run without a valid
  authorization record, or outside the configured scope, will not be merged.
  The deny list (loopback, link-local, cloud metadata, RudraX's own host) is
  permanent.
- **No new secret-handling shortcuts.** Credentials stay sealed with the master
  key, out of run arguments, out of logs, out of reports.
- **No redistribution of third-party tools.** RudraX integrates Burp, ZAP,
  Caido, Nuclei, Schemathesis and interactsh. It must never vendor their
  binaries, licences permitting or not.

## Build

```sh
./scripts/build.sh
```

Order matters: `rust-embed` reads `frontend/dist` at compile time, so the
frontend is built first. The script refuses to continue if the frontend build
produced nothing, because that would silently ship a binary with an API and no
UI.

Requirements: Rust 1.85+, Node 22+. Docker is optional and only needed for
managed Nuclei / Schemathesis / interactsh runs.

## Tests

```sh
cd backend && cargo test --bin rudrax     # unit tests
cd frontend && npm run check              # svelte-check; type errors fail, warnings do not
python3 scripts/smoke.py                  # core flow against a running instance
python3 scripts/smoke_mfa.py              # MFA, roles, event stream
```

The smoke scripts need a running debug instance with a fresh database;
`docs/VERIFICATION.md` records how that instance was configured and what the
suites actually cover. Keep that file honest — if you add a flow, say what you
exercised and what you did not.

## Pull requests

- One concern per pull request. A scope-engine fix and a UI refactor are two
  pull requests.
- Explain what breaks without the change. For anything touching auth, scope,
  the runner or redaction, say what you tested and paste the real output.
- Add a test with a behavioural change. Security-relevant paths need a negative
  case too: prove the refusal happens, not only that the happy path works.
- Match the surrounding style. The Rust side is plain `rustfmt`; the frontend
  is Svelte 5 runes with TypeScript. Comments explain why, not what.
- Do not commit a database, a master key, an env file or build output. The
  `.gitignore` already covers them; check `git status` before pushing anyway.

## Reporting bugs

Open an issue with the version or commit, the platform, what you expected and
what happened. If it is a vulnerability in RudraX itself, use the private
channel in [SECURITY.md](SECURITY.md) instead.

## Licence

Contributions are accepted under Apache-2.0, the same licence as the project.
