# Roadmap

This file exists to keep the README honest. It separates what the repository
actually does today from the direction the project is heading, so nobody
deploys it expecting isolation guarantees that are not implemented yet.

## Built and tested today

- Rust backend and embedded Svelte 5 frontend in a single binary; SQLite
  schema carried in-binary and migrated on start.
- Authorization records: engagement reference, permitted methods, validity
  window. Managed operations are refused without a valid one and the refusal is
  audited.
- Scope engine over include/exclude rules, with a permanent deny list
  (loopback, link-local, cloud metadata, RudraX's own host). It governs
  RudraX's own requests and managed tool runs.
- API workspace: OpenAPI 2/3, GraphQL SDL and protobuf descriptor import;
  scoped request sending with full request/response evidence.
- Managed runs for Nuclei, Schemathesis and interactsh in resource-limited
  Docker containers, one at a time, imported as unverified.
- Gated vendor workspaces: Burp over VNC/noVNC, ZAP over Webswing, Caido over
  its own web UI, each reachable only behind an authenticated session.
- Findings with deduplicating import, triage, verification state and
  per-finding history. Reports in JSON, CSV and HTML with bodies redacted.
- Sessions with Argon2id passwords, TOTP MFA plus recovery codes, CSRF on every
  mutation, login throttling, roles (viewer / operator / admin) and an audit
  trail that records refusals.

## Planned

These are not implemented. Do not read them as current behaviour.

- **Pluggable tool modules.** A declarative manifest (binary or image, probe
  command, launch arguments, workspace type, result parser) so an operator can
  add a tool without patching `backend/src/tools/`. Today each integration is
  compiled in.
- **Per-tool sandboxing.** Vendor tools currently reach the network directly
  once launched; the only isolation is the container limits on managed runs.
  The intent is per-tool network namespaces with an egress allow-list derived
  from the engagement scope, so a misconfigured Burp cannot reach an
  out-of-scope host.
- **Scope propagation into vendor tools.** Push the engagement's include and
  exclude rules into Burp, ZAP and Caido configuration at launch instead of
  asking the operator to re-enter them by hand.
- **More integrations.** Candidates: ffuf, sqlmap, Semgrep, trufflehog,
  Amass/subfinder, testssl.sh, Playwright for authenticated crawls. Each needs
  a result parser that maps into the existing findings model.
- **Collaboration.** Multiple operators on one engagement with per-user
  attribution already exists in the audit trail; shared live state (who is
  looking at what) does not.
- **Containerised deployment.** A compose file for the whole lab, so the
  workbench plus its tools come up together on a fresh host.
- **Packaging.** Prebuilt release binaries for Linux x86-64 and arm64, and a
  signed checksum file.

## Explicitly out of scope

- Judging whether an authorization is genuine. RudraX records it; a human is
  accountable for it.
- Deciding that imported tool output is a real finding. Imports land unverified
  by design.
- Anything whose purpose is evasion, persistence, or reaching targets outside
  an agreed scope.
