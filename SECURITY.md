# Security policy

## Reporting a vulnerability in RudraX

Report privately. Do not open a public issue for a vulnerability in RudraX
itself.

- GitHub private advisory: use **Security → Report a vulnerability** on this
  repository. This is the preferred channel.
- Email: security@neelverse.org

Please include the affected version or commit, what an attacker gains, and the
smallest reproduction you have. A proof of concept against your own instance is
useful; do not test against anyone else's deployment to produce one.

What to expect: an acknowledgement, an assessment of severity and affected
versions, a fix or documented mitigation, and credit in the release notes if you
want it. Please give us a reasonable window to ship a fix before disclosing
publicly.

Findings produced *with* RudraX against third-party targets are not RudraX
vulnerabilities. Report those to the target's own security contact.

## Scope of this policy

In scope: the Rust backend, the embedded frontend, the scope engine, the
authorization and audit paths, the run sandboxing, the deployment unit and
nginx configurations in `deploy/`.

Out of scope: vulnerabilities in Burp Suite, OWASP ZAP, Caido, Nuclei,
Schemathesis or interactsh — report those upstream. Also out of scope:
deliberately unsafe configurations (for example `RUDRAX_SECURE_COOKIES=false`
on a public hostname, or binding the backend to a public interface).

## Authorized use only

RudraX is for testing systems you own or are explicitly contracted to test. It
stores an engagement reference, the permitted methods and a validity window, and
refuses its own managed operations without a valid record. That is a control
over this software, not a legal authorization: entering a reference does not
grant you permission, and unauthorized testing is a crime in most
jurisdictions.

Two limits that matter in practice:

- **Scope enforcement covers RudraX's own operations only.** Burp, ZAP and
  Caido reach the network directly once launched. Configure scope inside those
  tools as well, and restrict the host's egress.
- **Out-of-band testing sends data off-host.** `RUDRAX_OAST_ENABLED` is `false`
  by default because the OAST path sends target hostnames to a public
  interactsh server. Turn it on only when that is acceptable for the
  engagement.

## Running it safely

- Keep the backend on loopback. Nginx is the public edge; the backend binds
  `127.0.0.1:8765` by default and nothing should change that.
- Keep MFA on for admin accounts. A password-only session cannot read project
  data by design.
- Back up `/etc/rudrax/secrets/master.key` separately from `/var/lib/rudrax`.
  Both in the same backup defeats the separation; losing the key makes sealed
  credentials unrecoverable.
- Treat the host as sensitive: it holds request/response evidence and tool
  credentials for real engagements.
