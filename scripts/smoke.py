#!/usr/bin/env python3
"""End-to-end smoke test against a running RudraX instance.

Exercises the real flow an operator goes through: first-run setup, sign-in,
project creation, scope and authorization, the fail-closed checks, a manual
finding and a report export.
"""
import json
import pathlib
import sys
import urllib.error
import urllib.request
import http.cookiejar

BASE = "http://127.0.0.1:8799"
TOKEN_PATH = pathlib.Path(sys.argv[1])

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
CSRF = {"v": ""}
FAILED = []


def call(method, path, body=None, raw=False, expect=None):
    url = f"{BASE}{path}"
    data = None
    headers = {"Accept": "application/json", "User-Agent": "rudrax-smoke/1.0"}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if method not in ("GET", "HEAD") and CSRF["v"]:
        headers["X-RudraX-CSRF"] = CSRF["v"]

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=20) as r:
            payload = r.read()
            status = r.status
    except urllib.error.HTTPError as e:
        payload = e.read()
        status = e.code

    if raw:
        return status, payload
    try:
        parsed = json.loads(payload)
    except Exception:
        parsed = {"_raw": payload[:400].decode(errors="replace")}
    return status, parsed


def check(name, cond, detail=""):
    mark = "PASS" if cond else "FAIL"
    if not cond:
        FAILED.append(f"{name}: {detail}")
    print(f"  [{mark}] {name}" + (f" — {detail}" if detail and not cond else ""))


print("== 1. setup status ==")
st, body = call("GET", "/api/setup/status")
check("setup is required on a fresh database", body.get("setup_required") is True, str(body))

print("== 2. create the administrator ==")
token = TOKEN_PATH.read_text().strip()
st, body = call("POST", "/api/setup", {
    "setup_token": token,
    "username": "smokeadmin",
    "password": "correct-horse-battery-staple-42",
    "email": "admin@example.test",
    "display_name": "Smoke Admin",
})
check("setup returns 200", st == 200, f"{st} {body}")

print("== 3. the setup token is single-use ==")
st, body = call("POST", "/api/setup", {
    "setup_token": token, "username": "second", "password": "another-long-passphrase-here",
})
check("a second setup attempt is refused", st in (403, 409), f"{st} {body}")

print("== 4. a wrong password is rejected ==")
st, body = call("POST", "/api/auth/login", {"username": "smokeadmin", "password": "wrong"})
check("bad credentials give 401", st == 401, f"{st} {body}")

print("== 5. sign in ==")
st, body = call("POST", "/api/auth/login", {
    "username": "smokeadmin", "password": "correct-horse-battery-staple-42",
})
check("login returns 200", st == 200, f"{st} {body}")
CSRF["v"] = body.get("csrf_token", "")
check("a CSRF token is issued", bool(CSRF["v"]))
check("MFA is not yet required for a fresh account", body.get("mfa_required") is False, str(body))

print("== 6. identity ==")
st, me = call("GET", "/api/auth/me")
check("/auth/me returns the account", me.get("username") == "smokeadmin", f"{st} {me}")
check("the first account is an admin", me.get("role") == "admin", str(me.get("role")))

print("== 7. CSRF is enforced on mutations ==")
saved = CSRF["v"]
CSRF["v"] = ""
st, body = call("POST", "/api/projects", {"key": "csrf-probe", "name": "CSRF probe"})
check("a mutation without the CSRF header is refused", st == 403, f"{st} {body}")
CSRF["v"] = saved

print("== 8. create a project ==")
st, body = call("POST", "/api/projects", {
    "key": "smoke-api", "name": "Smoke API review", "client": "Example Ltd",
    "description": "end-to-end smoke test", "retention_days": 30,
})
check("project creation returns 200", st == 200, f"{st} {body}")
pid = body.get("project_id")
check("a project id comes back", isinstance(pid, int), str(body))

print("== 9. fail-closed before authorization ==")
st, body = call("POST", f"/api/projects/{pid}/send", {
    "method": "GET", "url": "https://example.com/", "headers": [], "body": "",
    "label": "should be refused",
})
check("a managed send is refused without authorization", st == 403, f"{st} {body}")

st, body = call("POST", f"/api/projects/{pid}/runs", {
    "tool": "nuclei", "target": "https://example.com", "profile": "safe-passive",
    "confirm_authorized": True,
})
check("a tool run is refused without authorization", st == 403, f"{st} {body}")

print("== 10. scope rules ==")
st, body = call("POST", f"/api/projects/{pid}/scope", {
    "effect": "include", "kind": "domain", "value": "api.example.com", "note": "primary target",
})
check("an include rule is accepted", st == 200, f"{st} {body}")

st, body = call("POST", f"/api/projects/{pid}/scope", {
    "effect": "exclude", "kind": "domain", "value": "admin.example.com", "note": "out of bounds",
})
check("an exclude rule is accepted", st == 200, f"{st} {body}")

print("== 11. hard-denied targets cannot be included ==")
for bad in ["169.254.169.254", "127.0.0.1", "localhost"]:
    st, body = call("POST", f"/api/projects/{pid}/scope", {
        "effect": "include", "kind": "domain" if not bad[0].isdigit() else "ip", "value": bad,
    })
    check(f"including {bad} is refused", st == 400, f"{st} {body}")

print("== 12. record authorization ==")
st, body = call("POST", f"/api/projects/{pid}/authorizations", {
    "reference": "SOW-SMOKE-1", "authorized_by": "Example Security Lead",
    "contact": "sec@example.test",
    "valid_from": "2026-12-01T00:00:00Z", "valid_until": "2027-06-01T00:00:00Z",
    "methods": ["passive", "manual_testing", "active_scan"],
    "notes": "smoke test window",
})
check("authorization is recorded", st == 200, f"{st} {body}")

print("== 13. scope decisions ==")
st, body = call("POST", f"/api/projects/{pid}/scope/check",
                {"target": "https://api.example.com/v1/users", "method": "manual_testing"})
check("an in-scope target is allowed", body.get("allowed") is True, f"{st} {body}")

st, body = call("POST", f"/api/projects/{pid}/scope/check",
                {"target": "https://admin.example.com/", "method": "manual_testing"})
check("an excluded host is refused", body.get("allowed") is False, f"{st} {body}")

st, body = call("POST", f"/api/projects/{pid}/scope/check",
                {"target": "https://nothing-listed.example.org/", "method": "manual_testing"})
check("an unlisted host is refused", body.get("allowed") is False, f"{st} {body}")

st, body = call("POST", f"/api/projects/{pid}/scope/check",
                {"target": "http://169.254.169.254/latest/meta-data/", "method": "passive"})
check("cloud metadata is refused", body.get("allowed") is False, f"{st} {body}")

st, body = call("POST", f"/api/projects/{pid}/scope/check",
                {"target": "https://api.example.com/", "method": "fuzzing"})
check("an unpermitted method is refused", body.get("allowed") is False, f"{st} {body}")

print("== 14. an out-of-scope managed send is still refused ==")
st, body = call("POST", f"/api/projects/{pid}/send", {
    "method": "GET", "url": "https://admin.example.com/", "headers": [], "body": "",
    "label": "excluded host",
})
check("the excluded host is refused at send time", st == 403, f"{st} {body}")

print("== 15. record a finding ==")
st, body = call("POST", f"/api/projects/{pid}/findings", {
    "title": "Broken object level authorization on /orders/{id}",
    "description": "Any authenticated user can read another tenant's order.",
    "severity": "high", "confidence": "certain", "cwe": "CWE-639",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "cvss_score": 6.5,
    "affected_endpoint": "GET /api/v1/orders/{id}",
    "evidence": "Requested order 1041 as tenant B and received tenant A's record.",
    "remediation": "Check tenant ownership server-side on every order read.",
})
check("a manual finding is recorded", st == 200, f"{st} {body}")
fid = body.get("finding_id")

st, body = call("GET", f"/api/projects/{pid}/findings/{fid}")
check("a manual finding starts verified", body.get("verification") == "verified", str(body.get("verification")))

print("== 16. import a tool report ==")
nuclei_jsonl = json.dumps({
    "template-id": "ssl-dns-names", "info": {
        "name": "Mismatched SSL DNS names", "severity": "low",
        "description": "Certificate does not match the host",
        "remediation": "Reissue the certificate",
    },
    "host": "api.example.com", "matched-at": "https://api.example.com:443",
    "type": "ssl",
})
st, body = call("POST", f"/api/projects/{pid}/findings/import",
                {"tool": "nuclei", "content": nuclei_jsonl})
check("a nuclei report imports", st == 200, f"{st} {body}")
check("one finding was imported", body.get("imported") == 1, str(body))

st, body = call("POST", f"/api/projects/{pid}/findings/import",
                {"tool": "nuclei", "content": nuclei_jsonl})
check("re-importing is deduplicated", body.get("duplicates_skipped") == 1, str(body))

st, listing = call("GET", f"/api/projects/{pid}/findings")
imported = [f for f in listing.get("findings", []) if f["source_tool"] == "nuclei"]
check("imported findings are marked unverified",
      bool(imported) and imported[0]["verification"] == "unverified",
      str(imported[:1]))

print("== 17. triage a finding ==")
st, body = call("PATCH", f"/api/projects/{pid}/findings/{fid}",
                {"status": "triaged", "severity": "critical"})
check("a finding can be triaged", st == 200, f"{st} {body}")
st, events = call("GET", f"/api/projects/{pid}/findings/{fid}/events")
check("the change is in the finding's history", len(events.get("events", [])) >= 2, str(events))

print("== 18. reports ==")
for fmt, marker in [("json", b'"findings"'), ("csv", b"severity"), ("html", b"<!doctype html")]:
    st, payload = call("GET", f"/api/projects/{pid}/report?format={fmt}", raw=True)
    ok = st == 200 and marker.lower() in payload.lower()
    check(f"the {fmt} report exports", ok, f"{st} {payload[:120]}")
    if fmt == "html":
        check("the HTML report names the engagement reference", b"SOW-SMOKE-1" in payload)
        check("the HTML report states the scope that was in force",
              b"api.example.com" in payload)

print("== 19. tool inventory ==")
st, body = call("GET", "/api/tools")
tools = {t["id"]: t for t in body.get("tools", [])}
check("all six tools are reported", len(tools) == 6, str(list(tools)))
check("every tool carries an integration note",
      all(t["integration_note"] for t in tools.values()))
check("the proxy tools state the scope boundary",
      all("not filtered by RudraX scope rules" in tools[t]["integration_note"]
          for t in ("burp", "zap", "caido")))
check("OAST is off by default", body.get("oast_enabled") is False)

print("== 20. audit trail ==")
st, body = call("GET", "/api/audit", None)
actions = [e["action"] for e in body.get("entries", [])]
for expected in ["auth.login", "project.created", "finding.created", "report.generated"]:
    check(f"{expected} is audited", expected in actions, str(actions[:12]))
denied = [e for e in body.get("entries", []) if e["result"] == "denied"]
check("refused operations are audited as denied", len(denied) >= 2, str(len(denied)))

print("== 21. the embedded frontend is served ==")
st, payload = call("GET", "/", raw=True)
check("the SPA shell is served", st == 200 and b"<div id=\"app\">" in payload, str(st))
st, payload = call("GET", "/assets/does-not-exist.js", raw=True)
check("a missing asset 404s instead of returning HTML", st == 404, str(st))

print("== 22. sign out ==")
st, body = call("POST", "/api/auth/logout")
check("logout returns 200", st == 200, f"{st} {body}")
st, body = call("GET", "/api/auth/me")
check("the session no longer works", st == 401, f"{st} {body}")

print()
if FAILED:
    print(f"FAILURES ({len(FAILED)}):")
    for f in FAILED:
        print(f"  - {f}")
    sys.exit(1)
print("ALL SMOKE CHECKS PASSED")
