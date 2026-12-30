#!/usr/bin/env python3
"""Second-pass smoke test: MFA enrolment, the MFA gate, and the event stream.

These paths are stateful (enrolling MFA changes how login behaves afterwards),
so they run against their own account rather than the one smoke.py uses.
"""
import base64
import hashlib
import hmac
import http.cookiejar
import json
import struct
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8799"
ADMIN_USER = "smokeadmin"
ADMIN_PASS = "correct-horse-battery-staple-42"

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
CSRF = {"v": ""}
FAILED = []


def call(method, path, body=None, raw=False):
    url = f"{BASE}{path}"
    data = None
    headers = {"Accept": "application/json", "User-Agent": "rudrax-smoke2/1.0"}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if method not in ("GET", "HEAD") and CSRF["v"]:
        headers["X-RudraX-CSRF"] = CSRF["v"]
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=20) as r:
            payload, status = r.read(), r.status
    except urllib.error.HTTPError as e:
        payload, status = e.read(), e.code
    if raw:
        return status, payload
    try:
        return status, json.loads(payload)
    except Exception:
        return status, {"_raw": payload[:300].decode(errors="replace")}


def check(name, cond, detail=""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))
    if not cond:
        FAILED.append(f"{name}: {detail}")


def totp(secret_b32: str, when: int | None = None) -> str:
    """RFC 6238 TOTP, SHA-1, 6 digits, 30s step — what authenticator apps do."""
    pad = "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(secret_b32.upper() + pad)
    counter = struct.pack(">Q", int((when or time.time()) // 30))
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return f"{code % 1_000_000:06d}"


print("== sign in as the admin ==")
st, body = call("POST", "/api/auth/login", {"username": ADMIN_USER, "password": ADMIN_PASS})
check("login succeeds", st == 200, f"{st} {body}")
CSRF["v"] = body.get("csrf_token", "")

print("== create an operator account ==")
st, body = call("POST", "/api/users", {
    "username": "smokeop", "password": "operator-passphrase-long-enough",
    "role": "operator", "email": "op@example.test",
})
check("the operator is created", st == 200, f"{st} {body}")

print("== role separation: an operator cannot read the audit log ==")
op_jar = http.cookiejar.CookieJar()
op_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(op_jar))
saved_opener, saved_csrf = opener, CSRF["v"]
opener = op_opener
CSRF["v"] = ""
st, body = call("POST", "/api/auth/login",
                {"username": "smokeop", "password": "operator-passphrase-long-enough"})
check("the operator can sign in", st == 200, f"{st} {body}")
CSRF["v"] = body.get("csrf_token", "")
st, body = call("GET", "/api/audit")
check("the operator is refused the audit log", st == 403, f"{st} {body}")
st, body = call("POST", "/api/users", {
    "username": "escalate", "password": "another-long-passphrase-x", "role": "admin",
})
check("the operator cannot create users", st == 403, f"{st} {body}")
opener, CSRF["v"] = saved_opener, saved_csrf

print("== MFA enrolment ==")
st, enroll = call("POST", "/api/auth/mfa/enroll")
check("enrolment starts", st == 200, f"{st} {enroll}")
secret = enroll.get("secret", "")
check("a secret is issued", len(secret) >= 16, str(enroll)[:200])
check("a QR code is returned", len(enroll.get("qr_png_base64", "")) > 100)
check("the otpauth URI names the account",
      ADMIN_USER in enroll.get("otpauth_url", ""), enroll.get("otpauth_url", ""))

print("== a wrong code does not enable MFA ==")
st, body = call("POST", "/api/auth/mfa/confirm", {"code": "000000"})
check("a wrong confirmation code is refused", st in (400, 401), f"{st} {body}")

print("== confirm with a real TOTP code ==")
st, body = call("POST", "/api/auth/mfa/confirm", {"code": totp(secret)})
check("MFA is enabled", st == 200, f"{st} {body}")
codes = body.get("recovery_codes", [])
check("recovery codes are issued", len(codes) >= 5, f"{len(codes)} codes")

st, me = call("GET", "/api/auth/me")
check("the account now reports MFA on", me.get("totp_enabled") is True, str(me.get("totp_enabled")))

print("== sign out, then the MFA gate applies ==")
call("POST", "/api/auth/logout")
jar.clear()
st, body = call("POST", "/api/auth/login", {"username": ADMIN_USER, "password": ADMIN_PASS})
check("login now demands a second factor", body.get("mfa_required") is True, f"{st} {body}")
CSRF["v"] = body.get("csrf_token", "")

print("== a half-authenticated session is not a session ==")
st, body = call("GET", "/api/projects")
check("project data is refused before the second factor", st == 401, f"{st} {body}")

print("== a wrong TOTP code is refused ==")
st, body = call("POST", "/api/auth/mfa", {"code": "000000"})
check("a wrong TOTP code is refused", st in (400, 401), f"{st} {body}")

print("== the correct TOTP code completes sign-in ==")
st, body = call("POST", "/api/auth/mfa", {"code": totp(secret)})
check("the second factor is accepted", st == 200, f"{st} {body}")
CSRF["v"] = body.get("csrf_token", CSRF["v"])
st, body = call("GET", "/api/projects")
check("project data is now readable", st == 200, f"{st} {body}")

print("== a recovery code works once ==")
call("POST", "/api/auth/logout")
jar.clear()
st, body = call("POST", "/api/auth/login", {"username": ADMIN_USER, "password": ADMIN_PASS})
CSRF["v"] = body.get("csrf_token", "")
one = codes[0]
st, body = call("POST", "/api/auth/mfa/recovery", {"code": one})
check("a recovery code is accepted", st == 200, f"{st} {body}")
remaining = body.get("remaining_recovery_codes")
check("the remaining count drops", remaining == len(codes) - 1, f"{remaining} of {len(codes)}")
CSRF["v"] = body.get("csrf_token", CSRF["v"])

call("POST", "/api/auth/logout")
jar.clear()
st, body = call("POST", "/api/auth/login", {"username": ADMIN_USER, "password": ADMIN_PASS})
CSRF["v"] = body.get("csrf_token", "")
st, body = call("POST", "/api/auth/mfa/recovery", {"code": one})
check("the same recovery code cannot be reused", st in (400, 401), f"{st} {body}")

st, body = call("POST", "/api/auth/mfa", {"code": totp(secret)})
check("TOTP still works after recovery use", st == 200, f"{st} {body}")
CSRF["v"] = body.get("csrf_token", CSRF["v"])

print("== session listing and revocation ==")
st, body = call("GET", "/api/auth/sessions")
sessions = body.get("sessions", [])
check("sessions are listed", len(sessions) >= 1, str(st))
current = [s for s in sessions if s.get("current")]
check("exactly one session is marked current", len(current) == 1, str(len(current)))

print("== the WebSocket event stream ==")
# A raw WebSocket handshake over the same cookie, so no extra dependency.
import socket

cookie_header = "; ".join(f"{c.name}={c.value}" for c in jar)
key = base64.b64encode(b"0123456789abcdef").decode()
sock = socket.create_connection(("127.0.0.1", 8799), timeout=10)
sock.sendall(
    f"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:8799\r\nUpgrade: websocket\r\n"
    f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    f"Cookie: {cookie_header}\r\n\r\n".encode()
)
resp = sock.recv(4096)
check("the event stream upgrades for an authenticated session",
      b"101" in resp.split(b"\r\n")[0], resp.split(b"\r\n")[0].decode(errors="replace"))

# Read the first frame: the server sends a "hello" immediately on connect.
frame = sock.recv(4096)
payload = b""
if len(frame) >= 2:
    ln = frame[1] & 0x7F
    start = 2 if ln < 126 else (4 if ln == 126 else 10)
    payload = frame[start:start + (ln if ln < 126 else len(frame))]
check("the stream sends an opening frame", b"hello" in payload, payload[:120].decode(errors="replace"))
sock.close()

print("== the event stream rejects an unauthenticated client ==")
sock = socket.create_connection(("127.0.0.1", 8799), timeout=10)
sock.sendall(
    f"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:8799\r\nUpgrade: websocket\r\n"
    f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
)
resp = sock.recv(4096)
first = resp.split(b"\r\n")[0]
check("an unauthenticated upgrade is refused", b"101" not in first, first.decode(errors="replace"))
sock.close()

print("== an admin can clear another user's MFA ==")
st, users = call("GET", "/api/users")
op = next((u for u in users.get("users", []) if u["username"] == "smokeop"), None)
check("the operator appears in the user list", op is not None, str(users)[:200])
if op:
    st, body = call("DELETE", f"/api/users/{op['id']}/mfa")
    check("clearing MFA is allowed and reports revoked sessions",
          st == 200 and "sessions_revoked" in body, f"{st} {body}")

print()
if FAILED:
    print(f"FAILURES ({len(FAILED)}):")
    for f in FAILED:
        print(f"  - {f}")
    sys.exit(1)
print("ALL MFA / STREAM CHECKS PASSED")
