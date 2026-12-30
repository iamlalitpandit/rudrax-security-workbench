#!/bin/sh
# Start the Burp desktop session that RudraX exposes at /workspace/burp/.
#
# Why this script exists: UseBlacklist cannot be set from ~/.vnc/tigervnc.conf
# (that file only understands a fixed set of variables) and vncconfig cannot
# change it at runtime, so it has to be an Xvnc command-line parameter.
#
# Why it must be off here: every connection arrives from websockify on
# 127.0.0.1, so TigerVNC's per-host blacklist sees one single host. Five failed
# or abandoned VncAuth attempts (a reload loop is enough) blacklist loopback,
# and the timeout doubles each time — locking out the only path that can ever
# reach the server. Recovery then needs a server restart, which kills Burp.
#
# Access is still gated: RudraX requires a login before the workspace is
# reachable, Xvnc listens on loopback only, and VncAuth still demands the
# password.
set -eu

DISPLAY_NUM="${DISPLAY_NUM:-:1}"
GEOMETRY="${GEOMETRY:-1920x1080}"
DEPTH="${DEPTH:-24}"
BURP_BIN="${BURP_BIN:-/home/lalit/BurpSuite/BurpSuite}"

# `vncserver -list` prints the display WITHOUT the leading colon ("1", not
# ":1"), so compare against the stripped number.
DISPLAY_ID="${DISPLAY_NUM#:}"
if vncserver -list 2>/dev/null | awk -v d="${DISPLAY_ID}" 'NR>1 && $1==d {found=1} END {exit !found}'; then
    echo "display ${DISPLAY_NUM} already running; leaving it alone"
else
    vncserver "${DISPLAY_NUM}" \
        -localhost yes \
        -geometry "${GEOMETRY}" \
        -depth "${DEPTH}" \
        -UseBlacklist=0
    sleep 3
fi

if pgrep -f 'BurpSuite/jre/bin/java' >/dev/null 2>&1; then
    echo "Burp already running"
else
    echo "starting Burp on ${DISPLAY_NUM}"
    DISPLAY="${DISPLAY_NUM}" XAUTHORITY="${HOME}/.Xauthority" \
        nohup "${BURP_BIN}" >"${HOME}/.vnc/burp-launch.log" 2>&1 &
    sleep 20
fi

# A FlatLaf "unknown color function 'Burp (Light)'" stack trace in the launch
# log is cosmetic; Burp starts anyway.
pgrep -f 'BurpSuite/jre/bin/java' >/dev/null 2>&1 \
    && echo "Burp is running on ${DISPLAY_NUM}" \
    || { echo "Burp failed to start; see ${HOME}/.vnc/burp-launch.log" >&2; exit 1; }
