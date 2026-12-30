#!/usr/bin/env bash
#
# Install RudraX as a systemd service on a Debian/Ubuntu host.
#
# Idempotent: safe to re-run to upgrade a binary in place. It never touches an
# existing database, master key or env file — an upgrade that silently reset
# either would destroy the engagement record.
set -euo pipefail

PREFIX=/opt/rudrax
DATA_DIR=/var/lib/rudrax
CONF_DIR=/etc/rudrax
SECRETS_DIR="$CONF_DIR/secrets"
SERVICE_USER=rudrax

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_SRC="$ROOT/backend/target/release/rudrax"

say() { printf '\n== %s ==\n' "$1"; }
die() { printf 'error: %s\n' "$1" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run this with sudo"
[ -f "$BIN_SRC" ] || die "no release binary at $BIN_SRC — run scripts/build.sh first"

say "service account"
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  # A system account with no shell and no home: it only ever runs one binary.
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
  echo "created $SERVICE_USER"
else
  echo "$SERVICE_USER already exists"
fi

# Managed tool runs talk to the docker socket. Without this the panel still
# works; those workspaces simply report the tool as unavailable.
if getent group docker >/dev/null 2>&1; then
  usermod -aG docker "$SERVICE_USER"
  echo "added $SERVICE_USER to the docker group"
else
  echo "no docker group on this host; managed runs will be unavailable"
fi

say "directories"
install -d -m 0755 -o root          -g root          "$PREFIX" "$PREFIX/bin"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
install -d -m 0750 -o root          -g "$SERVICE_USER" "$CONF_DIR"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$SECRETS_DIR"

say "binary"
# Stop first so the running image is not replaced underneath an open database.
if systemctl is-active --quiet rudrax; then
  systemctl stop rudrax
  echo "stopped the running service"
fi
install -m 0755 -o root -g root "$BIN_SRC" "$PREFIX/bin/rudrax"
"$PREFIX/bin/rudrax" --version 2>/dev/null || true

say "nuclei templates"
# The nuclei image ships with no templates and the backend runs it with
# -disable-update-check, so a scan fails with "no templates provided" unless a
# checkout is present on the host and bind-mounted read-only into each run.
# Populate it once here; re-running only pulls deltas, so this is cheap on
# upgrade. Skipped when docker or the image is unavailable — the panel still
# runs, that one workspace just reports templates missing.
TEMPLATES_DIR="$DATA_DIR/nuclei-templates"
NUCLEI_IMAGE="${RUDRAX_NUCLEI_IMAGE:-projectdiscovery/nuclei:latest}"
install -d -m 0755 -o "$SERVICE_USER" -g "$SERVICE_USER" "$TEMPLATES_DIR"
if command -v docker >/dev/null 2>&1 && docker image inspect "$NUCLEI_IMAGE" >/dev/null 2>&1; then
  if [ -d "$TEMPLATES_DIR/http" ]; then
    echo "templates already present; refreshing"
  else
    echo "downloading nuclei-templates (one-time, ~15k files)"
  fi
  # No --cap-drop here: this one-off container must write the mount. Network is
  # required to reach the templates release.
  docker run --rm -v "$TEMPLATES_DIR:/templates" "$NUCLEI_IMAGE" \
    -update-templates -update-template-dir /templates >/dev/null 2>&1 \
    && echo "templates ready at $TEMPLATES_DIR" \
    || echo "template update failed; run it by hand (see deploy/rudrax.env.example)"
  chown -R "$SERVICE_USER:$SERVICE_USER" "$TEMPLATES_DIR"
  chmod -R a+rX "$TEMPLATES_DIR"
else
  echo "docker or image $NUCLEI_IMAGE unavailable; skipping — nuclei runs will"
  echo "report templates missing until you populate $TEMPLATES_DIR"
fi

say "configuration"
if [ -f "$CONF_DIR/rudrax.env" ]; then
  echo "keeping the existing $CONF_DIR/rudrax.env"
  echo "compare it against deploy/rudrax.env.example for new settings"
else
  install -m 0640 -o root -g "$SERVICE_USER" \
    "$ROOT/deploy/rudrax.env.example" "$CONF_DIR/rudrax.env"
  echo "installed a default env file — EDIT RUDRAX_PUBLIC_BASE before starting"
fi

say "systemd unit"
install -m 0644 -o root -g root "$ROOT/deploy/rudrax.service" \
  /etc/systemd/system/rudrax.service
systemctl daemon-reload
systemctl enable rudrax >/dev/null
echo "unit installed and enabled"

say "next steps"
cat <<'EOS'
1. Edit /etc/rudrax/rudrax.env — at minimum set RUDRAX_PUBLIC_BASE to the
   hostname users will actually reach. TOTP enrolment labels and report links
   are built from it.

2. Start the service and read the first-run token out of the journal:
     sudo systemctl start rudrax
     sudo journalctl -u rudrax -n 40 --no-pager

   The same token is written to /etc/rudrax/secrets/setup.token and is
   destroyed once the administrator account exists.

3. Put nginx in front of it (deploy/nginx-rudrax.conf) and obtain a
   certificate for the same hostname. The backend listens on loopback only;
   without a proxy nothing is reachable from outside the host.

4. Sign in and enrol a TOTP authenticator before recording any engagement.
EOS
