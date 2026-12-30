#!/usr/bin/env bash
#
# Build a release binary with the frontend embedded in it.
#
# Order matters: rust-embed reads frontend/dist at compile time, so the
# frontend must be built first or the binary ships without a UI.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

say() { printf '\n== %s ==\n' "$1"; }

say "checking the toolchain"
# rustup installs into ~/.cargo/bin, which only lands on PATH from a login
# shell profile. Build scripts and CI runners get a non-interactive shell, so
# source the env file when cargo is not already visible.
if ! command -v cargo >/dev/null && [ -f "$HOME/.cargo/env" ]; then
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
command -v cargo >/dev/null || { echo "cargo not found; install Rust (https://rustup.rs)"; exit 1; }
command -v npm   >/dev/null || { echo "npm not found; install Node 22 or newer"; exit 1; }
printf 'rust: %s\nnode: %s\n' "$(cargo --version)" "$(node --version)"

say "building the frontend"
cd "$ROOT/frontend"
if [ ! -d node_modules ]; then
  npm ci --no-audit --no-fund 2>/dev/null || npm install --no-audit --no-fund
fi
npm run build

if [ ! -f dist/index.html ]; then
  echo "frontend build produced no dist/index.html; refusing to build a UI-less binary"
  exit 1
fi

say "type-checking the frontend"
# Warnings are tolerated; type errors are not.
npm run check || { echo "svelte-check reported errors"; exit 1; }

say "testing the backend"
cd "$ROOT/backend"
cargo test --bin rudrax --quiet

say "building the release binary"
# Release profile uses fat LTO and a single codegen unit: slow to build, but it
# is the artifact that gets deployed, and size matters when it carries the UI.
cargo build --release

BIN="$ROOT/backend/target/release/rudrax"

say "verifying the embedded frontend"
# The release profile strips symbols, so searching for a crate name finds
# nothing even on a correct build. rust-embed stores the asset *paths*, so the
# hashed filenames vite just produced are the honest marker: if the binary does
# not contain them, it was linked against stale or absent assets.
ASSET_JS="$(basename "$(ls "$ROOT/frontend/dist/assets/"index-*.js | head -1)")"
if grep -q -a "$ASSET_JS" "$BIN" && grep -q -a 'id="app"' "$BIN"; then
  echo "ok: $ASSET_JS and the SPA shell are embedded"
else
  echo "FAILED: $ASSET_JS is not present in the binary"
  echo "The binary would serve the API with no UI. Check rust-embed's path in"
  echo "backend/src/static_assets.rs against frontend/dist."
  exit 1
fi

# Confirm the binary runs at all before claiming success. --version is handled
# before any startup work, so this cannot leave a server listening.
"$BIN" --version || { echo "FAILED: the binary does not execute"; exit 1; }

say "done"
ls -lh "$BIN"
printf '\nRun it with:\n  RUDRAX_DATA_DIR=./data RUDRAX_SECRETS_DIR=./secrets %s\n' "$BIN"
