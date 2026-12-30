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
command -v cargo >/dev/null || { echo "cargo not found; install Rust"; exit 1; }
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
say "done"
ls -lh "$BIN"
printf 'embedded frontend: %s\n' \
  "$(strings "$BIN" 2>/dev/null | grep -c 'rudrax-frontend' || echo 'unknown')"
printf '\nRun it with:\n  RUDRAX_DATA_DIR=./data RUDRAX_SECRETS_DIR=./secrets %s\n' "$BIN"
