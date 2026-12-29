#!/bin/bash
set -e

trap "kill 0" EXIT

# Install cargo-watch if not present
if ! command -v cargo-watch &> /dev/null
then
  echo "cargo watch not found. Installing..."
  cargo install cargo-watch
fi

# Application configuration lives in Bytebury Vault (no local .env file).
# Only BYTEBURY_API_TOKEN is needed in the shell environment.
if [ -z "${BYTEBURY_API_TOKEN:-${BYTEBURY_API_KEY:-}}" ]; then
  echo "❌ BYTEBURY_API_TOKEN is not set."
  echo "   Export your Bytebury API token (https://bytebury.com/api-keys) and run ./dev.sh again:"
  echo "   export BYTEBURY_API_TOKEN=bb_live_..."
  exit 1
fi

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git config core.hooksPath .githooks
  echo "✅ Git hooks enabled."
fi

# Install npm deps if missing (Tailwind + Playwright live here)
if [ ! -d node_modules ]; then
  echo "📦 installing npm deps..."
  npm install
fi

# Start the tailwind watcher in the background so HTML/CSS edits regenerate
# public/styles.css automatically. `--watch=always` keeps the watcher alive
# when stdin closes — without it, IDE run consoles (RustRover) trigger a single
# build at startup and then the watcher exits, leaving styles.css stale.
echo "🎨 Starting Tailwind watcher..."
npx tailwindcss \
  -i ./public/styles/tailwind.css \
  -o ./public/styles.css \
  --watch=always &

# Start the dev server in the foreground; the EXIT trap kills the tailwind bg job.
# On startup, the app loads its development secrets from Bytebury Vault and runs
# embedded SQLx migrations automatically.
echo "🦀 Starting Rust dev server..."
export GIT_HASH=$(git rev-parse HEAD 2>/dev/null || echo "unknown")
cargo watch -x 'run --bin homebody-server'
