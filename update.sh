#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# redis2github updater
# Usage:
#   ./update.sh                        # copy from local redis2github.py
#   ./update.sh https://example.com/redis2github.py   # download from URL
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

INSTALL_PY="/usr/local/lib/redis2github.py"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOCAL_SRC="$SCRIPT_DIR/redis2github.py"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
ok()   { echo -e "${GREEN}  ✓ $*${NC}"; }
warn() { echo -e "${YELLOW}  ⚠ $*${NC}"; }
err()  { echo -e "${RED}  ✗ $*${NC}"; exit 1; }

echo ""
echo "  redis2github updater"
echo "  ─────────────────────────────────"

URL="${1:-}"

if [[ -n "$URL" ]]; then
    # ── Download from URL ────────────────────────────────────────────────────
    echo "  Downloading from: $URL"
    TMP="$(mktemp /tmp/redis2github_XXXXXX.py)"
    trap 'rm -f "$TMP"' EXIT

    if command -v curl &>/dev/null; then
        curl -fsSL "$URL" -o "$TMP"
    elif command -v wget &>/dev/null; then
        wget -q "$URL" -O "$TMP"
    else
        err "Neither curl nor wget found – cannot download."
    fi

    # Basic sanity check
    if ! grep -q "def main" "$TMP" || ! grep -q "redis2github" "$TMP"; then
        err "Downloaded file does not look like a valid redis2github script."
    fi

    ok "Downloaded OK – installing …"
    sudo cp "$TMP" "$INSTALL_PY"
    sudo chmod 644 "$INSTALL_PY"

else
    # ── Install from local copy ──────────────────────────────────────────────
    if [[ ! -f "$LOCAL_SRC" ]]; then
        err "redis2github.py not found in $SCRIPT_DIR"
    fi
    echo "  Installing from: $LOCAL_SRC"
    sudo cp "$LOCAL_SRC" "$INSTALL_PY"
    sudo chmod 644 "$INSTALL_PY"
fi

ok "Installed to $INSTALL_PY"

# Restart daemon if it was running
PIDFILE="$HOME/.config/redis2github/redis2github.pid"
if [[ -f "$PIDFILE" ]]; then
    PID="$(cat "$PIDFILE")"
    if kill -0 "$PID" 2>/dev/null; then
        warn "Daemon is running (PID $PID) – restarting …"
        redis2github stop 2>/dev/null || true
        sleep 1
        redis2github start --background
        ok "Daemon restarted"
    fi
fi

echo ""
echo -e "${GREEN}  Update complete!${NC}"
echo ""