#!/bin/bash
# setup-playwright.sh: Install Node.js + Playwright on the rustguac host.
# Run once as root (or with sudo) to prepare the machine for login scripts.
#
# This does NOT install Playwright's bundled browsers: we connect to the
# already-running Chromium instance via CDP (connectOverCDP), so only the
# Playwright Node.js library is needed.

set -euo pipefail

echo "=== rustguac Playwright setup ==="

# 1. Install Node.js (Debian 13 has nodejs 22.x in repos)
if command -v node &>/dev/null; then
    echo "Node.js already installed: $(node --version)"
else
    echo "Installing Node.js..."
    apt-get update -qq
    apt-get install -y -qq nodejs npm
    echo "Installed Node.js $(node --version)"
fi

# 2. Create scripts directory
SCRIPTS_DIR="/opt/rustguac/scripts"
mkdir -p "$SCRIPTS_DIR"

# 3. Install Playwright as a local package in the scripts directory
cd "$SCRIPTS_DIR"
if [ ! -f package.json ]; then
    echo "Initializing npm package..."
    npm init -y --silent
fi

echo "Installing playwright-core..."
npm install --save playwright-core 2>&1 | tail -3

# playwright-core is the library-only package (no bundled browsers).
# We use connectOverCDP() to attach to the existing Chromium, so we
# don't need playwright's browser binaries at all.

# 4. Set ownership so the rustguac user can execute scripts
chown -R rustguac:rustguac "$SCRIPTS_DIR"

echo ""
echo "=== Setup complete ==="
echo "Scripts directory: $SCRIPTS_DIR"
echo "Node.js: $(node --version)"
echo "playwright-core: $(node -e "console.log(require('playwright-core/package.json').version)")"
echo ""
echo "Login scripts should be placed in $SCRIPTS_DIR"
echo "and referenced by filename in address book entries."
