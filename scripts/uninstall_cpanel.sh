#!/usr/bin/env bash
# ==============================================================================
# SHSM WHM / cPanel Plugin Uninstaller
# ==============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Please run as root" >&2
    exit 1
fi

echo "==> Unregistering SHSM from WHM AppConfig..."
if [ -x /usr/local/cpanel/bin/unregister_appconfig ]; then
    /usr/local/cpanel/bin/unregister_appconfig shsm || true
fi

rm -rf /usr/local/cpanel/whostmgr/docroot/cgi/shsm
echo "[OK] WHM plugin unregistered. Core CLI/database in /opt/shsm and /var/lib/shsm preserved."
