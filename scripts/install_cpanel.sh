#!/usr/bin/env bash
# ==============================================================================
# SHSM WHM / cPanel Plugin Installer (Supports Ubuntu LTS & AlmaLinux/Rocky/CL)
# Safe, idempotent, non-destructive: never restarts httpd/lsws/exim/csf or
# overwrites active firewall chains, and auto-whitelists current SSH admin IP.
# ==============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Please run as root (sudo bash scripts/install_cpanel.sh)" >&2
    exit 1
fi

if [ ! -d "/usr/local/cpanel" ]; then
    echo "[ERROR] /usr/local/cpanel not found. For CyberPanel/Ubuntu, use scripts/install.sh." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "==> [1/5] Installing SHSM core (auto-detecting apt vs dnf)..."
if command -v apt-get >/dev/null 2>&1; then
    bash "$SCRIPT_DIR/install.sh"
else
    # RHEL / AlmaLinux / Rocky / CloudLinux path
    dnf install -y python3 python3-pip python3-virtualenv ipset sqlite >/dev/null 2>&1 || \
        yum install -y python3 python3-pip ipset sqlite >/dev/null 2>&1 || true

    id -u shsm >/dev/null 2>&1 || useradd --system --home-dir /var/lib/shsm --shell /sbin/nologin shsm
    for grp in adm mail nobody; do
        if getent group "$grp" >/dev/null 2>&1; then
            usermod -aG "$grp" shsm || true
        fi
    done

    mkdir -p /opt/shsm /etc/shsm/secrets /var/lib/shsm /var/log/shsm /var/lib/shsm/locks
    cp -a "$REPO_ROOT/." /opt/shsm/src/
    if [ ! -d "/opt/shsm/venv" ]; then
        python3 -m venv /opt/shsm/venv
    fi
    /opt/shsm/venv/bin/pip install --upgrade pip >/dev/null
    /opt/shsm/venv/bin/pip install -e /opt/shsm/src >/dev/null
    ln -sf /opt/shsm/venv/bin/shsm /usr/local/bin/shsm

    if [ ! -f /etc/shsm/config.yaml ]; then
        cp "$REPO_ROOT/config/config.example.yaml" /etc/shsm/config.yaml
    fi
    cp "$SCRIPT_DIR/shsm.sudoers" /etc/sudoers.d/shsm
    chmod 0440 /etc/sudoers.d/shsm
    chown -R shsm:shsm /var/lib/shsm /var/log/shsm
    chown root:shsm /etc/shsm /etc/shsm/config.yaml /etc/shsm/secrets
    chmod 0750 /etc/shsm /etc/shsm/secrets
    chmod 0640 /etc/shsm/config.yaml

    sudo -u shsm /opt/shsm/venv/bin/shsm db migrate
    /opt/shsm/venv/bin/shsm systemd install --reload || true
    systemctl enable --now --no-block shsm-watch.service 2>/dev/null || true
fi

echo "==> [2/5] Ensuring cPanel Exim/Apache log group permissions for 'shsm'..."
for grp in adm Debian-exim mail mailnull; do
    if getent group "$grp" >/dev/null 2>&1; then
        usermod -aG "$grp" shsm 2>/dev/null || true
    fi
done

echo "==> [3/5] Auto-whitelisting current SSH admin IP (anti-lockout guard)..."
ADMIN_IP="${SSH_CONNECTION:-}"
ADMIN_IP="${ADMIN_IP%% *}"
if [ -n "$ADMIN_IP" ] && [ -f /etc/shsm/config.yaml ]; then
    /opt/shsm/venv/bin/python3 - "$ADMIN_IP" << 'PYEOF'
import ipaddress, sys, yaml
ip = sys.argv[1].strip()
cfg_path = "/etc/shsm/config.yaml"
try:
    ipaddress.ip_address(ip)
except ValueError:
    sys.exit(0)
with open(cfg_path, encoding="utf-8") as fh:
    data = yaml.safe_load(fh) or {}
sec = data.setdefault("security", {})
changed = False
for key in ("ip_whitelist", "root_login_whitelist"):
    lst = sec.setdefault(key, [])
    if isinstance(lst, list) and ip not in lst:
        lst.append(ip)
        changed = True
if changed:
    with open(cfg_path, "w", encoding="utf-8") as fh:
        yaml.safe_dump(data, fh, sort_keys=False)
    print(f"Whitelisted active SSH IP: {ip}")
PYEOF
fi

echo "==> [4/5] Installing WHM CGI entrypoint & AppConfig..."
WHM_CGI_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/shsm"
mkdir -p "$WHM_CGI_DIR"
cp "$REPO_ROOT/integrations/cpanel/whm/index.cgi" "$WHM_CGI_DIR/index.cgi"
chmod 0755 "$WHM_CGI_DIR/index.cgi"
chown root:root "$WHM_CGI_DIR/index.cgi"

/usr/local/cpanel/bin/register_appconfig "$REPO_ROOT/integrations/cpanel/whm/shsm.conf"

echo "==> [5/5] Verifying SHSM config & diagnostics..."
sudo -u shsm /opt/shsm/venv/bin/shsm config validate
sudo -u shsm /opt/shsm/venv/bin/shsm doctor || true
echo "[OK] SHSM WHM Plugin installed! Open WHM -> Plugins -> SHSM Security & Health."
