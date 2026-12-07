"""Independent platform detection for Panel, OS Family, Web Server, and MTA.

Keeps SHSM compatible with both CyberPanel (Ubuntu/OpenLiteSpeed/Postfix) and
cPanel/WHM (Ubuntu LTS or AlmaLinux/Rocky/CloudLinux, Apache EA4 or LiteSpeed, Exim).
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Dict, Optional

if TYPE_CHECKING:
    from shsm.core.context import Context


def detect_panel(ctx: Optional[Context] = None) -> str:
    """Detect active hosting control panel: 'cpanel' | 'cyberpanel' | 'generic'."""
    if ctx is not None:
        cfg_val = str(ctx.config.get("system.panel", "auto")).strip().lower()
        if cfg_val in ("cpanel", "cyberpanel", "generic"):
            return cfg_val

    if os.path.exists("/usr/local/cpanel/version") or os.path.isdir("/usr/local/cpanel"):
        return "cpanel"
    if os.path.isdir("/usr/local/CyberCP") or os.path.isdir("/usr/local/CyberPanel"):
        return "cyberpanel"
    return "generic"


def detect_os_family(os_release_path: str = "/etc/os-release") -> str:
    """Detect Linux OS family: 'debian' (apt) or 'rhel' (dnf/yum)."""
    if not os.path.isfile(os_release_path):
        return "debian"
    try:
        with open(os_release_path, encoding="utf-8", errors="replace") as fh:
            text = fh.read().lower()
        for tok in ("almalinux", "rocky", "cloudlinux", "centos", "rhel", "fedora"):
            if tok in text:
                return "rhel"
        if "ubuntu" in text or "debian" in text:
            return "debian"
    except OSError:
        pass
    return "debian"


def detect_web_server(ctx: Optional[Context] = None) -> str:
    """Detect active web server: 'openlitespeed' | 'litespeed' | 'apache' | 'nginx' | 'unknown'."""
    if ctx is not None:
        cfg_val = str(ctx.config.get("system.webserver", "auto")).strip().lower()
        if cfg_val in ("openlitespeed", "litespeed", "apache", "nginx"):
            return cfg_val

    if os.path.exists("/usr/local/lsws/bin/openlitespeed"):
        return "openlitespeed"
    if os.path.exists("/usr/local/lsws/bin/lshttpd") or os.path.exists("/usr/local/lsws/bin/litespeed"):
        return "litespeed"
    if (
        os.path.exists("/usr/sbin/httpd")
        or os.path.exists("/usr/sbin/apache2")
        or os.path.isdir("/etc/apache2/logs/domlogs")
    ):
        return "apache"
    if os.path.exists("/usr/sbin/nginx"):
        return "nginx"
    return "unknown"


def detect_mta(ctx: Optional[Context] = None) -> str:
    """Detect active mail transfer agent: 'exim' | 'postfix' | 'sendmail' | 'none'."""
    if ctx is not None:
        cfg_val = str(ctx.config.get("system.mta", "auto")).strip().lower()
        if cfg_val in ("exim", "postfix", "sendmail", "none"):
            return cfg_val

    if os.path.exists("/usr/sbin/exim") or os.path.isdir("/var/spool/exim"):
        return "exim"
    if os.path.exists("/usr/sbin/postqueue") or os.path.isdir("/var/spool/postfix"):
        return "postfix"
    if os.path.isdir("/var/spool/mqueue"):
        return "sendmail"
    return "none"


def get_platform_profile(ctx: Optional[Context] = None) -> Dict[str, str]:
    """Return full detected platform matrix (panel x os_family x webserver x mta)."""
    return {
        "panel": detect_panel(ctx),
        "os_family": detect_os_family(),
        "webserver": detect_web_server(ctx),
        "mta": detect_mta(ctx),
    }
