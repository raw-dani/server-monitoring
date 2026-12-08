#!/usr/bin/env python3
"""Sync standard SHSM Cloudflare WAF Custom Rules across all zones in an account.

Preserves any existing non-[SHSM] rules on each zone and updates/appends [SHSM] rules.
Requires a Cloudflare API Token with: Zone -> Zone WAF -> Edit (All zones).
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

import requests

CF_API = "https://api.cloudflare.com/client/v4"

SHSM_CUSTOM_RULES: List[Dict[str, Any]] = [
    {
        "action": "block",
        "description": "[SHSM] Block XMLRPC, Scanners & Heavy Bots",
        "enabled": True,
        "expression": (
            '(http.request.uri.path contains "xmlrpc.php") or '
            '(http.request.uri.path contains "/.env") or '
            '(http.request.uri.path contains "/.git") or '
            '(http.request.uri.path contains "wlwmanifest.xml") or '
            '(http.user_agent contains "Bytespider") or '
            '(http.user_agent contains "PetalBot") or '
            '(http.user_agent contains "RiverBot") or '
            '(http.user_agent contains "KeenableBot") or '
            '(http.user_agent contains "MJ12bot") or '
            '(http.user_agent contains "DotBot")'
        ),
    },
    {
        "action": "managed_challenge",
        "description": "[SHSM] Challenge WP Login & Install",
        "enabled": True,
        "expression": (
            '(http.request.uri.path contains "/wp-login.php") or '
            '(http.request.uri.path contains "/wp-admin/install.php")'
        ),
    },
]

SHSM_RATELIMIT_RULE: Dict[str, Any] = {
    "action": "managed_challenge",
    "description": "[SHSM] Rate Limit WP Login & Ajax",
    "enabled": True,
    "expression": (
        '(http.request.uri.path contains "/wp-login.php") or '
        '(http.request.uri.path contains "/wp-admin/admin-ajax.php" and http.request.method eq "POST")'
    ),
    "ratelimit": {
        "characteristics": ["cf.colo.id", "ip.src"],
        "period": 10,
        "requests_per_period": 15,
        "mitigation_timeout": 10,
    },
}


def merge_shsm_rules(
    existing_rules: List[Dict[str, Any]],
    desired_rules: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Keep all non-[SHSM] rules intact and replace/append [SHSM] rules."""
    preserved = [
        r for r in existing_rules
        if not str(r.get("description", "")).startswith("[SHSM]")
    ]
    return preserved + [dict(r) for r in desired_rules]


def _load_token(cli_token: Optional[str], token_file: str) -> str:
    if cli_token:
        return cli_token.strip()
    env_tok = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if token_file and os.path.isfile(token_file):
        with open(token_file, encoding="utf-8") as fh:
            return fh.read().strip()
    return ""


def _list_active_zones(headers: Dict[str, str], domain_filter: Optional[set[str]] = None) -> List[Dict[str, str]]:
    zones: List[Dict[str, str]] = []
    page = 1
    while True:
        resp = requests.get(
            f"{CF_API}/zones",
            headers=headers,
            params={"status": "active", "page": str(page), "per_page": "50"},
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        if not data.get("success"):
            raise RuntimeError(f"Cloudflare zones API error: {data.get('errors')}")
        for z in data.get("result", []):
            name = str(z.get("name", "")).lower()
            if domain_filter and name not in domain_filter:
                continue
            zones.append({"id": str(z["id"]), "name": name})
        info = data.get("result_info", {})
        if page >= int(info.get("total_pages", 1)):
            break
        page += 1
    return zones


def sync_zone_phase(
    zone_id: str,
    phase: str,
    desired_rules: List[Dict[str, Any]],
    headers: Dict[str, str],
    dry_run: bool = False,
) -> Tuple[bool, str]:
    """Fetch entrypoint ruleset for phase, merge [SHSM] rules, and PUT back."""
    url = f"{CF_API}/zones/{zone_id}/rulesets/phases/{phase}/entrypoint"
    existing: List[Dict[str, Any]] = []
    resp_get = requests.get(url, headers=headers, timeout=15)
    if resp_get.status_code == 200:
        existing = resp_get.json().get("result", {}).get("rules", []) or []
    elif resp_get.status_code != 404:
        return False, f"GET {phase} HTTP {resp_get.status_code}: {resp_get.text[:160]}"

    merged = merge_shsm_rules(existing, desired_rules)
    if dry_run:
        return True, f"[DRY-RUN] {phase}: would apply {len(merged)} rule(s) ({len(merged) - len(desired_rules)} existing preserved)"

    resp_put = requests.put(
        url,
        headers=headers,
        json={"rules": merged},
        timeout=15,
    )
    if resp_put.status_code in (200, 201):
        return True, f"Updated {phase} ({len(merged)} total rules)"
    return False, f"PUT {phase} HTTP {resp_put.status_code}: {resp_put.text[:200]}"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Sync SHSM Cloudflare WAF Custom Rules across all zones.")
    parser.add_argument("--token", default=None, help="Cloudflare API token (else CLOUDFLARE_API_TOKEN or token file)")
    parser.add_argument("--token-file", default="/etc/shsm/secrets/cloudflare_token", help="Path to Cloudflare API token file")
    parser.add_argument("--domains", default="", help="Comma-separated domains to filter (default: all active zones)")
    parser.add_argument("--include-ratelimit", action="store_true", help="Also sync 1 Rate Limiting rule (WP Login & Ajax)")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying Cloudflare rules")
    args = parser.parse_args(argv)

    token = _load_token(args.token, args.token_file)
    if not token:
        print("[ERROR] Cloudflare API token not found. Pass --token, set CLOUDFLARE_API_TOKEN, or populate /etc/shsm/secrets/cloudflare_token.", file=sys.stderr)
        return 1

    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    dom_filter = {d.strip().lower() for d in args.domains.split(",") if d.strip()} or None

    try:
        zones = _list_active_zones(headers, dom_filter)
    except Exception as exc:
        print(f"[ERROR] Failed to list Cloudflare zones: {exc}", file=sys.stderr)
        return 1

    if not zones:
        print("[INFO] No matching active Cloudflare zones found.")
        return 0

    print(f"Found {len(zones)} active zone(s). Syncing WAF rules...")
    failures = 0
    for z in zones:
        ok1, msg1 = sync_zone_phase(z["id"], "http_request_firewall_custom", SHSM_CUSTOM_RULES, headers, dry_run=args.dry_run)
        print(f"  {z['name']:<32} {'OK' if ok1 else 'ERR'}  {msg1}")
        if not ok1:
            failures += 1
        if args.include_ratelimit:
            ok2, msg2 = sync_zone_phase(z["id"], "http_ratelimit", [SHSM_RATELIMIT_RULE], headers, dry_run=args.dry_run)
            print(f"  {z['name']:<32} {'OK' if ok2 else 'ERR'}  {msg2}")
            if not ok2:
                failures += 1

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
