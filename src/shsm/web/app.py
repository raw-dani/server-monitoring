"""Lightweight WHM/Web Dashboard and JSON handler for SHSM.

Designed to run behind WHM cpsrvd CGI authentication (REMOTE_USER=root) with
zero additional public listening ports and zero external JS build dependencies.
"""

from __future__ import annotations

import html
import json
from typing import Any, Dict, Optional, Tuple

from shsm.core.context import Context
from shsm.core.findings import FindingStatus
from shsm.core.platform import get_platform_profile
from shsm.security import blocked


def build_dashboard_snapshot(ctx: Context) -> Dict[str, Any]:
    """Assemble overview snapshot from SHSM SQLite DB, platform profile, and active firewall."""
    profile = get_platform_profile(ctx)
    latest_checks = (
        [dict(r) for r in ctx.db.query("SELECT check_id, status, summary, checked_at FROM check_results ORDER BY checked_at DESC LIMIT 50")]
        if ctx.db
        else []
    )
    open_findings = ctx.findings.list(statuses=["OPEN"], limit=50) if ctx.db else []
    websites = ctx.inventory.active_websites() if ctx.db else []
    blocked_ips = blocked.list_all_blocked(ctx)

    return {
        "platform": profile,
        "checks": latest_checks,
        "open_findings": open_findings,
        "websites": websites,
        "blocked": blocked_ips[:100],
        "blocked_total": len(blocked_ips),
    }


def handle_whm_action(ctx: Context, action: str, params: Dict[str, str]) -> Tuple[bool, str]:
    """Execute privileged WHM dashboard action (ban, unban, resolve)."""
    act = (action or "").strip().lower()
    if act == "ban":
        ip = params.get("ip", "").strip()
        if not ip:
            return False, "Missing IP address"
        prot, prot_reason = blocked.is_protected_ip(ctx, ip)
        if prot:
            return False, f"Refused to ban protected/whitelisted IP {ip}: {prot_reason}"
        return blocked.ban_ip_unified(ctx, ip, use_iptables=True, reason="WHM Dashboard Manual Ban")
    if act == "unban":
        ip = params.get("ip", "").strip()
        if not ip:
            return False, "Missing IP address"
        ok, msgs = blocked.unban_ip_unified(ctx, ip)
        return ok, "; ".join(msgs)
    if act == "resolve":
        uid = params.get("uid", "").strip()
        note = params.get("note", "Resolved via WHM UI").strip()
        if not uid or not ctx.db:
            return False, "Missing finding UID"
        ok = bool(ctx.findings.set_status(uid, FindingStatus.RESOLVED, note, ctx.now()))
        return ok, f"Finding {uid} resolved" if ok else f"Finding {uid} not found"
    return False, f"Unsupported action: {act}"


def render_whm_response(
    ctx: Context,
    method: str = "GET",
    query: Optional[Dict[str, str]] = None,
    form: Optional[Dict[str, str]] = None,
    remote_user: str = "",
) -> Tuple[int, str, str]:
    """Render WHM CGI response as (http_status, content_type, body)."""
    if remote_user != "root":
        return 403, "text/plain; charset=utf-8", "Forbidden: WHM root authentication required."

    q = query or {}
    f = form or {}
    action_msg = ""
    action_ok: Optional[bool] = None

    if method.upper() == "POST" and f.get("action"):
        action_ok, action_msg = handle_whm_action(ctx, f["action"], f)

    snap = build_dashboard_snapshot(ctx)
    if q.get("format") == "json":
        payload = {"ok": action_ok, "message": action_msg, **snap}
        return 200, "application/json; charset=utf-8", json.dumps(payload, default=str)

    prof = snap["platform"]
    esc = html.escape
    banner = ""
    if action_msg:
        color = "#15803d" if action_ok else "#b91c1c"
        banner = f'<div style="padding:10px 14px;border-radius:6px;background:#f8fafc;border-left:4px solid {color};margin-bottom:16px;">{esc(action_msg)}</div>'

    blocked_rows = "".join(
        f"<tr><td>{esc(str(b.get('source', '')))}</td><td><code>{esc(str(b.get('target', '')))}</code></td>"
        f"<td>{esc(str(b.get('jail_or_chain', '')))}</td><td>{esc(str(b.get('note', '')))}</td>"
        f"<td><form method='post' style='margin:0'><input type='hidden' name='action' value='unban'/>"
        f"<input type='hidden' name='ip' value='{esc(str(b.get('target', '')))}'/>"
        f"<button type='submit'>Unban</button></form></td></tr>"
        for b in snap["blocked"][:25]
    ) or "<tr><td colspan='5'>No blocked IPs found.</td></tr>"

    finding_rows = "".join(
        f"<tr><td><strong>{esc(str(fd.get('severity', '')))}</strong></td>"
        f"<td>{esc(str(fd.get('title', '')))}</td>"
        f"<td><code>{esc(str(fd.get('asset', '')))}</code></td>"
        f"<td><form method='post' style='margin:0'><input type='hidden' name='action' value='resolve'/>"
        f"<input type='hidden' name='uid' value='{esc(str(fd.get('uid', '')))}'/>"
        f"<button type='submit'>Resolve</button></form></td></tr>"
        for fd in snap["open_findings"][:25]
    ) or "<tr><td colspan='4'>No open findings.</td></tr>"

    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>SHSM Security &amp; Health Monitor</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; background: #f1f5f9; color: #0f172a; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 20px; }}
  .card {{ background: #fff; border-radius: 8px; padding: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
  h1 {{ margin-top: 0; font-size: 22px; }}
  h2 {{ font-size: 16px; margin-top: 24px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #e2e8f0; text-align: left; font-size: 13px; }}
  th {{ background: #f8fafc; font-weight: 600; }}
  button {{ padding: 4px 10px; border: 1px solid #cbd5e1; border-radius: 4px; background: #fff; cursor: pointer; }}
  button:hover {{ background: #f1f5f9; }}
  input[type=text] {{ padding: 6px 10px; border: 1px solid #cbd5e1; border-radius: 4px; }}
</style>
</head>
<body>
  <h1>SHSM — Server Health &amp; Security Monitor</h1>
  {banner}
  <div class="grid">
    <div class="card"><div>Panel / OS</div><strong>{esc(prof['panel'])} / {esc(prof['os_family'])}</strong></div>
    <div class="card"><div>Web Server / MTA</div><strong>{esc(prof['webserver'])} / {esc(prof['mta'])}</strong></div>
    <div class="card"><div>Open Findings</div><strong>{len(snap['open_findings'])}</strong></div>
    <div class="card"><div>Blocked Targets</div><strong>{snap['blocked_total']}</strong></div>
    <div class="card"><div>Websites Monitored</div><strong>{len(snap['websites'])}</strong></div>
  </div>

  <div class="card" style="margin-bottom:18px;">
    <form method="post" style="display:flex;gap:8px;align-items:center;">
      <input type="hidden" name="action" value="ban"/>
      <label for="ban-ip"><strong>Manual IP Ban:</strong></label>
      <input id="ban-ip" type="text" name="ip" placeholder="e.g. 203.0.113.10" required/>
      <button type="submit">Ban IP</button>
    </form>
  </div>

  <h2>Active Blocked IPs (Top 25 of {snap['blocked_total']})</h2>
  <table>
    <thead><tr><th>Source</th><th>Target</th><th>Chain/Jail</th><th>Note</th><th>Action</th></tr></thead>
    <tbody>{blocked_rows}</tbody>
  </table>

  <h2>Open Findings ({len(snap['open_findings'])})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Title</th><th>Asset</th><th>Action</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>
</body>
</html>"""
    return 200, "text/html; charset=utf-8", body
