"""OpenLiteSpeed monitoring: process metrics and incremental multi-vhost log parsing."""

from __future__ import annotations

import glob
import os
import re
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore[assignment]

from shsm.core.context import Context
from shsm.core.findings import CheckStatus, CollectorOutput, Confidence, Severity
from shsm.security import blocked
from shsm.security.blocked import get_protected_whitelist, is_protected_ip

SOURCE = "openlitespeed"
CATEGORY = "health"

# Regex patterns for OpenLiteSpeed access and error logs.
# Supports both standard combined format and CyberPanel's outer-quoted format ("1.2.3.4 ...").
_ACCESS_LOG_LINE = re.compile(
    r'^"?(?P<ip>[^\s"]+) \S+ \S+ \[[^\]]+\] "(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

_PHP_FATAL = re.compile(r"(?i)PHP Fatal error|PHP Parse error|Uncaught Error")
_PHP_MEM = re.compile(r"(?i)Allowed memory size of \d+ bytes exhausted")
_UPSTREAM_TIMEOUT = re.compile(r"(?i)timed out|connection refused|broken pipe|upstream error")
_SSL_HANDSHAKE = re.compile(r"(?i)SSL handshake failed|SSL_accept failed|alert certificate")

# Suspicious URI or attack pattern targeting PHP RCE / PHP2Shell
_EXPLOIT_URI_PATTERN = re.compile(
    r"(?i)(?:\/wp-content\/uploads\/[^\s\?]+\.(?:php|phtml|php\d|pht)\b"
    r"|php:\/\/input|data:\/\/text\/plain"
    r"|\b(?:c99|r57|b374k|wso|alfa|php2shell|webshell|cmd\.php|shell\.php)\b)"
)
_EXPLOIT_HINTS = ("php", "phtml", "pht", "data:", "c99", "r57", "b374k", "wso", "alfa", "shell")

# High-cost WordPress / dynamic endpoints often abused in Layer-7 floods
_HIGH_COST_URI_PATTERN = re.compile(
    r"(?i)(?:/wp-login\.php|/xmlrpc\.php|/wp-json/|/wp-admin/admin-ajax\.php)"
)
_XMLRPC_URI_PATTERN = re.compile(r"(?i)(?:^|/)xmlrpc\.php(?:\?|$)")
_STATIC_EXT_PATTERN = re.compile(
    r"(?i)\.(?:css|js|jpg|jpeg|png|gif|webp|avif|svg|ico|woff2?|ttf|eot|map)(?:\?.*)?$"
)
_DEFAULT_BAD_BOTS = ("riverbot", "keenablebot", "bytespider", "petalbot")


def collect_process_metrics(ctx: Context, out: CollectorOutput) -> None:
    proc_names = tuple(p.lower() for p in ctx.config.get("openlitespeed.process_names", ["openlitespeed", "lshttpd", "litespeed", "lsphp"]))
    matched_count = 0
    total_rss = 0
    if psutil is None:
        out.metric("openlitespeed.process_count", 0)
        out.metric("openlitespeed.memory_bytes", 0)
        out.metric("openlitespeed.cpu_percent", 0.0)
        return

    # Under high attack load, thousands of short-lived lsphp processes spawn/die.
    # We iterate conservatively and limit total inspected to prevent CPU burn.
    try:
        for p in psutil.process_iter(attrs=["name"]):
            try:
                name = (p.info.get("name") or "").lower()
                if any(target in name for target in proc_names):
                    matched_count += 1
                    # Only query memory for primary daemons to save system calls
                    if matched_count <= 50:
                        mem = p.memory_info()
                        if mem:
                            total_rss += getattr(mem, "rss", 0)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except Exception:
        pass

    out.metric("openlitespeed.process_count", matched_count)
    out.metric("openlitespeed.memory_bytes", total_rss)
    out.metric("openlitespeed.cpu_percent", 0.0)


def parse_access_lines(
    lines: List[str],
    bad_bot_agents: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    total_reqs = len(lines)
    status_counts: Dict[str, int] = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0}
    c_5xx = 0
    c_4xx = 0
    suspicious_requests: List[Dict[str, str]] = []
    ip_404_counts: Dict[str, int] = {}
    ip_dynamic_counts: Dict[str, int] = {}
    ip_auth_err_counts: Dict[str, int] = {}
    ip_high_cost_counts: Dict[str, int] = {}
    ip_xmlrpc_counts: Dict[str, int] = {}
    ip_bad_bot_counts: Dict[str, int] = {}

    bot_tokens = tuple(
        str(b).lower() for b in (bad_bot_agents if bad_bot_agents is not None else _DEFAULT_BAD_BOTS) if str(b).strip()
    )

    for line in lines:
        if "SHSM-Monitor" in line:
            continue
        m = _ACCESS_LOG_LINE.search(line)
        if m:
            code = m.group("status")
            path = m.group("path")
            method = (m.group("method") or "GET").upper()
            ip = (m.group("ip") or "").strip('"')
            ua = (m.group("ua") or "").lower()
            if not ip:
                continue

            first_c = code[0] if code else ""
            if first_c == "2":
                status_counts["2xx"] += 1
            elif first_c == "3":
                status_counts["3xx"] += 1
            elif first_c == "4":
                status_counts["4xx"] += 1
                c_4xx += 1
                if code == "404":
                    ip_404_counts[ip] = ip_404_counts.get(ip, 0) + 1
                elif code in ("401", "403"):
                    ip_auth_err_counts[ip] = ip_auth_err_counts.get(ip, 0) + 1
            elif first_c == "5":
                status_counts["5xx"] += 1
                c_5xx += 1
                if code == "503":
                    ip_auth_err_counts[ip] = ip_auth_err_counts.get(ip, 0) + 1
            else:
                status_counts["other"] += 1

            is_static = bool(_STATIC_EXT_PATTERN.search(path))
            if not is_static:
                ip_dynamic_counts[ip] = ip_dynamic_counts.get(ip, 0) + 1

            if _HIGH_COST_URI_PATTERN.search(path) or (method == "POST" and not is_static):
                ip_high_cost_counts[ip] = ip_high_cost_counts.get(ip, 0) + 1

            if _XMLRPC_URI_PATTERN.search(path):
                ip_xmlrpc_counts[ip] = ip_xmlrpc_counts.get(ip, 0) + 1

            if bot_tokens and ua and any(tok in ua for tok in bot_tokens):
                ip_bad_bot_counts[ip] = ip_bad_bot_counts.get(ip, 0) + 1

            path_lower = path.lower()
            if any(h in path_lower for h in _EXPLOIT_HINTS) and _EXPLOIT_URI_PATTERN.search(path):
                suspicious_requests.append({"ip": ip, "path": path, "status": code})

    return {
        "total": total_reqs,
        "5xx": c_5xx,
        "4xx": c_4xx,
        "counts": status_counts,
        "suspicious": suspicious_requests,
        "ip_404_counts": ip_404_counts,
        "ip_dynamic_counts": ip_dynamic_counts,
        "ip_auth_err_counts": ip_auth_err_counts,
        "ip_high_cost_counts": ip_high_cost_counts,
        "ip_xmlrpc_counts": ip_xmlrpc_counts,
        "ip_bad_bot_counts": ip_bad_bot_counts,
    }


def merge_access_stats(acc_list: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Merge multiple parse_access_lines dictionaries across global and vhost logs."""
    merged: Dict[str, Any] = {
        "total": 0,
        "5xx": 0,
        "4xx": 0,
        "counts": {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0},
        "suspicious": [],
        "ip_404_counts": {},
        "ip_dynamic_counts": {},
        "ip_auth_err_counts": {},
        "ip_high_cost_counts": {},
        "ip_xmlrpc_counts": {},
        "ip_bad_bot_counts": {},
    }
    for acc in acc_list:
        merged["total"] += acc.get("total", 0)
        merged["5xx"] += acc.get("5xx", 0)
        merged["4xx"] += acc.get("4xx", 0)
        for k, v in acc.get("counts", {}).items():
            merged["counts"][k] = merged["counts"].get(k, 0) + v
        merged["suspicious"].extend(acc.get("suspicious", []))
        for map_key in (
            "ip_404_counts", "ip_dynamic_counts", "ip_auth_err_counts",
            "ip_high_cost_counts", "ip_xmlrpc_counts", "ip_bad_bot_counts",
        ):
            dst = merged[map_key]
            for ip, cnt in acc.get(map_key, {}).items():
                dst[ip] = dst.get(ip, 0) + cnt
    return merged


def discover_active_access_logs(ctx: Context, active_window_seconds: Optional[int] = None) -> List[str]:
    """Discover global and recently-active CyberPanel vhost access logs with O(1) stat filtering."""
    logs: List[str] = []
    seen = set()

    primary_log = str(ctx.config.get("openlitespeed.access_log", "/usr/local/lsws/logs/access.log"))
    if primary_log and os.path.exists(primary_log):
        logs.append(primary_log)
        seen.add(os.path.abspath(primary_log))

    if not bool(ctx.config.get("openlitespeed.scan_vhost_logs", True)):
        return logs

    globs = ctx.config.get("openlitespeed.vhost_log_globs", ["/home/*/logs/*.access_log"])
    max_logs = int(ctx.config.get("openlitespeed.max_vhost_logs", 200))
    win = int(ctx.config.get("openlitespeed.vhost_active_window_seconds", 300)) if active_window_seconds is None else active_window_seconds
    cutoff = time.time() - win if win > 0 else 0.0

    candidates: List[Tuple[float, str]] = []
    for pattern in globs:
        if "error" in str(pattern).lower():
            continue
        for p in glob.glob(str(pattern)):
            if p.endswith("-bytes_log"):
                continue
            abs_p = os.path.abspath(p)
            if abs_p in seen:
                continue
            try:
                st = os.stat(p)
            except OSError:
                continue
            if st.st_size == 0:
                continue
            if cutoff > 0 and st.st_mtime < cutoff:
                continue
            seen.add(abs_p)
            candidates.append((st.st_mtime, p))

    # Process most recently active vhosts first, capped to max_logs
    candidates.sort(key=lambda x: x[0], reverse=True)
    logs.extend(p for _, p in candidates[:max_logs])
    return logs


def find_l7_offenders(
    ctx: Context,
    acc_info: Dict[str, Any],
    burst_threshold: Optional[int] = None,
) -> Dict[str, Dict[str, Any]]:
    """Evaluate parsed access metrics against L7 flood, high-cost, auth-error, and bad-bot thresholds."""
    wl = get_protected_whitelist(ctx)
    burst_lim = int(ctx.config.get("security.l7_burst_threshold", 300)) if burst_threshold is None else burst_threshold
    high_cost_lim = int(ctx.config.get("security.l7_high_cost_threshold", 80))
    auth_err_lim = int(ctx.config.get("security.l7_auth_error_threshold", 40))
    check_bots = bool(ctx.config.get("security.bad_bot_auto_block", True))

    offenders: Dict[str, Dict[str, Any]] = {}

    def _record(ip: str, reason: str, count: int) -> None:
        prot, _ = is_protected_ip(ctx, ip, wl)
        if prot:
            return
        cur = offenders.get(ip)
        if cur is None:
            offenders[ip] = {"ip": ip, "reasons": [reason], "max_hits": count}
        else:
            cur["reasons"].append(reason)
            if count > cur["max_hits"]:
                cur["max_hits"] = count

    for ip, cnt in acc_info.get("ip_dynamic_counts", {}).items():
        if burst_lim > 0 and cnt >= burst_lim:
            _record(ip, f"L7 burst ({cnt} dynamic reqs)", cnt)

    for ip, cnt in acc_info.get("ip_high_cost_counts", {}).items():
        if high_cost_lim > 0 and cnt >= high_cost_lim:
            _record(ip, f"High-cost/POST flood ({cnt} hits)", cnt)

    for ip, cnt in acc_info.get("ip_auth_err_counts", {}).items():
        if auth_err_lim > 0 and cnt >= auth_err_lim:
            _record(ip, f"401/403/503 flood ({cnt} hits)", cnt)

    if check_bots:
        for ip, cnt in acc_info.get("ip_bad_bot_counts", {}).items():
            if cnt >= 3:
                _record(ip, f"Blocked bot scraper ({cnt} hits)", cnt)

    if bool(ctx.config.get("security.xmlrpc_auto_block", True)):
        xmlrpc_lim = max(1, int(ctx.config.get("security.xmlrpc_threshold", 1)))
        for ip, cnt in acc_info.get("ip_xmlrpc_counts", {}).items():
            if cnt >= xmlrpc_lim:
                _record(ip, f"XML-RPC probe ({cnt} hits)", cnt)

    return offenders


def parse_error_lines(lines: List[str]) -> Dict[str, int]:
    fatals = 0
    mem_exhaust = 0
    timeouts = 0
    ssl_errs = 0

    for line in lines:
        if _PHP_FATAL.search(line):
            fatals += 1
        if _PHP_MEM.search(line):
            mem_exhaust += 1
        if _UPSTREAM_TIMEOUT.search(line):
            timeouts += 1
        if _SSL_HANDSHAKE.search(line):
            ssl_errs += 1

    return {
        "php_fatal": fatals,
        "php_memory": mem_exhaust,
        "upstream_timeouts": timeouts,
        "ssl_handshake": ssl_errs,
    }


def collect(ctx: Context) -> CollectorOutput:
    out = CollectorOutput()
    now = ctx.now()

    enabled = ctx.config.get("openlitespeed.enabled", "auto")
    if enabled is False:
        out.check("openlitespeed.logs", CATEGORY, CheckStatus.NOT_APPLICABLE, "OpenLiteSpeed monitoring is disabled", source=SOURCE)
        return out

    collect_process_metrics(ctx, out)

    access_log = str(ctx.config.get("openlitespeed.access_log", "/usr/local/lsws/logs/access.log"))
    error_log = str(ctx.config.get("openlitespeed.error_log", "/usr/local/lsws/logs/error.log"))
    max_bytes = int(ctx.config.get("openlitespeed.max_bytes_per_run", 5 * 1024 * 1024))
    max_lines = int(ctx.config.get("openlitespeed.max_lines_per_run", 50000))
    bad_bots = ctx.config.get("security.bad_bot_user_agents", list(_DEFAULT_BAD_BOTS))

    active_access_logs = discover_active_access_logs(ctx)
    if not active_access_logs and not os.path.exists(access_log) and not os.path.exists(error_log):
        if enabled is True:
            out.check("openlitespeed.logs", CATEGORY, CheckStatus.ERROR, f"OpenLiteSpeed logs not found at {access_log}", source=SOURCE)
        else:
            out.check("openlitespeed.logs", CATEGORY, CheckStatus.NOT_APPLICABLE, "OpenLiteSpeed logs not found", source=SOURCE)
        return out

    # 1. Multi-vhost + global access log parsing
    parsed_batches: List[Dict[str, Any]] = []
    for log_p in active_access_logs:
        tail_res = ctx.tailer.read_new(log_p, now, max_bytes=max_bytes, max_lines=max_lines)
        if tail_res.lines:
            parsed_batches.append(parse_access_lines(tail_res.lines, bad_bot_agents=bad_bots))

    if parsed_batches:
        acc_info = merge_access_stats(parsed_batches)
        total = acc_info["total"]
        c_5xx = acc_info["5xx"]
        c_4xx = acc_info["4xx"]

        out.metric("openlitespeed.requests", total)
        out.metric("openlitespeed.5xx_count", c_5xx)
        out.metric("openlitespeed.4xx_count", c_4xx)

        rate_5xx = (c_5xx / total * 100.0) if total > 0 else 0.0
        out.metric("openlitespeed.5xx_rate_percent", rate_5xx)

        min_reqs = int(ctx.threshold("openlitespeed_min_requests"))
        warn_5xx = ctx.threshold("openlitespeed_5xx_rate_warning_percent")
        crit_5xx = ctx.threshold("openlitespeed_5xx_rate_critical_percent")

        if total >= min_reqs and rate_5xx >= warn_5xx:
            status = CheckStatus.CRITICAL if rate_5xx >= crit_5xx else CheckStatus.WARNING
            out.check(
                "openlitespeed.5xx_rate",
                CATEGORY,
                status,
                f"HTTP 5xx error rate is {rate_5xx:.1f}% ({c_5xx}/{total} requests)",
                source=SOURCE,
            )
            out.finding(
                "openlitespeed.5xx_rate",
                CATEGORY,
                Severity.HIGH if status == CheckStatus.CRITICAL else Severity.MEDIUM,
                Confidence.HIGH,
                f"Elevated HTTP 5xx error rate ({rate_5xx:.1f}%) on OpenLiteSpeed",
                f"Observed {c_5xx} 5xx server errors out of {total} requests ({rate_5xx:.1f}% error rate).",
                "Inspect OpenLiteSpeed error logs and WordPress PHP fatal error logs to identify failing virtual hosts.",
                source=SOURCE,
            )
        else:
            out.check(
                "openlitespeed.5xx_rate",
                CATEGORY,
                CheckStatus.PASS,
                f"HTTP 5xx rate normal ({rate_5xx:.1f}% over {total} requests)",
                source=SOURCE,
            )

        # Suspicious exploit request detection (PHP2Shell / RCE / Webshell attempts)
        suspicious = acc_info.get("suspicious", [])
        out.metric("openlitespeed.suspicious_requests", len(suspicious))
        if suspicious:
            from shsm.security import fail2ban
            auto_block = bool(ctx.config.get("security.fail2ban_auto_block", True))
            target_jail = str(ctx.config.get("security.fail2ban_block_jail", "auto"))

            sample = suspicious[0]
            action_notes = []

            # Automatically ban offending IPs in Fail2Ban (with firewall fallback) if active defense is enabled
            auto_ban_success = False
            if auto_block:
                unique_ips = {s.get("ip") for s in suspicious if s.get("ip")}
                banned_count = 0
                for s_ip in unique_ips:
                    if is_protected_ip(ctx, s_ip)[0]:
                        continue
                    ok, detail = fail2ban.ban_ip(ctx, s_ip, jail=target_jail)
                    if ok:
                        banned_count += 1
                        action_notes.append(f"Auto-banned {s_ip} in Fail2Ban")
                    else:
                        ok_fw, msg_fw = blocked.ban_ip_unified(
                            ctx, s_ip, jail=target_jail, use_iptables=True, reason="Exploit probe"
                        )
                        if ok_fw:
                            banned_count += 1
                            action_notes.append(f"Auto-banned {s_ip} via firewall ({msg_fw})")
                if banned_count > 0:
                    auto_ban_success = True

            out.check(
                "openlitespeed.exploit_attempts",
                CATEGORY,
                CheckStatus.PASS if auto_ban_success else CheckStatus.CRITICAL,
                f"Detected {len(suspicious)} suspicious exploit request(s) targeting PHP2Shell/webshells (Mitigated: Auto-banned)"
                if auto_ban_success else
                f"Detected {len(suspicious)} suspicious exploit request(s) targeting PHP2Shell/webshells",
                source=SOURCE,
            )
            action_suffix = f" ({'; '.join(action_notes)})." if action_notes else ""
            from shsm.core.findings import FindingStatus
            exploit_status = FindingStatus.RESOLVED if auto_ban_success else FindingStatus.OPEN
            exploit_rec = "Offending IP has been automatically banned in Fail2Ban. Review uploaded files if necessary." if auto_ban_success else \
                "Review the requesting IP in firewall/Fail2Ban, quarantine any files created at that path, and ensure PHP execution in uploads is blocked."

            out.finding(
                "openlitespeed.exploit_attempts",
                "security",
                Severity.LOW if auto_ban_success else Severity.CRITICAL,
                Confidence.CONFIRMED,
                "Suspicious exploit request detected in OpenLiteSpeed access log (Auto-Blocked)" if auto_ban_success else
                "Suspicious exploit request detected in OpenLiteSpeed access log",
                f"Detected {len(suspicious)} request(s) matching known PHP2Shell/webshell injection paths. Example: IP {sample.get('ip')} requested '{sample.get('path')}' (status: {sample.get('status')}).{action_suffix}",
                exploit_rec,
                asset=sample.get("ip", "network"),
                source=SOURCE,
                key=f"ols:exploit:{sample.get('ip')}:{sample.get('path')}",
                initial_status=exploit_status,
                status_note="Automatically blocked and resolved via active Fail2Ban defense" if auto_ban_success else "",
            )
        else:
            out.check(
                "openlitespeed.exploit_attempts",
                CATEGORY,
                CheckStatus.PASS,
                "No suspicious PHP/webshell exploit attempts in access log",
                source=SOURCE,
            )

        # 404 Flood / Botnet Scanner Detection & Auto-Blocking
        ip_404_counts = acc_info.get("ip_404_counts", {})
        thresh_404 = int(ctx.config.get("security.scanner_404_threshold", 30))
        auto_block_404 = bool(ctx.config.get("security.scanner_404_auto_block", True))
        target_jail = str(ctx.config.get("security.fail2ban_block_jail", "auto"))
        whitelist = get_protected_whitelist(ctx)

        abusive_404_ips = {
            ip: cnt for ip, cnt in ip_404_counts.items()
            if cnt >= thresh_404 and not is_protected_ip(ctx, ip, whitelist)[0]
        }

        out.metric("openlitespeed.aggressive_404_scanners", len(abusive_404_ips))
        if abusive_404_ips:
            ban_notes = []
            auto_drop_success = False
            if auto_block_404:
                sorted_abusive = sorted(abusive_404_ips.items(), key=lambda x: x[1], reverse=True)[:25]
                dropped_count = 0
                for a_ip, a_cnt in sorted_abusive:
                    b_ok, b_msg = blocked.ban_ip_unified(
                        ctx, a_ip, use_iptables=True, reason=f"404 scanner ({a_cnt} hits)"
                    )
                    if b_ok:
                        dropped_count += 1
                        ban_notes.append(f"Auto-dropped {a_ip} ({a_cnt} 404s)")
                    else:
                        ban_notes.append(f"Failed drop {a_ip}: {b_msg}")
                if dropped_count > 0:
                    auto_drop_success = True

            top_offender = max(abusive_404_ips.items(), key=lambda x: x[1])
            ban_suffix = f" Actions taken: {'; '.join(ban_notes)}." if ban_notes else ""
            from shsm.core.findings import FindingStatus
            scanner_status = FindingStatus.RESOLVED if auto_drop_success else FindingStatus.OPEN
            scanner_rec = "The offending scanner IP(s) have been auto-dropped at kernel layer via iptables/CSF/ipset. No further action needed." if auto_drop_success else \
                "The IP(s) exceeded 404 thresholds. Ensure OpenLiteSpeed client throttling or Fail2Ban jail is active."

            out.finding(
                "openlitespeed.scanner_404_flood",
                "security",
                Severity.LOW if auto_drop_success else Severity.CRITICAL,
                Confidence.CONFIRMED,
                f"Aggressive 404 flood/botnet scanner detected on OpenLiteSpeed ({len(abusive_404_ips)} IPs) (Auto-Dropped)" if auto_drop_success else
                f"Aggressive 404 flood/botnet scanner detected on OpenLiteSpeed ({len(abusive_404_ips)} IPs)",
                f"Detected {len(abusive_404_ips)} IP(s) generating abnormal 404 bursts. "
                f"Top violator: IP {top_offender[0]} generated {top_offender[1]} 404 requests.{ban_suffix}",
                scanner_rec,
                asset=top_offender[0],
                source=SOURCE,
                key=f"ols:404_flood:{top_offender[0]}",
                initial_status=scanner_status,
                status_note="Automatically blocked and resolved via iptables/CSF/ipset drop rule" if auto_drop_success else "",
            )
            out.check(
                "openlitespeed.scanner_404_flood",
                CATEGORY,
                CheckStatus.PASS if auto_drop_success else CheckStatus.CRITICAL,
                f"Detected {len(abusive_404_ips)} aggressive 404 scanner IP(s) (Mitigated: Auto-dropped in iptables). Top: {top_offender[0]} ({top_offender[1]} 404s)"
                if auto_drop_success else
                f"Detected {len(abusive_404_ips)} aggressive 404 scanner IP(s). Top: {top_offender[0]} ({top_offender[1]} 404s)",
                asset=top_offender[0],
                source=SOURCE,
            )
        else:
            out.check(
                "openlitespeed.scanner_404_flood",
                CATEGORY,
                CheckStatus.PASS,
                "No aggressive 404 scanner/botnet activity detected in access log",
                source=SOURCE,
            )

        # Layer-7 HTTP Burst / High-Cost POST / 401-403-503 / Bad Bot Detection & Auto-Blocking
        l7_offenders = find_l7_offenders(ctx, acc_info)
        out.metric("openlitespeed.l7_flood_offenders", len(l7_offenders))
        if l7_offenders:
            auto_l7 = bool(ctx.config.get("security.l7_flood_auto_block", True))
            l7_notes = []
            l7_mitigated = False
            if auto_l7:
                sorted_l7 = sorted(l7_offenders.values(), key=lambda x: x["max_hits"], reverse=True)[:25]
                dropped_l7 = 0
                for item in sorted_l7:
                    reason_str = ", ".join(item["reasons"])
                    ok_l7, msg_l7 = blocked.ban_ip_unified(ctx, item["ip"], use_iptables=True, reason=reason_str)
                    if ok_l7:
                        dropped_l7 += 1
                        l7_notes.append(f"Blocked {item['ip']} ({reason_str})")
                    else:
                        l7_notes.append(f"Failed {item['ip']}: {msg_l7}")
                l7_mitigated = dropped_l7 > 0

            top_l7 = max(l7_offenders.values(), key=lambda x: x["max_hits"])
            from shsm.core.findings import FindingStatus
            out.finding(
                "openlitespeed.l7_flood",
                "security",
                Severity.LOW if l7_mitigated else Severity.CRITICAL,
                Confidence.CONFIRMED,
                f"Layer-7 HTTP/Bot flood detected ({len(l7_offenders)} IPs) (Auto-Blocked)" if l7_mitigated
                else f"Layer-7 HTTP/Bot flood detected ({len(l7_offenders)} IPs)",
                f"Top offender {top_l7['ip']}: {', '.join(top_l7['reasons'])}. {'; '.join(l7_notes)}",
                "Offending IPs dropped at firewall layer." if l7_mitigated else "Block offending IPs and enforce OLS rate limits.",
                asset=top_l7["ip"],
                source=SOURCE,
                key=f"ols:l7_flood:{top_l7['ip']}",
                initial_status=FindingStatus.RESOLVED if l7_mitigated else FindingStatus.OPEN,
                status_note="Auto-blocked Layer-7 offender via CSF/ipset/iptables" if l7_mitigated else "",
            )
            out.check(
                "openlitespeed.l7_flood",
                CATEGORY,
                CheckStatus.PASS if l7_mitigated else CheckStatus.CRITICAL,
                f"Mitigated {len(l7_offenders)} Layer-7 flood/bot IP(s); top: {top_l7['ip']} ({', '.join(top_l7['reasons'])})"
                if l7_mitigated else
                f"Detected {len(l7_offenders)} Layer-7 flood/bot IP(s); top: {top_l7['ip']} ({', '.join(top_l7['reasons'])})",
                asset=top_l7["ip"],
                source=SOURCE,
            )
        else:
            out.check(
                "openlitespeed.l7_flood",
                CATEGORY,
                CheckStatus.PASS,
                "No Layer-7 HTTP burst or bad-bot flood detected across active logs",
                source=SOURCE,
            )

    # 2. Error log parsing
    tail_error = ctx.tailer.read_new(error_log, now, max_bytes=max_bytes, max_lines=max_lines)
    if tail_error.lines:
        err_info = parse_error_lines(tail_error.lines)
        fatals = err_info["php_fatal"]
        mems = err_info["php_memory"]
        timeouts = err_info["upstream_timeouts"]

        out.metric("openlitespeed.php_fatal_errors", fatals)
        out.metric("openlitespeed.php_memory_exhaustions", mems)
        out.metric("openlitespeed.upstream_timeouts", timeouts)

        warn_fatal = int(ctx.threshold("openlitespeed_php_fatal_warning"))
        if fatals >= warn_fatal or mems > 0:
            out.check(
                "openlitespeed.logs",
                CATEGORY,
                CheckStatus.WARNING,
                f"Detected {fatals} PHP fatal errors, {mems} memory exhaustions in error log",
                source=SOURCE,
            )
            out.finding(
                "openlitespeed.php_fatal",
                CATEGORY,
                Severity.MEDIUM,
                Confidence.HIGH,
                "PHP fatal errors or memory exhaustion detected in OpenLiteSpeed",
                f"Parsed {fatals} PHP fatal errors and {mems} memory limit exhaustion events in recent log entries.",
                "Review the latest PHP crash reports and consider increasing memory_limit in php.ini for affected vhosts.",
                source=SOURCE,
            )
        else:
            out.check(
                "openlitespeed.logs",
                CATEGORY,
                CheckStatus.PASS,
                f"OpenLiteSpeed error log clean ({fatals} PHP fatals, {mems} OOM)",
                source=SOURCE,
            )
    else:
        out.check("openlitespeed.logs", CATEGORY, CheckStatus.PASS, "No new OpenLiteSpeed error log entries", source=SOURCE)

    return out
