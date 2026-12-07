"""Mail queue monitoring and outbound direct-to-MX spam connection detector.

Designed for CyberPanel/Ubuntu with zero performance impact:
- Fast directory file count on Postfix queue spool (falls back to lightweight mailq command).
- Audits outbound direct SMTP connections (ports 25, 465, 587) from non-MTA processes (PHP, shells, etc.).
- Identifies top spam sender envelopes if queue is swollen.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import psutil

from shsm.collectors.base import threshold_result
from shsm.core.context import Context
from shsm.core.findings import CheckStatus, CollectorOutput, Confidence, Severity
from shsm.security.fail2ban import is_valid_ip
from shsm.utils.redact import mask_ip

SOURCE = "mail_queue"
CATEGORY = "health"

# Standard postfix spool queues
POSTFIX_SPOOL = "/var/spool/postfix"
QUEUE_DIRS = ["incoming", "active", "deferred", "hold"]

# Standard MTA and monitor process names allowed to establish outbound port 25/465/587 connections
ALLOWED_MTA_PROCESSES = {
    "master",
    "qmgr",
    "smtp",
    "pickup",
    "cleanup",
    "trivial-rewrite",
    "exim",
    "exim4",
    "sendmail",
    "dovecot",
    "shsm",
}


def _count_dir_files(path: str, max_count: int = 50000) -> int:
    """Fast directory file counter without deep stats."""
    if not os.path.isdir(path):
        return 0
    count = 0
    try:
        # Postfix deferred/active queues are 1-level or 2-level hashed (e.g., active/0/ABC)
        for _root, _dirs, files in os.walk(path):
            count += len(files)
            if count >= max_count:
                return max_count
    except (PermissionError, FileNotFoundError):
        pass
    return count


def get_postfix_queue_counts(ctx: Context) -> Tuple[int, Dict[str, int], str]:
    """Retrieve mail queue counts by spool directory inspect or mailq."""
    breakdown: Dict[str, int] = {}
    total = 0

    if os.path.isdir(POSTFIX_SPOOL) and os.access(POSTFIX_SPOOL, os.R_OK):
        # Ultra fast path: count directly from spool filesystem
        for q in QUEUE_DIRS:
            cnt = _count_dir_files(os.path.join(POSTFIX_SPOOL, q))
            breakdown[q] = cnt
            total += cnt
        return total, breakdown, "spool"

    # Fallback to mailq / postqueue -p
    mailq_bin = ctx.runner.which("postqueue") or ctx.runner.which("mailq")
    if mailq_bin:
        cmd = [mailq_bin, "-p"] if "postqueue" in mailq_bin else [mailq_bin]
        res = ctx.runner.run(cmd, timeout=5)
        if res.ok:
            # Mail queue is empty: 'Mail queue is empty'
            if "Mail queue is empty" in res.stdout:
                return 0, {}, "mailq"
            # Parse total requests, usually last line: '-- 12 Kbytes in 15 Requests.'
            lines = res.stdout.strip().splitlines()
            for line in reversed(lines):
                if "Requests" in line or "Request." in line:
                    parts = line.split()
                    for idx, p in enumerate(parts):
                        if "Request" in p and idx > 0 and parts[idx - 1].isdigit():
                            total = int(parts[idx - 1])
                            return total, {"total": total}, "mailq"
            # If line not matched, count lines starting with queue id (hexadecimal ~10-12 chars)
            queue_ids = [ln for ln in lines if ln and ln[0].isalnum() and not ln.startswith("-")]
            return len(queue_ids), {"total": len(queue_ids)}, "mailq"

    return 0, {}, "none"


def get_exim_queue_counts(ctx: Context) -> Tuple[int, Dict[str, int], str]:
    """Retrieve Exim mail queue count via 'exim -bpc' or /var/spool/exim/input."""
    exim_bin = ctx.runner.which("exim") or ctx.runner.which("/usr/sbin/exim")
    if exim_bin:
        res = ctx.runner.run([exim_bin, "-bpc"], timeout=5)
        if res.ok and res.stdout.strip().isdigit():
            cnt = int(res.stdout.strip())
            return cnt, {"total": cnt}, "exim"
    exim_spool = "/var/spool/exim/input"
    if os.path.isdir(exim_spool) and os.access(exim_spool, os.R_OK):
        # Each queued Exim message has 2 files (-H and -D)
        cnt = _count_dir_files(exim_spool) // 2
        return cnt, {"total": cnt}, "exim_spool"
    return 0, {}, "none"


def get_top_queue_senders(ctx: Context, limit: int = 5) -> List[Tuple[str, int]]:
    """Inspect top sender envelopes from mailq when queue is backed up."""
    mailq_bin = ctx.runner.which("mailq") or ctx.runner.which("postqueue")
    if not mailq_bin:
        return []

    cmd = [mailq_bin] if "mailq" in mailq_bin else [mailq_bin, "-p"]
    res = ctx.runner.run(cmd, timeout=8)
    if not res.ok:
        return []

    senders: Dict[str, int] = {}
    for line in res.stdout.splitlines():
        line = line.strip()
        # Postfix mailq format: "5A8D410068  1248 Sun Oct 26 10:00:00  sender@example.com"
        if "@" in line and not line.startswith("-"):
            tokens = line.split()
            for t in tokens:
                if "@" in t and "<" not in t and ">" not in t:
                    senders[t] = senders.get(t, 0) + 1
                    break

    sorted_senders = sorted(senders.items(), key=lambda x: x[1], reverse=True)
    return sorted_senders[:limit]


def check_outbound_spam_connections(ctx: Context) -> List[Dict[str, Any]]:
    """Detect non-MTA processes (PHP, shells, unknown bots) opening connections to port 25/465/587."""
    flagged: List[Dict[str, Any]] = []
    smtp_ports = {25, 465, 587}

    try:
        conns = psutil.net_connections(kind="tcp")
    except (psutil.AccessDenied, Exception):
        return []

    for c in conns:
        if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
            continue

        r_port = c.raddr.port if hasattr(c.raddr, "port") else int(c.raddr[1])
        if r_port not in smtp_ports:
            continue

        pid = c.pid
        if not pid:
            continue

        try:
            proc = psutil.Process(pid)
            pname = proc.name().lower()
            u_name = proc.username()
            cmdline = " ".join(proc.cmdline()[:4])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pname = "unknown"
            u_name = "unknown"
            cmdline = ""

        # Check if process is an authorized MTA or SHSM itself
        if pname in ALLOWED_MTA_PROCESSES or u_name in ("postfix", "mail", "Debian-exim", "shsm") or "shsm" in cmdline:
            continue

        r_ip = c.raddr.ip if hasattr(c.raddr, "ip") else str(c.raddr[0])
        # Loopback is normal for local relay
        if r_ip in ("127.0.0.1", "::1", "localhost"):
            continue

        # Whitelist legitimate outbound SMTP host configured in config.yaml
        configured_smtp = ctx.config.get("email.smtp_host")
        if configured_smtp and (configured_smtp == r_ip or configured_smtp in cmdline):
            continue

        flagged.append({
            "pid": pid,
            "process": pname,
            "username": u_name,
            "cmdline": cmdline,
            "remote_ip": r_ip,
            "remote_port": r_port,
        })

    return flagged


_POSTFIX_SASL_FAIL = re.compile(r"\[([^\]]+)\]:\s+SASL\s+\S+\s+authentication failed", re.IGNORECASE)
_POSTFIX_LOST_AUTH = re.compile(r"lost connection after AUTH from [^\[]*\[([^\]]+)\]", re.IGNORECASE)
_POSTFIX_RELAY_DENY = re.compile(r"reject:\s+RCPT\s+from\s+[^\[]*\[([^\]]+)\]:.*Relay access denied", re.IGNORECASE)
_DOVECOT_AUTH_FAIL = re.compile(
    r"(?:imap|pop3|managesieve|submission)-login:.*auth failed.*?rip=([^\s,]+)",
    re.IGNORECASE,
)
_DOVECOT_PAM_FAIL = re.compile(r"dovecot:.*auth-worker.*rhost=([^\s,]+)", re.IGNORECASE)
_POSTFIX_SASL_SEND = re.compile(
    r"client=[^\[]*\[([^\]]+)\],\s+sasl_method=\S+,\s+sasl_username=([^\s,]+)",
    re.IGNORECASE,
)
_EXIM_AUTH_FAIL = re.compile(r"authenticator failed for .*?\[([^\]]+)\]", re.IGNORECASE)
_EXIM_RELAY_DENY = re.compile(r"H=.*?\[([^\]]+)\].*relay not permitted", re.IGNORECASE)
_EXIM_SASL_SEND = re.compile(
    r"<= \S+ .*?H=[^\[]*\[([^\]]+)\].*?A=(?:dovecot_login|dovecot_plain|login|plain):([^\s]+)",
    re.IGNORECASE,
)


def _normalize_mail_ip(raw: str) -> Optional[str]:
    """Strip Postfix 'IPv6:' prefix and validate IP string."""
    val = raw.strip()
    if val.lower().startswith("ipv6:"):
        val = val[5:].strip()
    return val if is_valid_ip(val) else None


def discover_mail_log(ctx: Context) -> Optional[str]:
    """Return path to the first readable mail log configured on host."""
    candidates = ctx.config.get(
        "security.mail_log_candidates",
        ["/var/log/mail.log", "/var/log/maillog", "/var/log/exim_mainlog", "/var/log/exim/mainlog"],
    )
    for cand in candidates:
        p = str(cand).strip()
        if p and os.path.isfile(p) and os.access(p, os.R_OK):
            return p
    return None


def parse_mail_auth_and_relay_lines(lines: List[str]) -> Dict[str, Any]:
    """Parse Postfix, Dovecot, and Exim log lines for SASL brute-force and outbound email blasting."""
    auth_failures_by_ip: Dict[str, int] = {}
    relay_denies_by_ip: Dict[str, int] = {}
    sasl_sends_by_ip: Dict[str, int] = {}
    sasl_sends_by_user: Dict[str, int] = {}
    sasl_user_ips: Dict[str, Set[str]] = {}

    for line in lines:
        m_sasl_fail = _POSTFIX_SASL_FAIL.search(line) or _POSTFIX_LOST_AUTH.search(line) or _EXIM_AUTH_FAIL.search(line)
        if m_sasl_fail:
            ip = _normalize_mail_ip(m_sasl_fail.group(1))
            if ip:
                auth_failures_by_ip[ip] = auth_failures_by_ip.get(ip, 0) + 1
            continue

        m_dov = _DOVECOT_AUTH_FAIL.search(line) or _DOVECOT_PAM_FAIL.search(line)
        if m_dov:
            ip = _normalize_mail_ip(m_dov.group(1))
            if ip:
                auth_failures_by_ip[ip] = auth_failures_by_ip.get(ip, 0) + 1
            continue

        m_relay = _POSTFIX_RELAY_DENY.search(line) or _EXIM_RELAY_DENY.search(line)
        if m_relay:
            ip = _normalize_mail_ip(m_relay.group(1))
            if ip:
                relay_denies_by_ip[ip] = relay_denies_by_ip.get(ip, 0) + 1
            continue

        m_send = _POSTFIX_SASL_SEND.search(line) or _EXIM_SASL_SEND.search(line)
        if m_send:
            ip = _normalize_mail_ip(m_send.group(1))
            user = m_send.group(2).strip().lower()
            if ip and user:
                sasl_sends_by_ip[ip] = sasl_sends_by_ip.get(ip, 0) + 1
                sasl_sends_by_user[user] = sasl_sends_by_user.get(user, 0) + 1
                sasl_user_ips.setdefault(user, set()).add(ip)

    return {
        "auth_failures_by_ip": auth_failures_by_ip,
        "relay_denies_by_ip": relay_denies_by_ip,
        "sasl_sends_by_ip": sasl_sends_by_ip,
        "sasl_sends_by_user": sasl_sends_by_user,
        "sasl_user_ips": sasl_user_ips,
    }


def _collect_mail_log_abuse(ctx: Context, out: CollectorOutput) -> None:
    """Audit mail.log incrementally for SMTP SASL brute-force & compromised account blasting."""
    out.scope("mail.smtp_abuse")
    mail_log = discover_mail_log(ctx)
    if not mail_log:
        out.check("mail.smtp_abuse", "security", CheckStatus.NOT_APPLICABLE, "No readable mail log found", source=SOURCE)
        return

    now = ctx.now()
    tail_res = ctx.tailer.read_new(mail_log, now, max_bytes=10 * 1024 * 1024)
    stats = parse_mail_auth_and_relay_lines(tail_res.lines)

    auth_fail_ip: Dict[str, int] = stats["auth_failures_by_ip"]
    relay_deny_ip: Dict[str, int] = stats["relay_denies_by_ip"]
    sasl_ip: Dict[str, int] = stats["sasl_sends_by_ip"]
    sasl_user: Dict[str, int] = stats["sasl_sends_by_user"]
    sasl_user_ips: Dict[str, Set[str]] = stats["sasl_user_ips"]

    total_auth_fails = sum(auth_fail_ip.values())
    total_sasl_sends = sum(sasl_ip.values())
    out.metric("mail.smtp_auth_failures", float(total_auth_fails))
    out.metric("mail.sasl_authenticated_sends", float(total_sasl_sends))

    fail_thresh = max(2, int(ctx.config.get("security.smtp_auth_fail_threshold", 5)))
    sasl_burst = max(5, int(ctx.config.get("security.smtp_sasl_burst_threshold", 30)))

    abuse_found = False

    # 1. SASL / Dovecot brute-force by IP
    top_fail_ips = sorted(auth_fail_ip.items(), key=lambda x: x[1], reverse=True)
    heavy_fails = [(ip, c) for ip, c in top_fail_ips if c >= fail_thresh]
    if heavy_fails:
        abuse_found = True
        sample = ", ".join(f"{mask_ip(ip)} ({c}x)" for ip, c in heavy_fails[:5])
        out.finding(
            "mail.smtp_abuse",
            "security",
            Severity.HIGH,
            Confidence.HIGH,
            "SMTP/Mail SASL brute-force attack detected",
            f"{len(heavy_fails)} IP(s) exceeded {fail_thresh} auth failures since last check (total {total_auth_fails}): {sample}.",
            "Enable SHSM watch daemon (shsm-watch) or CSF LF_SMTPAUTH=5 and block offending IPs via 'shsm ban <IP> --iptables'.",
            asset=mail_log,
            source=SOURCE,
            key=f"smtp_bruteforce:{heavy_fails[0][0]}",
        )

    # 2. Relay probing
    heavy_relays = [(ip, c) for ip, c in sorted(relay_deny_ip.items(), key=lambda x: x[1], reverse=True) if c >= fail_thresh]
    if heavy_relays:
        abuse_found = True
        sample = ", ".join(f"{mask_ip(ip)} ({c}x)" for ip, c in heavy_relays[:5])
        out.finding(
            "mail.smtp_abuse",
            "security",
            Severity.MEDIUM,
            Confidence.HIGH,
            "Repeated unauthorized SMTP relay probes",
            f"External IPs probing open relay: {sample}.",
            "Verify Postfix 'smtpd_relay_restrictions' rejects unauthenticated external relaying and keep CSF blocking abusers.",
            asset=mail_log,
            source=SOURCE,
            key=f"smtp_relay:{heavy_relays[0][0]}",
        )

    # 3. Compromised hosting email account / SASL email blasting
    blasting_users = [(u, c) for u, c in sorted(sasl_user.items(), key=lambda x: x[1], reverse=True) if c >= sasl_burst]
    multi_ip_users = [(u, ips) for u, ips in sasl_user_ips.items() if len(ips) >= 3]
    if blasting_users or multi_ip_users:
        abuse_found = True
        desc_parts = []
        if blasting_users:
            desc_parts.append("High send burst: " + ", ".join(f"{u} ({c} msgs)" for u, c in blasting_users[:5]))
        if multi_ip_users:
            desc_parts.append("Distributed multi-IP logins: " + ", ".join(f"{u} ({len(ips)} IPs)" for u, ips in multi_ip_users[:5]))
        primary_user = (blasting_users[0][0] if blasting_users else multi_ip_users[0][0])
        out.finding(
            "mail.smtp_abuse",
            "security",
            Severity.CRITICAL,
            Confidence.HIGH,
            f"Suspected compromised email account blasting ({primary_user})",
            "; ".join(desc_parts) + ".",
            f"Immediately change password / suspend mailbox '{primary_user}', purge unauthorized deferred mail ('postsuper -d ALL deferred'), and enable Postfix per-user rate limits.",
            asset=primary_user,
            source=SOURCE,
            key=f"sasl_blast:{primary_user}",
        )

    if blasting_users or heavy_fails:
        status = CheckStatus.CRITICAL if blasting_users else CheckStatus.WARNING
        summary = f"Mail abuse detected ({total_auth_fails} auth fails, {len(blasting_users)} SASL burst user(s))"
    elif abuse_found:
        status = CheckStatus.WARNING
        summary = f"Suspicious mail activity detected ({len(multi_ip_users)} multi-IP SASL user(s), {sum(relay_deny_ip.values())} relay denies)"
    else:
        status = CheckStatus.PASS
        summary = f"No SMTP SASL abuse or email blasting detected ({total_auth_fails} auth fails, {total_sasl_sends} SASL sends)"

    out.check("mail.smtp_abuse", "security", status, summary, source=SOURCE)


def collect(ctx: Context) -> CollectorOutput:
    """Collect mail queue metrics and audit outbound spam sockets."""
    out = CollectorOutput()

    # 1. Mail queue inspection
    warn_thresh = float(ctx.config.get("thresholds.mail_queue_warning", 100))
    crit_thresh = float(ctx.config.get("thresholds.mail_queue_critical", 500))

    queue_total, breakdown, method = get_postfix_queue_counts(ctx)
    mta_asset = "postfix"
    if method == "none":
        queue_total, breakdown, method = get_exim_queue_counts(ctx)
        if method != "none":
            mta_asset = "exim"
    out.metric("mail.queue_size", float(queue_total))
    for qname, qcnt in breakdown.items():
        out.metric(f"mail.queue.{qname}", float(qcnt))

    evidence_extra = ""
    top_senders: List[Tuple[str, int]] = []
    if queue_total >= warn_thresh:
        top_senders = get_top_queue_senders(ctx)
        if top_senders:
            sender_str = ", ".join(f"{s[0]} ({s[1]} msgs)" for s in top_senders)
            evidence_extra = f"Top senders in queue: {sender_str}."

    rec = (
        "Inspect mail queue with 'postqueue -p' or 'qshape'. Check for compromised WordPress accounts or "
        "PHP mail() exploitation. Purge unauthorized queue items with 'postsuper -d ALL deferred'."
    )

    threshold_result(
        out,
        check_id="mail.queue",
        category="health",
        asset=mta_asset,
        value=float(queue_total),
        warning=warn_thresh,
        critical=crit_thresh,
        emergency=crit_thresh * 2,
        label="Mail Queue Size",
        unit=" messages",
        recommendation=rec,
        source=SOURCE,
        evidence_extra=evidence_extra,
        details={"breakdown": breakdown, "method": method, "top_senders": top_senders},
    )

    # 2. Outbound SMTP connection audit (Spam bot detection)
    out.scope("mail.outbound_smtp")
    flagged_conns = check_outbound_spam_connections(ctx)
    out.metric("mail.unauthorized_outbound_smtp", float(len(flagged_conns)))

    if flagged_conns:
        for c in flagged_conns:
            out.finding(
                "mail.outbound_smtp",
                "security",
                Severity.CRITICAL,
                Confidence.HIGH,
                f"Unauthorized outbound SMTP connection ({c['process']}:{c['pid']})",
                f"Process '{c['process']}' (PID {c['pid']}, user '{c['username']}') is actively connected "
                f"to remote mail server {c['remote_ip']}:{c['remote_port']}. Cmdline: {c['cmdline']}",
                "Terminate process immediately. This indicates a direct spam bot or PHP malware bypassing local MTA. "
                "Block non-MTA outbound port 25 with firewall rules.",
                asset=f"{c['process']}:{c['pid']}",
                source=SOURCE,
                key=f"{c['pid']}:{c['remote_ip']}:{c['remote_port']}",
            )
        out.check(
            "mail.outbound_smtp",
            "security",
            CheckStatus.CRITICAL,
            f"Detected {len(flagged_conns)} unauthorized outbound SMTP connection(s)",
            source=SOURCE,
        )
    else:
        out.check(
            "mail.outbound_smtp",
            "security",
            CheckStatus.PASS,
            "No unauthorized direct outbound SMTP connections detected",
            source=SOURCE,
        )

    # 3. Postfix/Dovecot mail.log SASL brute-force & email blasting audit
    _collect_mail_log_abuse(ctx, out)

    return out
