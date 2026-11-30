"""Unit tests for Mail queue collector and RBL DNSBL blacklist scanner."""

from unittest.mock import MagicMock, patch

from shsm.collectors.mail_queue import (
    collect as collect_mail,
)
from shsm.collectors.mail_queue import (
    get_postfix_queue_counts,
    get_top_queue_senders,
)
from shsm.core.context import Context
from shsm.core.findings import CheckStatus, Severity
from shsm.security.rbl import check_rbl_single, reverse_ip
from shsm.security.rbl import scan as scan_rbl


def test_reverse_ip():
    assert reverse_ip("192.168.1.100") == "100.1.168.192"
    assert reverse_ip("1.2.3.4") == "4.3.2.1"
    assert reverse_ip("invalid") == "invalid"


def test_mailq_parsing_empty():
    ctx = MagicMock()
    ctx.runner.which.return_value = "/usr/bin/mailq"
    res = MagicMock()
    res.ok = True
    res.stdout = "Mail queue is empty\n"
    ctx.runner.run.return_value = res

    # Patch os.path.isdir to simulate no direct spool access
    with patch("os.path.isdir", return_value=False):
        total, bd, method = get_postfix_queue_counts(ctx)
        assert total == 0
        assert method == "mailq"


def test_mailq_parsing_requests_summary():
    ctx = MagicMock()
    ctx.runner.which.return_value = "/usr/bin/postqueue"
    res = MagicMock()
    res.ok = True
    res.stdout = (
        "-Queue ID-  --Size-- ----Arrival Time---- -Sender/Recipient-------\n"
        "5A8D410068      1248 Sun Oct 26 10:00:00  spammer@badsite.com\n"
        "                                         victim@example.com\n"
        "-- 12 Kbytes in 125 Requests.\n"
    )
    ctx.runner.run.return_value = res

    with patch("os.path.isdir", return_value=False):
        total, bd, method = get_postfix_queue_counts(ctx)
        assert total == 125
        assert method == "mailq"


def test_get_top_queue_senders():
    ctx = MagicMock()
    ctx.runner.which.return_value = "/usr/bin/mailq"
    res = MagicMock()
    res.ok = True
    res.stdout = (
        "5A8D410068  1248 Sun Oct 26 10:00:00  bot@site1.com\n"
        "5A8D410069  1248 Sun Oct 26 10:01:00  bot@site1.com\n"
        "5A8D410070  1248 Sun Oct 26 10:02:00  admin@site2.com\n"
    )
    ctx.runner.run.return_value = res

    top = get_top_queue_senders(ctx)
    assert len(top) == 2
    assert top[0] == ("bot@site1.com", 2)
    assert top[1] == ("admin@site2.com", 1)


def test_collect_mail_clean(test_db, sample_config):
    ctx = Context(sample_config, test_db)
    with patch("shsm.collectors.mail_queue.get_postfix_queue_counts", return_value=(5, {"active": 5}, "spool")), \
         patch("shsm.collectors.mail_queue.check_outbound_spam_connections", return_value=[]):
        out = collect_mail(ctx)
        checks = {c.check_id: c for c in out.checks}
        assert "mail.queue" in checks
        assert checks["mail.queue"].status == CheckStatus.PASS
        assert "mail.outbound_smtp" in checks
        assert checks["mail.outbound_smtp"].status == CheckStatus.PASS
        assert len(out.findings) == 0


def test_collect_mail_spike_and_unauthorized_smtp(test_db, sample_config):
    ctx = Context(sample_config, test_db)
    bad_conn = [{
        "pid": 9999,
        "process": "php-fpm",
        "username": "victim_user",
        "cmdline": "php-fpm: pool victim_user",
        "remote_ip": "198.51.100.5",
        "remote_port": 25,
    }]
    with patch("shsm.collectors.mail_queue.get_postfix_queue_counts", return_value=(850, {"deferred": 850}, "spool")), \
         patch("shsm.collectors.mail_queue.get_top_queue_senders", return_value=[("spammer@evil.com", 800)]), \
         patch("shsm.collectors.mail_queue.check_outbound_spam_connections", return_value=bad_conn):
        out = collect_mail(ctx)
        checks = {c.check_id: c for c in out.checks}
        assert checks["mail.queue"].status == CheckStatus.CRITICAL
        assert checks["mail.outbound_smtp"].status == CheckStatus.CRITICAL
        assert len(out.findings) == 2
        smtp_finding = next(f for f in out.findings if f.check_id == "mail.outbound_smtp")
        assert smtp_finding.severity == Severity.CRITICAL


def test_check_rbl_single_clean():
    with patch("socket.gethostbyname_ex", side_effect=OSError("NXDOMAIN")):
        listed, code = check_rbl_single("4.3.2.1", "zen.spamhaus.org")
        assert listed is False
        assert code == ""


def test_check_rbl_single_listed():
    with patch("socket.gethostbyname_ex", return_value=("zen.spamhaus.org", [], ["127.0.0.2"])):
        listed, code = check_rbl_single("4.3.2.1", "zen.spamhaus.org")
        assert listed is True
        assert code == "127.0.0.2"


def test_scan_rbl_clean(test_db, sample_config):
    ctx = Context(sample_config, test_db)
    with patch("shsm.security.rbl.get_public_ip", return_value="203.0.113.1"), \
         patch("shsm.security.rbl.check_rbl_single", return_value=(False, "")):
        out = scan_rbl(ctx)
        checks = {c.check_id: c for c in out.checks}
        assert checks["security.rbl"].status == CheckStatus.PASS
        assert len(out.findings) == 0


def test_scan_rbl_blacklisted(test_db, sample_config):
    ctx = Context(sample_config, test_db)
    def fake_check(rev_ip, provider, timeout=2.0):
        if "spamhaus" in provider:
            return True, "127.0.0.2"
        return False, ""

    with patch("shsm.security.rbl.get_public_ip", return_value="203.0.113.1"), \
         patch("shsm.security.rbl.check_rbl_single", side_effect=fake_check):
        out = scan_rbl(ctx)
        checks = {c.check_id: c for c in out.checks}
        assert checks["security.rbl"].status == CheckStatus.CRITICAL
        assert len(out.findings) == 1
        assert "is listed on 1 anti-spam blacklist" in out.findings[0].title


def test_parse_mail_auth_and_relay_lines():
    from shsm.collectors.mail_queue import parse_mail_auth_and_relay_lines

    lines = [
        "Nov 30 10:00:01 srv postfix/smtpd[100]: warning: unknown[185.220.101.9]: SASL LOGIN authentication failed: UGFzc3dvcmQ6",
        "Nov 30 10:00:02 srv postfix/smtpd[100]: lost connection after AUTH from unknown[185.220.101.9]",
        "Nov 30 10:00:03 srv dovecot: imap-login: Disconnected (auth failed, 2 attempts in 4 secs): user=<sales@site.com>, method=PLAIN, rip=198.51.100.44, lip=203.0.113.1",
        "Nov 30 10:00:04 srv postfix/smtpd[101]: NOQUEUE: reject: RCPT from unknown[192.0.2.55]: 554 5.7.1 <x@y.com>: Relay access denied;",
        "Nov 30 10:00:05 srv postfix/smtpd[102]: 9A1B2C3: client=unknown[45.148.10.90], sasl_method=LOGIN, sasl_username=info@victim.com",
        "Nov 30 10:00:06 srv postfix/smtpd[103]: 9A1B2C4: client=localhost[127.0.0.1], sasl_method=PLAIN, sasl_username=info@victim.com",
    ]
    parsed = parse_mail_auth_and_relay_lines(lines)
    assert parsed["auth_failures_by_ip"]["185.220.101.9"] == 2
    assert parsed["auth_failures_by_ip"]["198.51.100.44"] == 1
    assert parsed["relay_denies_by_ip"]["192.0.2.55"] == 1
    assert parsed["sasl_sends_by_ip"]["45.148.10.90"] == 1
    assert parsed["sasl_sends_by_user"]["info@victim.com"] == 2
    assert parsed["sasl_user_ips"]["info@victim.com"] == {"45.148.10.90", "127.0.0.1"}


def test_collect_mail_detects_sasl_blasting_and_bruteforce(tmp_path, test_db, sample_config):
    mail_log = tmp_path / "mail.log"
    mail_log.write_text("Nov 30 09:59:00 srv postfix/smtpd[1]: daemon started\n", encoding="utf-8")

    sample_config.data["security"]["mail_log_candidates"] = [str(mail_log)]
    sample_config.data["security"]["smtp_auth_fail_threshold"] = 5
    sample_config.data["security"]["smtp_sasl_burst_threshold"] = 30
    ctx = Context(sample_config, test_db)

    with patch("shsm.collectors.mail_queue.get_postfix_queue_counts", return_value=(10, {"active": 10}, "spool")), \
         patch("shsm.collectors.mail_queue.check_outbound_spam_connections", return_value=[]):
        # First call initializes logtail cursor at EOF
        out1 = collect_mail(ctx)
        assert {c.check_id: c for c in out1.checks}["mail.smtp_abuse"].status == CheckStatus.PASS

        # Append brute-force + authenticated blasting lines
        lines = [
            f"Nov 30 10:00:{i:02d} srv postfix/smtpd[100]: warning: unknown[185.220.101.9]: SASL LOGIN authentication failed"
            for i in range(6)
        ] + [
            f"Nov 30 10:01:{i:02d} srv postfix/smtpd[200]: ABC{i}: client=unknown[45.148.10.90], sasl_method=LOGIN, sasl_username=promo@victim.com"
            for i in range(32)
        ]
        with open(mail_log, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

        out = collect_mail(ctx)
        checks = {c.check_id: c for c in out.checks}
        assert checks["mail.smtp_abuse"].status == CheckStatus.CRITICAL
        titles = [f.title for f in out.findings]
        assert any("SMTP/Mail SASL brute-force" in t for t in titles)
        assert any("promo@victim.com" in t for t in titles)


def test_watch_autobans_smtp_bruteforce_and_blasting(tmp_path, test_db, sample_config):
    from shsm.security.watch import WatchState, run_watch_tick

    mail_log = tmp_path / "mail.log"
    mail_log.write_text("Nov 30 09:59:00 srv postfix/smtpd[1]: daemon started\n", encoding="utf-8")

    sample_config.data["openlitespeed"]["scan_vhost_logs"] = False
    sample_config.data["openlitespeed"]["access_log"] = str(tmp_path / "missing.log")
    sample_config.data["security"]["mail_log_candidates"] = [str(mail_log)]
    sample_config.data["security"]["smtp_auth_fail_threshold"] = 5
    sample_config.data["security"]["smtp_sasl_burst_threshold"] = 10
    ctx = Context(sample_config, test_db)
    state = WatchState()

    with patch("shsm.security.watch.analyze_tcp_connections", return_value=(5, 0, {}, [])), \
         patch("shsm.security.watch.ban_ip_unified", return_value=(True, "CSF blocked")) as mock_ban, \
         patch("shsm.security.watch._get_load_per_cpu", return_value=0.3):
        # Tick 1: initializes mail.log offset at EOF
        r1 = run_watch_tick(ctx, state)
        assert r1["banned_ips"] == []
        mock_ban.assert_not_called()

        # Append brute-force + distributed compromised SASL blasting + localhost traffic
        with open(mail_log, "a", encoding="utf-8") as fh:
            for i in range(6):
                fh.write(f"Nov 30 10:00:{i:02d} srv postfix/smtpd[10]: warning: unknown[185.220.101.9]: SASL LOGIN authentication failed\n")
            for ip_last in (21, 22, 23):
                for j in range(4):
                    fh.write(
                        f"Nov 30 10:00:1{j} srv postfix/smtpd[20]: Q{ip_last}{j}: "
                        f"client=unknown[198.51.100.{ip_last}], sasl_method=LOGIN, sasl_username=leaked@hosting.com\n"
                    )
            for k in range(15):
                fh.write(f"Nov 30 10:00:3{k} srv postfix/smtpd[30]: QL{k}: client=localhost[127.0.0.1], sasl_method=PLAIN, sasl_username=webmail@hosting.com\n")

        r2 = run_watch_tick(ctx, state)
        banned = set(r2["banned_ips"])
        assert "185.220.101.9" in banned
        assert {"198.51.100.21", "198.51.100.22", "198.51.100.23"}.issubset(banned)
        assert "127.0.0.1" not in banned
