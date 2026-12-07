"""Unit tests for cPanel/WHM multi-OS (Ubuntu/RHEL) platform adapters, Exim, and WHM Web UI."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from shsm.collectors.mail_queue import get_exim_queue_counts, parse_mail_auth_and_relay_lines
from shsm.core.context import Context
from shsm.core.platform import detect_os_family, detect_panel, detect_web_server
from shsm.discovery.cyberpanel import discover_from_cpanel_userdatadomains
from shsm.web.app import render_whm_response


def test_detect_os_family_ubuntu_and_almalinux(tmp_path):
    ubu = tmp_path / "os-release-ubu"
    ubu.write_text('NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\n', encoding="utf-8")
    assert detect_os_family(str(ubu)) == "debian"

    alma = tmp_path / "os-release-alma"
    alma.write_text('NAME="AlmaLinux"\nID="almalinux"\nID_LIKE="rhel centos fedora"\n', encoding="utf-8")
    assert detect_os_family(str(alma)) == "rhel"


def test_platform_overrides_from_config(test_db, sample_config):
    sample_config.data["system"] = {"panel": "cpanel", "webserver": "apache", "mta": "exim"}
    ctx = Context(sample_config, test_db)
    assert detect_panel(ctx) == "cpanel"
    assert detect_web_server(ctx) == "apache"


def test_discover_cpanel_userdatadomains(tmp_path):
    ud = tmp_path / "userdatadomains"
    ud.write_text(
        "example.com: cpuser==cpuser==main==example.com==/home/cpuser/public_html==203.0.113.10:80\n"
        "mail.example.com: cpuser==cpuser==sub==example.com==/home/cpuser/public_html==203.0.113.10:80\n"
        "shop.example.com: cpuser==cpuser==addon==example.com==/home/cpuser/shop==203.0.113.10:80\n",
        encoding="utf-8",
    )
    sites = discover_from_cpanel_userdatadomains(str(ud), ignore_suspended=True, ignore_mail=True)
    assert [s["domain"] for s in sites] == ["example.com", "shop.example.com"]
    assert sites[0]["owner"] == "cpuser"
    assert sites[1]["doc_root"] == "/home/cpuser/shop"


def test_exim_queue_and_auth_log_parsing():
    ctx = MagicMock()
    ctx.runner.which.return_value = "/usr/sbin/exim"
    ctx.runner.run.return_value = MagicMock(ok=True, stdout="42\n")
    total, bd, method = get_exim_queue_counts(ctx)
    assert total == 42
    assert bd == {"total": 42}
    assert method == "exim"

    lines = [
        "2026-12-07 09:00:01 dovecot_login authenticator failed for (ylmf-pc) [185.220.101.9]:5512: 535 Incorrect authentication data",
        "2026-12-07 09:00:02 H=(spam) [192.0.2.77] F=<x@y.com> rejected RCPT <a@b.com>: relay not permitted",
        "2026-12-07 09:00:03 1tAbCd-000123-00 <= promo@site.com H=(pc) [45.148.10.90]:1234 P=esmtpa A=dovecot_login:promo@site.com S=1024",
    ]
    parsed = parse_mail_auth_and_relay_lines(lines)
    assert parsed["auth_failures_by_ip"]["185.220.101.9"] == 1
    assert parsed["relay_denies_by_ip"]["192.0.2.77"] == 1
    assert parsed["sasl_sends_by_ip"]["45.148.10.90"] == 1
    assert parsed["sasl_sends_by_user"]["promo@site.com"] == 1


def test_whm_dashboard_auth_and_json(test_db, sample_config):
    ctx = Context(sample_config, test_db)
    with patch("shsm.web.app.blocked.list_all_blocked", return_value=[]):
        status_403, _, _ = render_whm_response(ctx, method="GET", remote_user="nobody")
        assert status_403 == 403

        status_200, ctype, body = render_whm_response(ctx, method="GET", query={"format": "json"}, remote_user="root")
        assert status_200 == 200
        assert "application/json" in ctype
        assert '"platform"' in body

        status_html, ctype_html, html_body = render_whm_response(ctx, method="GET", remote_user="root")
        assert status_html == 200
        assert "text/html" in ctype_html
        assert "SHSM" in html_body
