#!/opt/shsm/venv/bin/python3
"""WHM AppConfig CGI entrypoint for SHSM."""

from __future__ import annotations

import os
import pwd
import sys
import urllib.parse


def _drop_to_shsm() -> None:
    """Drop root privileges to system user 'shsm' so SQLite WAL/SHM ownership stays shsm:shsm."""
    if os.geteuid() != 0:
        return
    try:
        pw = pwd.getpwnam("shsm")
        os.initgroups(pw.pw_name, pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
    except KeyError:
        pass


def main() -> None:
    remote_user = os.environ.get("REMOTE_USER", "")
    if remote_user != "root":
        sys.stdout.write("Status: 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
        sys.stdout.write("Forbidden: WHM root authentication required.")
        return

    method = os.environ.get("REQUEST_METHOD", "GET").upper()
    qs = os.environ.get("QUERY_STRING", "")
    query = {k: v[0] for k, v in urllib.parse.parse_qs(qs).items() if v}

    form = {}
    if method == "POST":
        try:
            length = min(65536, max(0, int(os.environ.get("CONTENT_LENGTH", "0") or "0")))
        except ValueError:
            length = 0
        raw_body = sys.stdin.read(length) if length > 0 else ""
        form = {k: v[0] for k, v in urllib.parse.parse_qs(raw_body).items() if v}

    _drop_to_shsm()

    from shsm.config import load_config
    from shsm.core.context import Context
    from shsm.database.connection import Database
    from shsm.web.app import render_whm_response

    cfg = load_config()
    db = Database(cfg.db_path)
    try:
        ctx = Context(cfg, db)
        status, ctype, body = render_whm_response(ctx, method=method, query=query, form=form, remote_user=remote_user)
    finally:
        db.close()

    status_text = "200 OK" if status == 200 else "403 Forbidden"
    sys.stdout.write(f"Status: {status_text}\r\n")
    sys.stdout.write(f"Content-Type: {ctype}\r\n\r\n")
    sys.stdout.write(body)


if __name__ == "__main__":
    main()
