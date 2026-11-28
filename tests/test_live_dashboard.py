import json
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.request import urlopen

import pytest

import triage.live_dashboard as live_dashboard
from honeypot.smoke_test import build_commands
from triage.live_dashboard import build_state


def test_build_state_parses_recent_cowrie_activity():
    raw_events = [
        {
            "eventid": "cowrie.command.input",
            "timestamp": "2026-09-01T10:00:00Z",
            "src_ip": "127.0.0.1",
            "session": "local-demo",
            "username": "root",
            "input": "whoami",
        },
        {
            "eventid": "cowrie.session.connect",
            "timestamp": "2026-09-01T10:00:01Z",
            "src_ip": "127.0.0.1",
            "session": "local-demo",
            "message": "New connection from 127.0.0.1:2222",
        },
    ]

    state = build_state("\n".join(json.dumps(event) for event in raw_events))

    assert state["event_count"] == 2
    assert state["source_count"] == 1
    assert state["events"][0]["eventid"] == "cowrie.session.connect"
    assert state["events"][0]["src_ip"] == "redacted"
    assert "127.0.0.1" not in state["events"][0]["detail"]
    assert "[redacted]:2222" in state["events"][0]["detail"]
    assert state["alerts"] == []


def test_safe_smoke_commands_omit_downloads():
    assert all("wget" not in command.lower() for command in build_commands(safe_only=True, payload_url=None))
    with pytest.raises(ValueError, match="cannot be used with --safe-only"):
        build_commands(safe_only=True, payload_url="https://example.test/file")


def test_build_state_redacts_passwords_from_alert_evidence():
    raw_events = [
        json.dumps({
            "eventid": "cowrie.login.failed",
            "timestamp": "2026-09-01T10:00:00Z",
            "src_ip": "203.0.113.4",
            "session": "local-demo",
            "username": "root",
            "password": "wrong",
        })
        for _ in range(21)
    ]
    raw_events.append(json.dumps({
        "eventid": "cowrie.login.success",
        "timestamp": "2026-09-01T10:01:00Z",
        "src_ip": "203.0.113.4",
        "session": "local-demo",
        "username": "root",
        "password": "admin123",
        "message": "Successful login for root with password admin123",
    }))

    state = build_state("\n".join(raw_events))
    success_alert = next(alert for alert in state["alerts"] if alert["rule_id"] == "04_success_after_bruteforce")

    assert success_alert["evidence"]["Password"] == "[redacted]"
    assert "admin123" not in json.dumps(state)


def test_download_route_returns_redacted_json(monkeypatch):
    raw_log = json.dumps({
        "eventid": "cowrie.command.input",
        "timestamp": "2026-09-01T10:00:00Z",
        "src_ip": "203.0.113.8",
        "session": "local-demo",
        "input": "whoami",
    })
    monkeypatch.setattr(live_dashboard, "read_cowrie_log", lambda _: raw_log)
    server = ThreadingHTTPServer(("127.0.0.1", 0), live_dashboard.make_handler(Path("compose.yml")))
    worker = Thread(target=server.serve_forever)
    worker.start()

    try:
        with urlopen(f"http://127.0.0.1:{server.server_port}/download.json", timeout=5) as response:
            exported = response.read().decode("utf-8")
            assert response.headers["Content-Disposition"] == (
                'attachment; filename="honeypot-dashboard-redacted.json"'
            )
        assert "203.0.113.8" not in exported
        assert json.loads(exported)["events"][0]["src_ip"] == "redacted"
    finally:
        server.shutdown()
        worker.join(timeout=5)
        server.server_close()
