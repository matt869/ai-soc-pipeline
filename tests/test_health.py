import json

from ingestion.health import check, main, write_heartbeat
from ingestion.ship_logs import Shipper, make_file_sender


def test_healthy_only_after_a_recent_successful_pass(tmp_path):
    beat = tmp_path / "hb.json"
    assert check(beat, 60) == (False, f"no heartbeat at {beat} yet")
    write_heartbeat(beat, ok=False, error="403 from DCR")
    healthy, message = check(beat, 60)
    assert not healthy and "403 from DCR" in message  # up, but never succeeded
    write_heartbeat(beat, ok=True, shipped=5)
    assert check(beat, 60)[0]
    write_heartbeat(beat, ok=False, error="timeout")  # one failure keeps the last success time
    assert json.loads(beat.read_text())["last_ok"] is not None and check(beat, 60)[0]
    future = json.loads(beat.read_text())["last_ok"] + 61
    healthy, message = check(beat, 60, now=future)
    assert not healthy and "timeout" in message


def test_cli_exit_codes(tmp_path, capsys):
    beat = tmp_path / "hb.json"
    assert main([str(beat)]) == 1
    write_heartbeat(beat, ok=True)
    assert main([str(beat), "--max-age", "30"]) == 0
    assert "ok" in capsys.readouterr().out


def test_no_path_is_a_noop(tmp_path):
    write_heartbeat(None, ok=True)  # nothing configured, nothing written
    assert list(tmp_path.iterdir()) == []


def test_shipper_follow_writes_heartbeat(tmp_path):
    log = tmp_path / "cowrie.json"
    log.write_bytes(b'{"eventid": "cowrie.session.connect", "timestamp": "2026-09-01T10:00:00Z", '
                    b'"src_ip": "203.0.113.1", "session": "a"}\n')
    beat = tmp_path / "hb.json"
    shipper = Shipper(log, tmp_path / "state.json", make_file_sender(tmp_path / "out.jsonl"), batch_size=10)

    original = shipper.run_once

    def once_then_stop():
        shipped = original()
        shipper.stopping = True
        return shipped

    shipper.run_once = once_then_stop
    shipper.follow(0, heartbeat=str(beat))
    data = json.loads(beat.read_text())
    assert data["ok"] and data["shipped"] == 1 and check(beat, 60)[0]
