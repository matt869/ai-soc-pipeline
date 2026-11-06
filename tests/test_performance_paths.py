"""The optimized paths must stay correct: batched Sentinel context, batched cache writes, cached lookups."""
import json
import os
import re
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from triage import enrich as enrich_mod
from triage.enrich import IntelCache, LocalEventSource, enrich, enrich_all, lookup_asset, prefetch_intel
from triage.sentinel import SentinelEventSource


def _events(ip, n, start=datetime(2026, 9, 1, 10, tzinfo=UTC)):
    return [{"TimeGenerated": (start + timedelta(minutes=i)).isoformat().replace("+00:00", "Z"), "src_ip": ip,
             "eventid": "cowrie.command.input", "session": f"s-{ip}", "input": f"cmd {i}"} for i in range(n)]


class FakeLogs:
    """Answers Cowrie_CL context queries from an in-memory table and records every query."""

    def __init__(self, rows):
        self.rows, self.queries = rows, []

    def query_workspace(self, workspace_id, kql, timespan):
        self.queries.append(kql)
        wanted = set(re.findall(r'"([^"]+)"', kql.split("| project")[0]))
        rows = [r for r in self.rows if r["src_ip"] in wanted]
        columns = list(rows[0]) if rows else ["src_ip"]
        table = SimpleNamespace(columns=columns, rows=[[r.get(c) for c in columns] for r in rows])
        return SimpleNamespace(status="SUCCESS", tables=[table])


def _alert(ip, i=0):
    return {"alert_id": f"a-{ip}-{i}", "src_ip": ip, "first_seen": "2026-09-01T10:05:00Z",
            "last_seen": "2026-09-01T10:06:00Z"}


def test_sentinel_context_is_batched_and_matches_local():
    ips = [f"203.0.113.{i}" for i in range(1, 251)]  # 250 sources -> 2 chunks of <=200
    rows = [e for ip in ips for e in _events(ip, 3)]
    source = SentinelEventSource("ws", client=FakeLogs(rows))
    alerts = [_alert(ip, k) for ip in ips for k in range(2)]  # 500 alerts
    contexts = enrich_all(alerts, source, with_intel=False)
    assert source.queries == 2  # previously one query per alert: 500
    local = [enrich(a, LocalEventSource(rows), with_intel=False) for a in alerts]
    assert contexts == local


def test_attacker_controlled_ip_never_reaches_kql():
    fake = FakeLogs([])
    source = SentinelEventSource("ws", client=fake)
    source.prefetch(['1.2.3.4" | union SecurityEvent | where "1"=="1', "198.51.100.7"],
                    datetime(2026, 9, 1, tzinfo=UTC), datetime(2026, 9, 2, tzinfo=UTC))
    assert fake.queries and all("SecurityEvent" not in q for q in fake.queries)
    assert source.events_for_ip('x" or 1==1', datetime(2026, 9, 1, tzinfo=UTC), datetime(2026, 9, 2, tzinfo=UTC)) == []


def test_intel_cache_batches_writes_and_expires(tmp_path, monkeypatch):
    path = tmp_path / "intel.json"
    cache = IntelCache(path)
    for i in range(10):
        cache.put(f"k{i}", {"v": i})
    assert not path.exists()  # nothing written per put
    cache.flush()
    assert len(json.loads(path.read_text())) == 10
    stale = time.time() - enrich_mod.CACHE_TTL.total_seconds() - 5
    cache.data["old"] = {"fetched": stale, "value": 1}
    cache.put("new", 2)
    cache.flush()
    assert "old" not in json.loads(path.read_text())
    assert IntelCache(path).get("new") == 2


def test_asset_inventory_is_cached_but_follows_file_edits(tmp_path):
    inventory = tmp_path / "assets.json"
    inventory.write_text(json.dumps({"10.0.0.0/24": {"name": "subnet"}, "10.0.0.9": {"name": "host"}}))
    assert lookup_asset("10.0.0.9", inventory)["name"] == "host"  # most specific entry wins
    assert lookup_asset("10.0.0.8", inventory)["name"] == "subnet"
    inventory.write_text(json.dumps({"10.0.0.8": {"name": "renamed"}}))
    os.utime(inventory, ns=(time.time_ns() + 10**9, time.time_ns() + 10**9))
    assert lookup_asset("10.0.0.8", inventory)["name"] == "renamed"
    assert lookup_asset("not-an-ip", inventory) is None


def test_prefetch_intel_looks_each_routable_ip_up_once_concurrently(tmp_path, monkeypatch):
    calls = []

    def fake_intel(ip, cache):
        calls.append(ip)
        time.sleep(0.05)
        return {}

    monkeypatch.setattr(enrich_mod, "threat_intel", fake_intel)
    ips = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"] * 5 + ["10.0.0.5", "203.0.113.7"]
    started = time.perf_counter()
    prefetch_intel(ips, IntelCache(tmp_path / "c.json"))
    assert sorted(calls) == ["1.1.1.1", "8.8.4.4", "8.8.8.8", "9.9.9.9"]  # deduped; private/doc ranges skipped
    assert time.perf_counter() - started < 0.15  # parallel, not 4 x 0.05s
