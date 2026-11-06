"""Read detections and activity context from a Sentinel (Log Analytics) workspace.

Runs each detection in detections/kql over a lookback window and turns the
result rows into the same alert shape the local rules produce, so the triage
agent does not care where an alert came from. Authentication uses
DefaultAzureCredential (az login, managed identity, or service-principal env vars).
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from detections.local_rules import build_alert
from detections.rules import load_rules
from ingestion.parsers.cowrie_parser import COLUMNS

log = logging.getLogger(__name__)


def _client():
    from azure.identity import DefaultAzureCredential
    from azure.monitor.query import LogsQueryClient

    return LogsQueryClient(DefaultAzureCredential())


def _rows(result) -> list[dict[str, Any]]:
    from azure.monitor.query import LogsQueryStatus

    if result.status == LogsQueryStatus.PARTIAL:
        log.warning("Partial query result: %s", result.partial_error)
        tables = result.partial_data
    else:
        tables = result.tables
    rows = []
    for table in tables:
        columns = list(table.columns)
        for row in table.rows:
            rows.append(dict(zip(columns, row, strict=True)))
    return rows


def _valid_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def _iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return value


def _jsonable(value: Any) -> Any:
    if isinstance(value, datetime):
        return _iso(value)
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    return value


class SentinelEventSource:
    PREFETCH_CHUNK = 200  # source IPs per batched context query
    MAX_EVENTS_PER_IP = 2000

    def __init__(self, workspace_id: str, client=None):
        self.workspace_id = workspace_id
        self.client = client or _client()
        self._cache: dict[str, list[dict[str, Any]]] = {}
        self._cached_window: tuple[datetime, datetime] | None = None
        self.queries = 0

    def query(self, kql: str, timespan) -> list[dict[str, Any]]:
        self.queries += 1
        return _rows(self.client.query_workspace(self.workspace_id, kql, timespan=timespan))

    def _context_kql(self, ips: list[str]) -> str:
        # Only syntactically valid IPs ever reach the query text, so attacker data can't inject KQL.
        in_list = ", ".join(f'"{ip}"' for ip in ips)
        return (f"Cowrie_CL | where src_ip in ({in_list}) | project {', '.join(COLUMNS)} "
                "| order by TimeGenerated asc")

    def prefetch(self, ips, start: datetime, end: datetime) -> None:
        """Load the activity of many sources in a few queries instead of one query per alert."""
        valid = sorted({ip for ip in ips if _valid_ip(ip)})
        self._cache = {ip: [] for ip in valid}
        self._cached_window = (start, end)
        for i in range(0, len(valid), self.PREFETCH_CHUNK):
            chunk = valid[i:i + self.PREFETCH_CHUNK]
            for row in self.query(self._context_kql(chunk), (start, end)):
                events = self._cache[row["src_ip"]]
                if len(events) < self.MAX_EVENTS_PER_IP:
                    events.append({k: _jsonable(v) for k, v in row.items()})

    def events_for_ip(self, ip: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        if not _valid_ip(ip):
            return []
        window = self._cached_window
        if ip in self._cache and window and window[0] <= start and end <= window[1]:
            lo, hi = _iso(start), _iso(end)
            return [e for e in self._cache[ip] if lo <= e["TimeGenerated"] <= hi]
        rows = self.query(self._context_kql([ip]) + f" | take {self.MAX_EVENTS_PER_IP}", (start, end))
        return [{k: _jsonable(v) for k, v in row.items()} for row in rows]

    def run_detections(self, lookback: timedelta, rule_ids: list[str] | None = None) -> list[dict[str, Any]]:
        alerts = []
        for rule_id, rule in load_rules().items():
            if rule_ids and rule_id not in rule_ids:
                continue
            try:
                rows = self.query(rule.query, lookback)
            except Exception as exc:  # HttpResponseError for a bad query should not stop the other rules
                log.error("Detection %s failed: %s", rule_id, exc)
                continue
            for row in rows:
                row = {k: _jsonable(v) for k, v in row.items()}
                first = row.get("FirstSeen") or row.get("TimeGenerated") or row.get("Window")
                last = row.get("LastSeen") or first
                evidence = {k: v for k, v in row.items()
                            if k not in ("src_ip", "session", "FirstSeen", "LastSeen", "TimeGenerated")}
                alerts.append(build_alert(rule_id, row["src_ip"], row.get("session"), first, last, evidence,
                                          key=[row["src_ip"], row.get("session"), row.get("Window") or first]))
            log.info("%s: %d alerts", rule_id, len(rows))
        return sorted(alerts, key=lambda a: (a["first_seen"], a["rule_id"]))
