"""Enrichment for triage: what else did this source do, who is it, and what does the internet say about it.

Three layers, each optional:

1. **Activity context** from the honeypot's own logs (local events file or Sentinel):
   login attempts, credentials that worked, commands, downloads, client fingerprints.
2. **Asset context** from ``triage/known_assets.json`` for internal addresses.
3. **Threat intel**: AbuseIPDB and GreyNoise Community, cached on disk. Skipped
   for non-routable addresses or when the API keys are not configured.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import threading
import time
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol

import requests

log = logging.getLogger(__name__)

KNOWN_ASSETS_PATH = Path(__file__).resolve().parent / "known_assets.json"
CACHE_PATH = Path(os.getenv("ENRICHMENT_CACHE", "data/cache/intel.json"))
CACHE_TTL = timedelta(hours=24)
CONTEXT_WINDOW = timedelta(hours=24)
MAX_COMMANDS = 40


class EventSource(Protocol):
    def events_for_ip(self, ip: str, start: datetime, end: datetime) -> list[dict[str, Any]]: ...


class LocalEventSource:
    """Activity lookups against normalized rows already in memory."""

    def __init__(self, events: list[dict[str, Any]]):
        self.by_ip: dict[str, list[dict[str, Any]]] = {}
        for event in events:
            self.by_ip.setdefault(event["src_ip"], []).append(event)

    def events_for_ip(self, ip: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        lo, hi = _iso(start), _iso(end)
        return [e for e in self.by_ip.get(ip, []) if lo <= e["TimeGenerated"] <= hi]


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


# --- network classification ------------------------------------------------------

_INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


@lru_cache(maxsize=65536)
def _classify(ip: str) -> tuple[tuple[str, Any], ...]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return (("valid", False),)
    internal = any(addr in net for net in _INTERNAL_NETS)
    note = ("RFC1918/CGNAT address inside our network" if internal
            else None if addr.is_global else "reserved/documentation range (not internet-routable)")
    return (("valid", True), ("internal", internal), ("globally_routable", addr.is_global), ("note", note))


def classify_ip(ip: str) -> dict[str, Any]:
    # Cached as an immutable tuple; every caller gets its own dict.
    return dict(_classify(ip))


@lru_cache(maxsize=8)
def _load_inventory(path: str, mtime_ns: int) -> tuple[tuple[Any, dict[str, Any]], ...]:
    """Parse the asset inventory once per file version (the mtime is part of the cache key)."""
    inventory = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = []
    for key, asset in inventory.items():
        if key.startswith("_"):
            continue
        try:
            entries.append((ipaddress.ip_network(key, strict=False), asset))
        except ValueError:
            continue
    # Most specific network first, so a /32 entry wins over a /24 that contains it.
    entries.sort(key=lambda e: e[0].prefixlen, reverse=True)
    return tuple(entries)


def lookup_asset(ip: str, path: Path = KNOWN_ASSETS_PATH) -> dict[str, Any] | None:
    try:
        entries = _load_inventory(str(path), path.stat().st_mtime_ns)
        addr = ipaddress.ip_address(ip)
    except (FileNotFoundError, ValueError):
        return None
    return next((asset for network, asset in entries if addr in network), None)


# --- activity summary --------------------------------------------------------------

def summarize_activity(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Condense raw honeypot events for one source into what an analyst needs."""
    if not events:
        return {"events": 0}
    events = sorted(events, key=lambda e: e["TimeGenerated"])
    by_type = Counter(e["eventid"] for e in events)
    failed = [e for e in events if e["eventid"] == "cowrie.login.failed"]
    succeeded = [e for e in events if e["eventid"] == "cowrie.login.success"]
    commands = [e for e in events if e["eventid"] == "cowrie.command.input" and e.get("input")]
    downloads = [e for e in events if e["eventid"] in ("cowrie.session.file_download", "cowrie.session.file_upload")]
    sessions = {e["session"] for e in events if e.get("session")}
    durations = [e["duration"] for e in events if e["eventid"] == "cowrie.session.closed" and e.get("duration") is not None]
    first, last = _parse(events[0]["TimeGenerated"]), _parse(events[-1]["TimeGenerated"])

    return {
        "events": len(events),
        "first_seen": events[0]["TimeGenerated"],
        "last_seen": events[-1]["TimeGenerated"],
        "active_span_minutes": round((last - first).total_seconds() / 60, 1),
        "sessions": len(sessions),
        "event_counts": dict(by_type.most_common()),
        "failed_logins": len(failed),
        "distinct_usernames_tried": len({e.get("username") for e in failed}),
        "top_credentials_tried": [f"{u}/{p}" for (u, p), _ in
                                  Counter((e.get("username"), e.get("password")) for e in failed).most_common(8)],
        "successful_logins": [{"time": e["TimeGenerated"], "session": e["session"],
                               "credential": f"{e.get('username')}/{e.get('password')}"} for e in succeeded][:10],
        "commands": [{"time": e["TimeGenerated"], "session": e["session"], "input": e["input"]}
                     for e in commands][:MAX_COMMANDS],
        "commands_truncated": max(0, len(commands) - MAX_COMMANDS),
        "downloads": [{"url": e.get("url"), "sha256": e.get("shasum")} for e in downloads][:10],
        "client_versions": sorted({e["client_version"] for e in events if e.get("client_version")}),
        "hassh": sorted({e["hassh"] for e in events if e.get("hassh")}),
        "protocols": sorted({e["protocol"] for e in events if e.get("protocol")}),
        "max_session_seconds": max(durations) if durations else None,
    }


# --- threat intel --------------------------------------------------------------------

class IntelCache:
    """Disk-backed cache of threat-intel answers.

    Writes are batched: ``put`` only marks the cache dirty, and ``flush`` (called at the
    end of each triage cycle, and at most every ``FLUSH_EVERY`` puts) writes the file
    atomically. Previously every lookup rewrote the whole file.
    """

    FLUSH_EVERY = 50

    def __init__(self, path: Path = CACHE_PATH):
        self.path = path
        self._lock = threading.Lock()
        self._pending = 0
        try:
            self.data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            self.data = {}

    def get(self, key: str) -> Any | None:
        entry = self.data.get(key)
        if entry and time.time() - entry["fetched"] < CACHE_TTL.total_seconds():
            return entry["value"]
        return None

    def put(self, key: str, value: Any) -> None:
        with self._lock:
            self.data[key] = {"fetched": time.time(), "value": value}
            self._pending += 1
            due = self._pending >= self.FLUSH_EVERY
        if due:
            self.flush()

    def flush(self) -> None:
        with self._lock:
            if not self._pending:
                return
            cutoff = time.time() - CACHE_TTL.total_seconds()
            self.data = {k: v for k, v in self.data.items() if v["fetched"] >= cutoff}  # drop expired entries
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps(self.data), encoding="utf-8")
            os.replace(tmp, self.path)
            self._pending = 0


# One pooled HTTP session for all intel APIs: keeps TLS connections alive across lookups.
_HTTP = requests.Session()


def abuseipdb(ip: str, api_key: str, timeout: float = 10) -> dict[str, Any]:
    resp = _HTTP.get(
        "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": ip, "maxAgeInDays": 90},
        headers={"Key": api_key, "Accept": "application/json"},
        timeout=timeout,
    )
    resp.raise_for_status()
    d = resp.json()["data"]
    return {
        "abuse_confidence_score": d.get("abuseConfidenceScore"),
        "total_reports": d.get("totalReports"),
        "last_reported": d.get("lastReportedAt"),
        "country": d.get("countryCode"),
        "isp": d.get("isp"),
        "usage_type": d.get("usageType"),
        "is_tor": d.get("isTor"),
    }


def greynoise(ip: str, api_key: str | None, timeout: float = 10) -> dict[str, Any]:
    headers = {"Accept": "application/json"}
    if api_key:
        headers["key"] = api_key
    resp = _HTTP.get(f"https://api.greynoise.io/v3/community/{ip}", headers=headers, timeout=timeout)
    if resp.status_code == 404:
        return {"seen": False}
    resp.raise_for_status()
    d = resp.json()
    return {
        "seen": d.get("noise", False),
        "riot": d.get("riot", False),  # common business service (CDN, SaaS...)
        "classification": d.get("classification"),  # benign | malicious | unknown
        "name": d.get("name"),
        "last_seen": d.get("last_seen"),
    }


def prefetch_intel(ips: Iterable[str], cache: IntelCache, workers: int = 8) -> None:
    """Look up every routable IP concurrently, so the per-alert enrichment hits a warm cache.

    Lookups are network-bound and independent; doing them in parallel turns N sequential
    round trips into roughly N / workers.
    """
    unique = sorted({ip for ip in ips if classify_ip(ip).get("globally_routable")})
    if not unique:
        return
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(unique)))) as pool:
        list(pool.map(lambda ip: threat_intel(ip, cache), unique))
    cache.flush()


def threat_intel(ip: str, cache: IntelCache | None = None) -> dict[str, Any]:
    if not classify_ip(ip).get("globally_routable"):
        return {"skipped": "address is not internet-routable"}
    cache = cache or IntelCache()
    results: dict[str, Any] = {}
    sources = {
        "abuseipdb": (os.getenv("ABUSEIPDB_API_KEY"), abuseipdb),
        # GreyNoise Community works without a key: set GREYNOISE_API_KEY to an empty string to enable it keyless.
        "greynoise": (os.getenv("GREYNOISE_API_KEY"), greynoise),
    }
    for name, (key, fn) in sources.items():
        if key is None or (name == "abuseipdb" and not key):
            continue
        cached = cache.get(f"{name}:{ip}")
        if cached is not None:
            results[name] = cached
            continue
        try:
            value = fn(ip, key or None) if name == "greynoise" else fn(ip, key)
            cache.put(f"{name}:{ip}", value)
            results[name] = value
        except (requests.RequestException, KeyError, ValueError) as exc:
            log.warning("%s lookup for %s failed: %s", name, ip, exc)
            results[name] = {"error": str(exc)[:200]}
    return results or {"skipped": "no threat-intel API keys configured"}


# --- entry point ---------------------------------------------------------------------

def payload_context(downloads: list[dict[str, Any]], payload_dir: str | None, with_intel: bool,
                    cache: IntelCache | None) -> list[dict[str, Any]]:
    """Static analysis (and optional hash reputation) of payloads this source downloaded."""
    from triage.payloads import analyze_file, find_payload, has_reputation_keys, hash_reputation

    out = []
    for download in downloads[:5]:
        sha = download.get("sha256")
        if not sha:
            continue
        entry: dict[str, Any] = {"sha256": sha, "url": download.get("url")}
        path = find_payload(sha, payload_dir)
        if path is not None:
            analysis = analyze_file(path)
            analysis.pop("sha256", None)
            entry["static_analysis"] = analysis
        elif payload_dir:
            entry["static_analysis"] = "file not on the sensor (download failed or already rotated)"
        if with_intel and has_reputation_keys():
            entry["reputation"] = hash_reputation(sha, cache)
        if len(entry) > 2:
            out.append(entry)
    return out


def enrich(alert: dict[str, Any], source: EventSource | None, with_intel: bool = True,
           cache: IntelCache | None = None, payload_dir: str | None = None) -> dict[str, Any]:
    ip = alert["src_ip"]
    context: dict[str, Any] = {"ip": classify_ip(ip)}
    asset = lookup_asset(ip) if context["ip"].get("valid") else None
    context["known_asset"] = asset or ("no inventory entry for this internal address"
                                       if context["ip"].get("internal") else None)
    if source is not None:
        start, end = _alert_window(alert)
        context["activity_window"] = {"start": _iso(start), "end": _iso(end)}
        context["source_activity"] = summarize_activity(source.events_for_ip(ip, start, end))
    if with_intel:
        context["threat_intel"] = threat_intel(ip, cache)
    downloads = (context.get("source_activity") or {}).get("downloads") or []
    if downloads and (payload_dir or with_intel):
        payloads = payload_context(downloads, payload_dir, with_intel, cache)
        if payloads:
            context["payloads"] = payloads
    return context


def _alert_window(alert: dict[str, Any]) -> tuple[datetime, datetime]:
    return _parse(alert["first_seen"]) - CONTEXT_WINDOW, _parse(alert["last_seen"]) + timedelta(hours=1)


def enrich_all(alerts: list[dict[str, Any]], source: EventSource | None, with_intel: bool = True,
               cache: IntelCache | None = None, payload_dir: str | None = None) -> list[dict[str, Any]]:
    """Enrich a batch of alerts with as few round trips as possible.

    * Sentinel activity for every source is fetched in batched queries up front
      (instead of one Log Analytics query per alert), when the source supports it.
    * Threat intel for every distinct routable IP is looked up concurrently, once.
    * The intel cache is written to disk once at the end.
    """
    if not alerts:
        return []
    cache = cache or IntelCache()
    if source is not None and hasattr(source, "prefetch"):
        windows = [_alert_window(a) for a in alerts]
        source.prefetch({a["src_ip"] for a in alerts}, min(w[0] for w in windows), max(w[1] for w in windows))
    if with_intel:
        prefetch_intel((a["src_ip"] for a in alerts), cache)
    contexts = [enrich(a, source, with_intel=with_intel, cache=cache, payload_dir=payload_dir) for a in alerts]
    cache.flush()
    return contexts
