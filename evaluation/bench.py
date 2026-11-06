"""Offline throughput benchmark for the pipeline stages that run on every cycle.

Simulates a larger-than-default honeypot day, then times detection, enrichment,
correlation and IOC extraction. No API calls, no Azure. Use it before and after
a performance change; ``--profile`` prints the hottest functions.

    python -m evaluation.bench --scale 20
    python -m evaluation.bench --scale 50 --profile
"""

from __future__ import annotations

import argparse
import cProfile
import io
import pstats
import time

from detections.local_rules import run_all
from honeypot.simulate_attacks import simulate
from ingestion.parsers.cowrie_parser import parse_event
from triage.correlate import build_cases
from triage.enrich import LocalEventSource, enrich_all
from triage.iocs import iocs_from_events


def run(scale: int, seed: int = 7) -> dict[str, float | int]:
    sim = simulate(seed=seed, per_scenario=scale)
    events = sorted((parse_event(e) for e in sim.events), key=lambda e: e["TimeGenerated"])
    timings: dict[str, float | int] = {"events": len(events)}
    t0 = time.perf_counter()
    alerts = run_all(events)
    t1 = time.perf_counter()
    contexts = enrich_all(alerts, LocalEventSource(events), with_intel=False)
    t2 = time.perf_counter()
    cases = build_cases(list(zip(alerts, contexts, strict=True)))
    t3 = time.perf_counter()
    indicators = iocs_from_events(events)
    t4 = time.perf_counter()
    timings.update(alerts=len(alerts), cases=len(cases), iocs=len(indicators), detect_s=t1 - t0,
                   enrich_s=t2 - t1, correlate_s=t3 - t2, iocs_s=t4 - t3, total_s=t4 - t0)
    return timings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scale", type=int, default=20, help="instances per scenario (default 20)")
    parser.add_argument("--profile", action="store_true", help="print the 20 most expensive functions")
    args = parser.parse_args(argv)
    profiler = cProfile.Profile() if args.profile else None
    if profiler:
        profiler.enable()
    t = run(args.scale)
    if profiler:
        profiler.disable()
    print(f"{t['events']} events -> {t['alerts']} alerts -> {t['cases']} cases, {t['iocs']} IOCs")
    print(f"detect {t['detect_s']:.3f}s | enrich {t['enrich_s']:.3f}s | correlate {t['correlate_s']:.3f}s | "
          f"iocs {t['iocs_s']:.3f}s | total {t['total_s']:.3f}s "
          f"({t['events'] / t['total_s']:,.0f} events/s)")
    if profiler:
        out = io.StringIO()
        pstats.Stats(profiler, stream=out).sort_stats("cumulative").print_stats(20)
        print(out.getvalue())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
