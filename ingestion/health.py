"""Heartbeat files and the health check that reads them.

Long-running services (the log shipper, continuous triage) write a small JSON
heartbeat after every pass. Docker's HEALTHCHECK runs this module against that
file: the container is healthy only if the last pass finished recently *and*
succeeded. A service that is up but stuck or failing every pass is caught too,
unlike a plain "is the process alive" check.

    python -m ingestion.health /state/heartbeat.json --max-age 120
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any


def write_heartbeat(path: str | Path | None, ok: bool, **details: Any) -> None:
    """Atomically record the outcome of one pass. A no-op when no path is configured."""
    if not path:
        return
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    beat = {"time": time.time(), "ok": bool(ok), **details}
    if ok:
        beat["last_ok"] = beat["time"]
    else:
        try:
            beat["last_ok"] = json.loads(path.read_text(encoding="utf-8")).get("last_ok")
        except (FileNotFoundError, ValueError):
            beat["last_ok"] = None
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(beat, default=str), encoding="utf-8")
    os.replace(tmp, path)


def check(path: str | Path, max_age: float, now: float | None = None) -> tuple[bool, str]:
    """Healthy if a pass *succeeded* within ``max_age`` seconds."""
    now = time.time() if now is None else now
    try:
        beat = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False, f"no heartbeat at {path} yet"
    except ValueError:
        return False, "heartbeat file is not valid JSON"
    last_ok = beat.get("last_ok")
    if last_ok is None:
        return False, f"no successful pass yet (last error: {beat.get('error', 'unknown')})"
    age = now - float(last_ok)
    if age > max_age:
        return False, f"last successful pass {age:.0f}s ago (> {max_age:.0f}s); last error: {beat.get('error', '-')}"
    return True, f"ok: last successful pass {age:.0f}s ago"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path")
    parser.add_argument("--max-age", type=float, default=300, help="seconds since the last successful pass")
    args = parser.parse_args(argv)
    healthy, message = check(args.path, args.max_age)
    print(message)
    return 0 if healthy else 1


if __name__ == "__main__":
    sys.exit(main())
