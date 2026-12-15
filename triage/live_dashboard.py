"""Serve a read-only, localhost dashboard for live Cowrie events and local detections.

Run the Cowrie and shipper services with SHIPPER_DRY_RUN=1, or pass --log-file
to replay a local Cowrie JSON log offline without Docker. The dashboard binds
only to 127.0.0.1 and redacts source IPs and credentials before serving.

    python -m triage.live_dashboard
    python -m triage.live_dashboard --log-file data/raw/cowrie_simulated.json
"""

from __future__ import annotations

import argparse
import json
import subprocess
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from detections.local_rules import run_all
from ingestion.parsers.cowrie_parser import parse_lines

ROOT = Path(__file__).resolve().parents[1]
LOG_PATH = "/cowrie/cowrie-git/var/log/cowrie/cowrie.json"

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Local honeypot live dashboard</title><style>
:root{color-scheme:dark;--bg:#0b1220;--panel:#111c2e;--line:#24364e;--text:#e5edf7;--muted:#9db0c8;--accent:#55d6be;--high:#ff9f43;--medium:#f6c453;--low:#7cc4fa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:1180px;margin:auto;padding:28px 18px}.head,.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
h1{font-size:25px;margin:12px 0 2px}.sub,.meta{color:var(--muted)}.sub{margin:0 0 20px}.meta{font-size:12px}
.tag{display:inline-block;border:1px solid #236f63;color:var(--accent);border-radius:99px;padding:3px 10px;font-size:12px;letter-spacing:.08em}
.state{color:var(--accent)}.state.paused{color:var(--medium)}.state.error{color:var(--high)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:18px 0}
.stat,.card{background:var(--panel);border:1px solid var(--line);border-radius:12px}.stat{padding:12px 16px}.stat b{display:block;font-size:22px}.stat span{color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:850px){.grid{grid-template-columns:1fr}}
h2{font-size:17px;margin:0 0 10px}.list{display:flex;flex-direction:column;gap:8px;max-height:65vh;overflow:auto}
.card{padding:12px}.title{font-weight:650}.ip{font-family:ui-monospace,Consolas,monospace;color:var(--accent)}
.sev{font-size:11px;font-weight:800;letter-spacing:.07em;color:var(--high)}.sev.medium{color:var(--medium)}.sev.low{color:var(--low)}
.detail{margin-top:7px;white-space:pre-wrap;overflow-wrap:anywhere;color:#c5d5e8;font:12px/1.45 ui-monospace,Consolas,monospace}
.empty{color:var(--muted);padding:24px;text-align:center;border:1px dashed var(--line);border-radius:10px}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}.control{display:grid;flex:1;gap:4px;min-width:150px;color:var(--muted);font-size:12px}
input,select,button{border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--text);font:inherit;padding:8px 10px}
button{cursor:pointer}.toolbar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin:12px 0}
.actions,.pills{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.pill{border:1px solid var(--line);background:var(--panel);border-radius:99px;padding:3px 10px;font-size:12px;color:var(--muted)}
.pill b{color:var(--accent);font-weight:600}.meta.summary{margin:0 0 8px}
input:focus-visible,select:focus-visible,button:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
button:disabled{cursor:not-allowed;opacity:.55}
</style></head><body><main>
<div class="head"><span class="tag">LOCAL SENSOR · LOOPBACK ONLY</span><span id="status" class="state">Connecting to Cowrie…</span></div>
<h1>Live honeypot activity</h1><p class="sub">Read-only local view. Source IPs and credentials are redacted; no Azure or AI triage connection. Press <code>/</code> to search.</p>
<div class="stats"><div class="stat"><b id="event-count">0</b><span>events captured</span></div>
<div class="stat"><b id="alert-count">0</b><span>local detections</span></div>
<div class="stat"><b id="source-count">0</b><span>unique sources (IP hidden)</span></div>
<div class="stat"><b id="updated">-</b><span>last refresh</span></div></div>
<div class="toolbar"><div id="tactic-pills" class="pills"></div>
<div class="actions"><button id="toggle-pause" type="button">Pause live</button>
<button id="refresh-now" type="button">Refresh now</button>
<button id="reset-filters" type="button">Reset filters</button>
<button id="download-state" type="button" disabled>Download redacted JSON</button></div></div>
<div class="grid"><section><h2>Detections</h2>
<div class="filters"><label class="control">Search detections<input id="alert-search" type="search" placeholder="Rule, tactic, or evidence"></label>
<label class="control">Severity<select id="alert-severity"><option value="">All severities</option></select></label>
<label class="control">ATT&amp;CK tactic<select id="alert-tactic"><option value="">All tactics</option></select></label></div>
<div id="alert-summary" class="meta summary"></div><div id="alerts" class="list"><div class="empty">Waiting for Cowrie events…</div></div></section>
<section><h2>Recent events</h2>
<div class="filters"><label class="control">Search events<input id="event-search" type="search" placeholder="Event, user, command"></label>
<label class="control">Event type<select id="event-type"><option value="">All event types</option></select></label></div>
<div id="event-summary" class="meta summary"></div><div id="events" class="list"><div class="empty">Waiting for Cowrie events…</div></div></section></div>
</main><script>
const alertsBox=document.getElementById('alerts'),eventsBox=document.getElementById('events'),pillsBox=document.getElementById('tactic-pills');
const alertSearch=document.getElementById('alert-search'),alertSeverity=document.getElementById('alert-severity'),alertTactic=document.getElementById('alert-tactic');
const eventSearch=document.getElementById('event-search'),eventType=document.getElementById('event-type');
const pauseButton=document.getElementById('toggle-pause'),refreshButton=document.getElementById('refresh-now'),resetButton=document.getElementById('reset-filters'),downloadButton=document.getElementById('download-state');
let latestState=null,lastRenderedState=null,paused=false;
function node(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n}
function card(title,ip,time,detail,sev,tactics){const c=node('article','card'),r=node('div','row'),left=node('span','title',title);
const source=node('span','ip',ip||'unknown');r.append(left,source);
const metaText=[time||'',tactics&&tactics.length?tactics.join(', '):''].filter(Boolean).join(' · ');
c.append(r,node('div','meta',metaText));
if(sev){const cls=sev==='Medium'?' medium':(sev==='Low'?' low':'');c.append(node('div','sev'+cls,sev))}
if(detail)c.append(node('div','detail',detail));return c}
function render(box,items,makeCard,emptyText){box.replaceChildren();if(!items.length){box.append(node('div','empty',emptyText));return}
for(const item of items)box.append(makeCard(item))}
function setOptions(select,label,values){const selected=select.value,unique=[...new Set(values)].sort();
select.replaceChildren();const all=node('option','',label);all.value='';select.append(all);
for(const value of unique){const option=node('option','',value);option.value=value;select.append(option)}
select.value=unique.includes(selected)?selected:''}
function renderPills(counts){pillsBox.replaceChildren();const entries=Object.entries(counts||{}).slice(0,5);
for(const [tactic,count] of entries){const p=node('span','pill');p.append(node('b','',String(count)),' '+tactic);pillsBox.append(p)}}
function matchesSearch(item,query){return !query||JSON.stringify(item).toLowerCase().includes(query.trim().toLowerCase())}
function renderState(state){
setOptions(alertSeverity,'All severities',state.alerts.map(alert=>alert.rule_severity).filter(Boolean));
setOptions(alertTactic,'All tactics',state.alerts.flatMap(alert=>alert.tactics||[]).filter(Boolean));
setOptions(eventType,'All event types',state.events.map(event=>event.eventid).filter(Boolean));
renderPills(state.tactic_counts);
const alerts=state.alerts.filter(alert=>(!alertSeverity.value||alert.rule_severity===alertSeverity.value)&&(!alertTactic.value||(alert.tactics||[]).includes(alertTactic.value))&&matchesSearch(alert,alertSearch.value));
const events=state.events.filter(event=>(!eventType.value||event.eventid===eventType.value)&&matchesSearch(event,eventSearch.value));
document.getElementById('alert-summary').textContent='Showing '+alerts.length+' of '+state.alerts.length+' recent detections';
document.getElementById('event-summary').textContent='Showing '+events.length+' of '+state.events.length+' recent events';
render(alertsBox,alerts,a=>card(a.rule_name,a.src_ip,a.first_seen,a.evidence?JSON.stringify(a.evidence,null,2):'',a.rule_severity,a.tactics),'No detections match these filters.');
render(eventsBox,events,e=>card(e.eventid,e.src_ip,e.time,[e.username?'user: '+e.username:'',e.detail||''].filter(Boolean).join('\\n')),'No events match these filters.')}
function downloadState(){if(latestState)location.href='/download.json'}
for(const control of [alertSearch,eventSearch])control.addEventListener('input',()=>{if(latestState)renderState(latestState)});
for(const control of [alertSeverity,alertTactic,eventType])control.addEventListener('change',()=>{if(latestState)renderState(latestState)});
pauseButton.addEventListener('click',()=>{paused=!paused;pauseButton.textContent=paused?'Resume live':'Pause live';
const status=document.getElementById('status');if(paused){status.className='state paused';status.textContent='Paused · localhost'}else{refresh(true)}});
refreshButton.addEventListener('click',()=>refresh(true));
resetButton.addEventListener('click',()=>{alertSearch.value='';alertSeverity.value='';alertTactic.value='';eventSearch.value='';eventType.value='';if(latestState)renderState(latestState)});
downloadButton.addEventListener('click',downloadState);
document.addEventListener('keydown',e=>{if(e.key==='/'&&!['INPUT','SELECT','TEXTAREA'].includes(document.activeElement.tagName)){e.preventDefault();alertSearch.focus()}});
async function refresh(force=false){if(paused&&!force)return;const status=document.getElementById('status');try{const response=await fetch('/api/state',{cache:'no-store'});const state=await response.json();
if(!response.ok)throw new Error(state.error||'Dashboard API unavailable');
status.className=paused?'state paused':'state';status.textContent=(paused?'Paused · ':'Connected · ')+(state.source||'localhost');
document.getElementById('event-count').textContent=state.event_count;document.getElementById('alert-count').textContent=state.alert_count;
document.getElementById('source-count').textContent=state.source_count;document.getElementById('updated').textContent=new Date(state.updated_at).toISOString().slice(11,19)+' UTC';
latestState=state;downloadButton.disabled=false;
const renderedState=JSON.stringify({...state,updated_at:null});
if(renderedState!==lastRenderedState){lastRenderedState=renderedState;renderState(state)}}
catch(error){status.className='state error';status.textContent='Waiting for sensor · '+error.message}}
refresh(true);setInterval(()=>refresh(false),1500);
</script></body></html>"""


def _redact_private_values(value: Any, source_ips: set[str]) -> Any:
    if isinstance(value, str):
        for source_ip in sorted(source_ips, key=len, reverse=True):
            value = value.replace(source_ip, "[redacted]")
        return value
    if isinstance(value, list):
        return [_redact_private_values(item, source_ips) for item in value]
    if isinstance(value, dict):
        sanitized = {}
        for key, item in value.items():
            if any(marker in key.lower() for marker in ("password", "passwd", "secret", "token", "api_key")):
                sanitized[key] = "[redacted]"
            else:
                sanitized[key] = _redact_private_values(item, source_ips)
        return sanitized
    return value


def build_state(raw_log: str, source: str = "docker") -> dict[str, Any]:
    rows = list(parse_lines(raw_log.splitlines()))
    alerts = run_all(rows)
    source_ips = {str(row["src_ip"]) for row in rows if row.get("src_ip")}
    tactics = Counter(tactic for alert in alerts for tactic in alert.get("tactics", []))
    rules = Counter(alert["rule_id"] for alert in alerts)
    events = [
        {
            "time": row["TimeGenerated"],
            "eventid": row["eventid"],
            "src_ip": "redacted",
            "username": row.get("username"),
            "detail": None if row["eventid"].startswith("cowrie.login.") else _redact_private_values(
                row.get("input") or row.get("message") or row.get("url"), source_ips
            ),
        }
        for row in rows[-100:]
    ]
    safe_alerts = []
    for alert in alerts[-100:]:
        safe_alert = _redact_private_values(alert, source_ips)
        safe_alert["src_ip"] = "redacted"
        safe_alerts.append(safe_alert)
    return {
        "updated_at": datetime.now(UTC).isoformat(),
        "source": source,
        "event_count": len(rows),
        "alert_count": len(alerts),
        "source_count": len(source_ips),
        "tactic_counts": dict(tactics.most_common()),
        "rule_counts": dict(rules.most_common()),
        "events": list(reversed(events)),
        "alerts": list(reversed(safe_alerts)),
    }


def read_local_log(log_file: Path, max_lines: int = 2000) -> str:
    try:
        lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    except OSError as exc:
        raise RuntimeError(f"Could not read local Cowrie log {log_file}: {exc}") from exc
    return "".join(lines[-max_lines:])


def read_cowrie_log(compose_file: Path) -> str:
    command = [
        "docker", "compose", "-f", str(compose_file), "exec", "-T",
        "cowrie", "/cowrie/cowrie-env/bin/python3", "-c",
        "from pathlib import Path; p = Path('/cowrie/cowrie-git/var/log/cowrie/cowrie.json'); "
        "print(''.join(p.read_text(encoding='utf-8', errors='replace').splitlines(keepends=True)[-2000:]), end='')",
    ]
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"Could not read the Cowrie container log: {exc}") from exc
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "docker compose could not read the Cowrie log")
    return result.stdout


def make_handler(compose_file: Path, log_file: Path | None = None,
                 reader: Callable[[], str] | None = None) -> type[BaseHTTPRequestHandler]:
    source_label = "local-file" if log_file is not None else "docker-compose"

    def _load() -> str:
        if reader is not None:
            return reader()
        if log_file is not None:
            return read_local_log(log_file)
        return read_cowrie_log(compose_file)

    class DashboardHandler(BaseHTTPRequestHandler):
        def _send(
            self,
            status: int,
            content_type: str,
            body: bytes,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
            for name, value in (extra_headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            host = self.headers.get("Host", "").split(":", 1)[0].lower()
            if host not in {"127.0.0.1", "localhost"}:
                self._send(403, "text/plain; charset=utf-8", b"Loopback access only")
                return
            route = urlsplit(self.path).path
            if route == "/":
                self._send(200, "text/html; charset=utf-8", PAGE.encode("utf-8"))
                return
            if route not in {"/api/state", "/api/health", "/download.json"}:
                self._send(404, "text/plain; charset=utf-8", b"Not found")
                return
            try:
                state = build_state(_load(), source=source_label)
            except RuntimeError as exc:
                body = json.dumps({"status": "error", "error": str(exc)}).encode("utf-8")
                self._send(503, "application/json; charset=utf-8", body)
                return
            if route == "/api/health":
                payload = {
                    "status": "ok",
                    "source": source_label,
                    "updated_at": state["updated_at"],
                    "event_count": state["event_count"],
                    "alert_count": state["alert_count"],
                    "source_count": state["source_count"],
                }
                self._send(200, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8"))
                return
            headers = {}
            if route == "/download.json":
                headers["Content-Disposition"] = 'attachment; filename="honeypot-dashboard-redacted.json"'
            self._send(
                200,
                "application/json; charset=utf-8",
                json.dumps(state).encode("utf-8"),
                headers,
            )

        def log_message(self, format: str, *args: Any) -> None:
            return

    return DashboardHandler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=18765)
    parser.add_argument("--compose-file", type=Path, default=ROOT / "honeypot" / "docker-compose.yml")
    parser.add_argument("--log-file", type=Path,
                        help="read a local Cowrie JSON log directly instead of querying Docker Compose")
    args = parser.parse_args(argv)
    compose_file = args.compose_file.resolve()
    log_file = args.log_file.resolve() if args.log_file else None
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(compose_file, log_file=log_file))
    mode = f"log file {log_file}" if log_file else f"compose {compose_file}"
    print(f"Live dashboard ({mode}): http://127.0.0.1:{args.port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping live dashboard.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
