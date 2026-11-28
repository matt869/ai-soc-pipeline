"""Serve a read-only, localhost dashboard for live Cowrie events and local detections.

Run the Cowrie and shipper services with SHIPPER_DRY_RUN=1, then start this
module. The dashboard reads Cowrie's JSON log through Docker Compose and binds
only to 127.0.0.1.
"""

from __future__ import annotations

import argparse
import json
import subprocess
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
:root{color-scheme:dark;--bg:#0b1220;--panel:#111c2e;--line:#24364e;--text:#e5edf7;--muted:#9db0c8;--accent:#55d6be;--high:#ff9f43;--medium:#f6c453}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:1180px;margin:auto;padding:28px 18px}.head,.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
h1{font-size:25px;margin:12px 0 2px}.sub,.meta{color:var(--muted)}.sub{margin:0 0 20px}.meta{font-size:12px}
.tag{display:inline-block;border:1px solid #236f63;color:var(--accent);border-radius:99px;padding:3px 10px;font-size:12px;letter-spacing:.08em}
.state{color:var(--accent)}.state.error{color:var(--high)}.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:18px 0}
.stat,.card{background:var(--panel);border:1px solid var(--line);border-radius:12px}.stat{padding:12px 16px}.stat b{display:block;font-size:22px}.stat span{color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:850px){.grid{grid-template-columns:1fr}}
h2{font-size:17px;margin:0 0 10px}.list{display:flex;flex-direction:column;gap:8px;max-height:65vh;overflow:auto}
.card{padding:12px}.title{font-weight:650}.ip{font-family:ui-monospace,Consolas,monospace;color:var(--accent)}
.sev{font-size:11px;font-weight:800;letter-spacing:.07em;color:var(--high)}.sev.medium{color:var(--medium)}
.detail{margin-top:7px;white-space:pre-wrap;overflow-wrap:anywhere;color:#c5d5e8;font:12px/1.45 ui-monospace,Consolas,monospace}
.empty{color:var(--muted);padding:24px;text-align:center;border:1px dashed var(--line);border-radius:10px}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}.control{display:grid;flex:1;gap:4px;min-width:170px;color:var(--muted);font-size:12px}
input,select,button{border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--text);font:inherit;padding:8px 10px}
button{cursor:pointer}.toolbar{display:flex;justify-content:flex-end;margin:12px 0}.meta.summary{margin:0 0 8px}
input:focus-visible,select:focus-visible,button:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
button:disabled{cursor:not-allowed;opacity:.55}
</style></head><body><main>
<div class="head"><span class="tag">LOCAL SENSOR · LOOPBACK ONLY</span><span id="status" class="state">Connecting to Cowrie…</span></div>
<h1>Live honeypot activity</h1><p class="sub">Read-only local view. Source IPs are redacted; no Azure or AI triage connection.</p>
<div class="stats"><div class="stat"><b id="event-count">0</b><span>events captured</span></div>
<div class="stat"><b id="alert-count">0</b><span>local detections</span></div>
<div class="stat"><b id="source-count">0</b><span>unique sources (IP hidden)</span></div>
<div class="stat"><b id="updated">-</b><span>last refresh</span></div></div>
<div class="toolbar"><button id="download-state" type="button" disabled>Download redacted JSON</button></div>
<div class="grid"><section><h2>Detections</h2>
<div class="filters"><label class="control">Search detections<input id="alert-search" type="search" placeholder="Rule, tactic, or evidence"></label>
<label class="control">Severity<select id="alert-severity"><option value="">All severities</option></select></label></div>
<div id="alert-summary" class="meta summary"></div><div id="alerts" class="list"><div class="empty">Waiting for Cowrie events…</div></div></section>
<section><h2>Recent events</h2>
<div class="filters"><label class="control">Search events<input id="event-search" type="search" placeholder="Event, user, command"></label>
<label class="control">Event type<select id="event-type"><option value="">All event types</option></select></label></div>
<div id="event-summary" class="meta summary"></div><div id="events" class="list"><div class="empty">Waiting for Cowrie events…</div></div></section></div>
</main><script>
const alertsBox=document.getElementById('alerts'),eventsBox=document.getElementById('events');
const alertSearch=document.getElementById('alert-search'),alertSeverity=document.getElementById('alert-severity');
const eventSearch=document.getElementById('event-search'),eventType=document.getElementById('event-type');
const downloadButton=document.getElementById('download-state');let latestState=null,lastRenderedState=null;
function node(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n}
function card(title,ip,time,detail,sev){const c=node('article','card'),r=node('div','row'),left=node('span','title',title);
const source=node('span','ip',ip||'unknown');r.append(left,source);c.append(r,node('div','meta',time||''));if(sev)c.append(node('div','sev'+(sev==='Medium'?' medium':''),sev));
if(detail)c.append(node('div','detail',detail));return c}
function render(box,items,makeCard,emptyText){box.replaceChildren();if(!items.length){box.append(node('div','empty',emptyText));return}
for(const item of items)box.append(makeCard(item))}
function setOptions(select,label,values){const selected=select.value,unique=[...new Set(values)].sort();
select.replaceChildren();const all=node('option','',label);all.value='';select.append(all);
for(const value of unique){const option=node('option','',value);option.value=value;select.append(option)}
select.value=unique.includes(selected)?selected:''}
function matchesSearch(item,query){return !query||JSON.stringify(item).toLowerCase().includes(query.trim().toLowerCase())}
function renderState(state){
setOptions(alertSeverity,'All severities',state.alerts.map(alert=>alert.rule_severity).filter(Boolean));
setOptions(eventType,'All event types',state.events.map(event=>event.eventid).filter(Boolean));
const alerts=state.alerts.filter(alert=>(!alertSeverity.value||alert.rule_severity===alertSeverity.value)&&matchesSearch(alert,alertSearch.value));
const events=state.events.filter(event=>(!eventType.value||event.eventid===eventType.value)&&matchesSearch(event,eventSearch.value));
document.getElementById('alert-summary').textContent='Showing '+alerts.length+' of '+state.alerts.length+' recent detections';
document.getElementById('event-summary').textContent='Showing '+events.length+' of '+state.events.length+' recent events';
render(alertsBox,alerts,a=>card(a.rule_name,a.src_ip,a.first_seen,a.evidence?JSON.stringify(a.evidence,null,2):'',a.rule_severity),'No detections match these filters.');
render(eventsBox,events,e=>card(e.eventid,e.src_ip,e.time,[e.username?'user: '+e.username:'',e.detail||''].filter(Boolean).join('\\n')),'No events match these filters.')}
function downloadState(){if(latestState)location.href='/download.json'}
for(const control of [alertSearch,eventSearch])control.addEventListener('input',()=>{if(latestState)renderState(latestState)});
for(const control of [alertSeverity,eventType])control.addEventListener('change',()=>{if(latestState)renderState(latestState)});
downloadButton.addEventListener('click',downloadState);
async function refresh(){const status=document.getElementById('status');try{const response=await fetch('/api/state',{cache:'no-store'});const state=await response.json();
if(!response.ok)throw new Error(state.error||'Dashboard API unavailable');status.className='state';status.textContent='Connected · localhost';
document.getElementById('event-count').textContent=state.event_count;document.getElementById('alert-count').textContent=state.alert_count;
document.getElementById('source-count').textContent=state.source_count;document.getElementById('updated').textContent=new Date(state.updated_at).toISOString().slice(11,19)+' UTC';
latestState=state;downloadButton.disabled=false;
const renderedState=JSON.stringify({...state,updated_at:null});
if(renderedState!==lastRenderedState){lastRenderedState=renderedState;renderState(state)}}
catch(error){status.className='state error';status.textContent='Waiting for sensor · '+error.message}}
refresh();setInterval(refresh,1500);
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


def build_state(raw_log: str) -> dict[str, Any]:
    rows = list(parse_lines(raw_log.splitlines()))
    alerts = run_all(rows)
    source_ips = {str(row["src_ip"]) for row in rows if row.get("src_ip")}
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
        "event_count": len(rows),
        "alert_count": len(alerts),
        "source_count": len(source_ips),
        "events": list(reversed(events)),
        "alerts": list(reversed(safe_alerts)),
    }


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


def make_handler(compose_file: Path) -> type[BaseHTTPRequestHandler]:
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
            if route not in {"/api/state", "/download.json"}:
                self._send(404, "text/plain; charset=utf-8", b"Not found")
                return
            try:
                state = build_state(read_cowrie_log(compose_file))
            except RuntimeError as exc:
                body = json.dumps({"error": str(exc)}).encode("utf-8")
                self._send(503, "application/json; charset=utf-8", body)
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18765)
    parser.add_argument("--compose-file", type=Path, default=ROOT / "honeypot" / "docker-compose.yml")
    args = parser.parse_args(argv)
    compose_file = args.compose_file.resolve()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(compose_file))
    print(f"Live dashboard: http://127.0.0.1:{args.port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping live dashboard.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
