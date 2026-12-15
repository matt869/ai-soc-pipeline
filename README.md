# AI SOC Pipeline

[![ci](https://github.com/matt869/ai-soc-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/matt869/ai-soc-pipeline/actions/workflows/ci.yml)

A Cowrie SSH and Telnet honeypot feeding Microsoft Sentinel, with ATT&CK-mapped KQL detections and an LLM triage step (Claude). Triage groups alerts into cases (one actor, or a whole campaign sharing infrastructure), decides how bad each case is and whether a human needs to see it, and writes the verdict back to the Sentinel incident. Everything the attackers revealed is exported as IOCs to hunt for in the production network. An evaluation harness measures the triage against a rule-only baseline.

```
Cowrie ─► ship_logs.py ─► DCE/DCR ─► Cowrie_CL ─► KQL analytics rules ─► incidents ◄── comment / severity / close ──┐
                                        │                                                                         │
                                        ├─► triage: enrich ─► correlate into cases ─► Claude ─► verdicts ─► SQLite store ─► HTML queue
                                        │
                                        └─► IOCs (C2, payload hashes, wallets, SSH keys) ─► STIX / watchlist ─► hunt production logs
```

Details: [architecture](docs/architecture.md) · [writeup](docs/writeup.md) · [ATT&CK mapping](detections/attack_mapping.md)

Developer shortcuts are in the [Makefile](Makefile) (`make help`); report security issues via [SECURITY.md](SECURITY.md).

## Repository layout

| Path | What's there |
|---|---|
| [honeypot/](honeypot/) | Cowrie Docker setup, hardened config, Azure VM deploy, attack simulator |
| [ingestion/](ingestion/) | Cowrie JSON parser and the log shipper (Logs Ingestion API, checkpointed) |
| [siem/](siem/) | Table schema, DCE/DCR template, `deploy.ps1`, workbook, playbook notes, sample data |
| [detections/](detections/) | 15 scheduled KQL rules with Sigma equivalents, 8 hunting queries (incl. honeypot IOCs in production logs), Python mirror of the rules, ATT&CK mapping and Navigator layer |
| [triage/](triage/) | Enrichment (activity, assets, intel, captured-payload analysis), campaign correlation, multi-provider LLM triage agent (Claude / Gemini), daily budget cap, SQLite store, Sentinel write-back, Teams/Slack escalation alerts, analyst feedback loop, IOC export, HTML report, local live dashboard |
| [evaluation/](evaluation/) | Labelled alerts built from simulator ground truth, a prompt-injection test set, and scoring against a rule-only baseline |
| [tests/](tests/) | 120 tests: parser, schema consistency, rules, Sigma/KQL sync, shipper, enrichment, payloads, IOCs, correlation, agent, budget, store, write-back, notifications, feedback, report, metrics, batch API, health checks, optimized-path equivalence, dashboard privacy and export |
| [.github/workflows/ci.yml](.github/workflows/ci.yml) | Ruff, tests, Navigator-layer freshness, an offline pipeline run, PowerShell parsing and template validation on every push |

## Quick start (offline, no Azure needed)

```bash
python -m venv .venv && .venv/Scripts/activate      # source .venv/bin/activate on Linux/macOS
pip install -r requirements.txt
cp .env.example .env                               # add the API key for your selected triage provider

python -m pytest -q                                          # tests
python -m honeypot.simulate_attacks                          # synthetic Cowrie log + ground truth
python -m detections.local_rules data/raw/cowrie_simulated.json -o data/processed/alerts.jsonl
python -m triage.triage_agent --events data/raw/cowrie_simulated.json --limit 1 --dry-run   # inspect a request
python -m triage.triage_agent --events data/raw/cowrie_simulated.json                       # 74 alerts in 22 cases
python -m triage.live_dashboard --log-file data/raw/cowrie_simulated.json                   # preview local dashboard offline
python -m triage.report                                      # analyst queue -> data/processed/triage_report.html
python -m triage.iocs --events data/raw/cowrie_simulated.json   # IOCs -> CSV + STIX 2.1
python -m evaluation.evaluate                                # LLM vs baseline -> evaluation/results/report.md
python -m evaluation.evaluate --mode alert                   # same, one request per alert, to compare cost
python -m evaluation.evaluate --batch                        # same, via the Message Batches API at half price
python -m evaluation.bench --scale 20                        # offline throughput of detect/enrich/correlate/IOCs
python -m evaluation.evaluate --dataset evaluation/adversarial_alerts.csv --mode alert   # prompt-injection resistance
python -m triage.payloads <cowrie downloads dir>             # static analysis of captured payloads
python -m detections.navigator                               # ATT&CK Navigator coverage layer
```

### Run the real sensor locally

```powershell
$env:HONEYPOT_BIND_IP = "127.0.0.1"
$env:HONEYPOT_PORT = "2222"
$env:HONEYPOT_TELNET_PORT = "2323"
$env:SHIPPER_DRY_RUN = "1"
docker compose -f honeypot/docker-compose.yml up -d --build
python -m triage.live_dashboard                             # UI: http://127.0.0.1:18765
# In a second terminal:
python -m honeypot.smoke_test --port 2222 --safe-only      # localhost-only activity
docker compose -f honeypot/docker-compose.yml down
```

![Local live dashboard demo with source IPs and credentials redacted](docs/live-dashboard-demo.png)

The local dashboard can search detections and events, filter by severity, ATT&CK tactic, or event type, pause/resume live updates, and download a sanitized JSON snapshot (or replay a local Cowrie JSON log offline with `--log-file`). It reads the local Cowrie log only; it does not connect to a cloud API or AI service.

## Full deployment (Azure)

```powershell
az login
./siem/infra/deploy.ps1                 # workspace + Sentinel + table + DCR + rules + workbook; prints .env values
./honeypot/deploy-vm.ps1                # honeypot VM; prints the copy/start commands and its identity
./siem/infra/deploy.ps1 -ShipperPrincipalId <vm identity> -TriagePrincipalId <vm identity>   # ship logs + run triage
```

Then run triage continuously against Sentinel. It skips alerts it already triaged, and starts in shadow mode, which only adds a comment to each incident:

```bash
python -m triage.triage_agent --sentinel --lookback 1h --watch 10m --writeback comment \
    --notify-webhook "$TEAMS_OR_SLACK_WEBHOOK"          # escalated cases to chat, once per case, IOCs defanged
python -m triage.iocs --events <exported log> --triage-results data/processed/triage_results.jsonl --upload-watchlist
```

Move to `--writeback update` (severity + tags), then `close` (auto-close benign), once the evaluation and a shadow-mode period support it.

Or run triage next to the sensor, with a daily spend cap and captured-payload analysis built in:

```bash
docker compose -f honeypot/docker-compose.yml --profile triage up -d --build
```

### Closing the loop with analysts

```bash
python -m triage.feedback pull-sentinel --since 7d     # analyst closures of AI-triaged incidents
python -m triage.feedback stats                        # agent vs analyst agreement, missed hostiles
python -m triage.feedback rules                        # detections analysts keep closing as benign
python -m triage.feedback export --out evaluation/feedback_labels.csv
python -m evaluation.evaluate --dataset evaluation/feedback_labels.csv   # score on real decisions
```

See [honeypot/README.md](honeypot/README.md) for operating the sensor safely, and [siem/README.md](siem/README.md) for what each deployment step creates.

## Configuration

All settings live in `.env` ([.env.example](.env.example)). The triage provider defaults to Anthropic (`claude-opus-5-5`, effort `medium`, `TRIAGE_FALLBACKS=default`); Google Gemini is also supported via `TRIAGE_PROVIDER=gemini`, `GEMINI_API_KEY`, and `TRIAGE_MODEL` (for example `gemini-2.5-pro`), or on the CLI with `--provider gemini --model gemini-2.5-pro`. `--batch` is currently Anthropic-only. In Docker, all three services have health checks: Cowrie on both listeners, and the shipper and triage job through heartbeat files that only count *successful* passes (`python -m ingestion.health`). `TRIAGE_DAILY_BUDGET_USD` caps estimated API spend per UTC day across both providers. Once it's reached, alerts wait for the next day and show up as needing manual review. Threat-intel lookups (AbuseIPDB, GreyNoise, and MalwareBazaar/VirusTotal for payload hashes) run only when their keys are set.

## Requirements

Python 3.11+. For deployment: Azure CLI 2.50+ and PowerShell 5.1+ or 7. For the sensor: Docker with Compose v2.
