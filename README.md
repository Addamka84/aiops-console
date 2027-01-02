# aiops-console

A small service that turns logs and alerts into a **daily digest** and **incident triage** with a **local LLM**, and keeps the
deterministic parts (noise suppression, correlation, guards) in plain code. Built for a home lab, measured for larger volumes:
[VictoriaLogs](https://docs.victoriametrics.com/victorialogs/) for logs, vmalert + Alertmanager for alerts, Ollama (or any
OpenAI-compatible server) for the model, Pushover or a Home Assistant webhook for notifications.

```
VictoriaLogs ──► pre-filter (noise / known issues) ──► LLM (JSON schema) ──► guards ──► VictoriaLogs (pipeline:ai)
                       ▲                                                          └──► notification (HA webhook)
        config store (SQLite, versioned) ◄── REST API / web UI
```

## Features
- **Daily digest and incident triage**: a local model summarises the kept log lines; every incident carries the real log lines behind the alert.
- **Noise rules, snoozes and known issues** applied in code before the model, with a dry run against the live logs and a never-suppress list (`must_keep`).
- **Correlation**: related alerts become one incident with a root-cause hypothesis computed from an editable topology (devices and dependencies).
- **Guards on the model output**: hosts and causes must be grounded in the input; severity is capped by the evidence.
- **New-pattern and rate-spike detection** (no LLM), with a one-click noise rule or alert-rule draft.
- **Alert rules edited in the UI**, backtested, and released to vmalert.
- **Incident workbench**: state, owner, notes, feedback and triage-quality ratios; change many incidents at once (select, filter by host); trend chart per severity and host; incident path tree from the topology; MTTA/MTTR, noise and proposal trends; **host metrics** of the alerted hosts (node_exporter via VictoriaMetrics, optional) in the analysis; **replay** a stored incident with today's rules or another model, with or without host metrics.
- **Maintenance windows** and **flapping** handling.
- **Change control**: versioned config with rollback, proposals with diff and admin approval, three roles, hash-chained audit log.
- **Auto AI Supervisor** (optional): a separate model reviews the state and files proposals; it never changes anything itself.
- **Observability**: Prometheus metrics, heartbeat events, structured JSON log.
- **evalkit**: measure noise reduction, safety, correlation and throughput on synthetic or exported data, and incident-analysis quality on fixed cases.

Changes per version: [CHANGELOG.md](CHANGELOG.md) (also the GitHub Release notes).

## Screenshots
From the [demo environment](demo/README.md): synthetic events, the deterministic demo model, no real data.

**Status:** LLM endpoints, new-pattern findings, what the last check reviewed, log volume, and the last incident. Here a hypervisor failure (`esx-02`) turned 8 alerts into one correlated incident with a root-cause hypothesis.

![Status page](docs/screenshots/status.png)

| | |
|---|---|
| **Proposals:** a Supervisor suggestion with its diff, waiting for an admin to approve it. ![Proposals](docs/screenshots/proposals.png) | **Supervisor:** a periodic review that files findings and proposals; it never changes anything itself. ![Supervisor](docs/screenshots/supervisor.png) |
| **Topology:** devices and dependencies; the model may only claim a cause along these. ![Topology](docs/screenshots/topology.png) | **Noise & known issues:** regex rules that run before the model sees the logs. ![Noise and known issues](docs/screenshots/known.png) |

## Design principles
- **LLMs are poor at suppression, so it is done in code.** Regexes remove known noise before the model sees the logs; acknowledged problems are dropped from its output. An alert whose lines are all noise is skipped without a model call.
- **The model gets facts, not tools.** The code selects the relevant devices and dependencies and passes them as text; a cause may be claimed only along a dependency path in the input.
- **Every model claim is checked.** Hosts not in the input are removed, a quoted cause must be in the log evidence of an affected or related device and is labelled (this does not prove the cause), severity is capped by the evidence and the alert rule.
- **Config is data, not code.** Noise rules, known issues, topology, alert rules and settings live in a versioned store, take effect immediately and can be rolled back. Secrets stay in environment variables.
- **Show what was reviewed.** Every run records how many lines it saw, how many each filter removed and what reached the model.
- **The model endpoint may be off** (e.g. a gaming PC): short probes, per-endpoint back-off, a queue with TTLs.

## Try it: demo
```bash
cd demo && docker compose up -d
```
VictoriaLogs, the console and a deterministic stand-in model with three days of synthetic history; see [demo/README.md](demo/README.md)
for alert storms, new patterns and a real model.

## Install
See [`docker-compose.example.yml`](docker-compose.example.yml) (image `ghcr.io/addamka84/aiops-console:<tag>`).

| Variable | |
|---|---|
| `VL_URL` | VictoriaLogs, e.g. `http://victorialogs:9428` (required) |
| `OLLAMA_URLS`, `MODEL` | model endpoints (comma-separated, failover) and model name (required). `LLM_API=openai` for an OpenAI-compatible server (vLLM, NIM, llama.cpp), key in `LLM_API_KEY` |
| `CONSOLE_ADMIN_TOKEN` | full access (required; at least 32 random characters) |
| `CONSOLE_READ_TOKEN`, `CONSOLE_OPERATOR_TOKEN`, `CONSOLE_METRICS_TOKEN` | optional: read + proposals, day-to-day operations, `/metrics` only |
| `PUSHOVER_USER_KEY`, `PUSHOVER_TOKEN` | optional Pushover keys for notifications (both are needed); no message bypasses the quiet hours |
| `NOTIFY_TZ` | time zone of the times in the Pushover messages, for example `Europe/Budapest`; default `UTC` |
| `HA_WEBHOOK_URL` | optional Home Assistant webhook for notifications; the fallback when Pushover is set and fails |
| `SSO_*` | optional single sign-on behind an authenticating proxy, see below |

### Single sign-on (optional)
Behind an authenticating proxy (Cloudflare Access, oauth2-proxy, Authentik, a corporate gateway) the UI needs no token: the console
verifies the proxy's signed JWT itself (signature from the issuer's JWKS, `iss`, `aud`, `exp`; RS256 or ES256 only) and never trusts a
plain user header. Tokens keep working next to it (API, automation, metrics). Off unless `SSO_HEADER` is set.

| Variable | Cloudflare Access example |
|---|---|
| `SSO_HEADER` | `Cf-Access-Jwt-Assertion` |
| `SSO_JWKS_URL` (https) | `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` |
| `SSO_ISSUER` | `https://<team>.cloudflareaccess.com` |
| `SSO_AUDIENCE` | the application's AUD tag (comma-separated if several) |
| `SSO_ADMIN`, `SSO_OPERATOR`, `SSO_READ` | e-mail addresses and/or `group:<name>` (the `groups` claim, where the proxy passes it), comma-separated |
| `SSO_LOGOUT_URL` | `/cdn-cgi/access/logout` |

A signed-in user without a role gets 403. SSO write requests must carry `X-Aiops-UI: 1` (the UI sends it): the proxy attaches its
assertion to every request, so this header is the CSRF guard. The audit log names SSO users as `sso:<e-mail>`. A missing or invalid
setting turns SSO off with an error in the service log.

The first start seeds the config from `KNOWN_FILE` (if set and valid) or a generic default; after that the store in `/data` is the source of truth.
The container runs as a non-root user with a read-only root filesystem; `/data` is the only writable path. Other settings are edited in the UI
(Settings page, defaults shown).

Open `http://<host>:8095/` and sign in with a token (kept for the browser tab only):

| Page | What it does |
|---|---|
| Status | LLM endpoints, queue, next digest; new patterns and rate spikes; what the last check reviewed; log volume; last digest / incident |
| Incidents | incident list and worksheet: state, owner, notes, feedback, quality ratios; the exact prompt and raw model answer (operator) |
| Noise & known issues | noise regexes, known issues, snoozes; **Run test** replays unsaved edits against the live logs |
| Topology | devices and dependencies; "what the model would get" for any text; coverage against the logs |
| Alert rules | vmalert rules with backtest, preview and sync state |
| Severity & ingest | severity scale and field mapping per tool; the never-suppress list |
| Maintenance | maintenance windows (optionally with dependent devices) |
| Settings | all editable settings with their defaults |
| Supervisor, Replay & compare, Proposals | supervisor reports; replay a stored incident or digest; proposals with diff, approval and undo |
| History | revisions with diff and rollback; audit log |

The UI is static files (no build step, no external resources, strict CSP). API: [docs/api.md](docs/api.md) and `http://<host>:8095/docs`.
Supervisor: [docs/supervisor.md](docs/supervisor.md).

## Measure: evalkit
Offline measurement on synthetic or exported events, run from the repository root (`incidents` needs the console's requirements).

```bash
python -m evalkit synth   --out data --days 3                                    # synthetic events, topology, ground truth
python -m evalkit report  --data data --known evalkit/examples/known.good.json --html report.html
python -m evalkit compare --data data --base evalkit/examples/known.good.json --candidate evalkit/examples/known.broad.json
python -m evalkit bench   --data data --known evalkit/examples/known.good.json   # classification and correlator throughput
python -m evalkit noise-model --data data --known evalkit/examples/known.good.json
python -m evalkit import  --source dynatrace --input export.jsonl --out data/events.jsonl [--adapter ingest.json]
python -m evalkit incidents                                                      # incident cases, canned model answers (the CI gate)
python -m evalkit incidents --model qwen3.5:9b --url http://ollama:11434 --runs 3 [--baseline last.json] [--json now.json]
```
- `report`: noise reduction, end-to-end alert-to-incident compression, grouping and root-cause accuracy against the ground truth, and two **safety gates**:
  no `must_keep` event suppressed, every real incident surfaced. `--html` writes a one-page report ([sample](evalkit/examples/sample-report.html)).
- `compare`: the change gate for a new rule set: which events it would newly suppress, and which rule is responsible.
- `import`: a tool's JSONL export to the common schema, with severity normalised (field paths and severity maps in an `ingest` adapter file).
- `incidents`: fixed incident cases ([`evalkit/incidents/`](evalkit/incidents)) run through the live pipeline, with only the log store and the model
  call replaced. Each case freezes the log lines and the alert and states what a correct result looks like: severity range, hosts that must or must not
  appear, skip without a model call, side issues, cause label, what the model input must contain. The canned answers carry typical model mistakes, so
  the run checks that input assembly and every guard still work. With a real model it scores the raw answer and the result after the guards
  (a case passes in more than half of `--runs`); `--baseline` lists the cases that got worse. A real-model run only reports (exit 0): answers vary.
  Checks that only fit the canned answer ("this guard must step in") go to `canned_expect`; `--known` / `--topology` run the cases with another config.
- Exit code `0` = the gates passed, `2` = a safety gate failed (usable in CI).
- CI runs `python tools/eval_gate.py` on every push: the good rule set must pass, a deliberately broad one must be caught; every incident case must pass
  after the guards, and must fail on the canned answers alone.

Synthetic data shows the mechanics; the reduction numbers are not a promise for real alerts.

## Develop and release
```bash
pip install -r requirements-dev.txt
python -m unittest discover -s tests
ruff check --select E9,F src tests evalkit demo tools && mypy && python tools/eval_gate.py
```
Pushing a tag `vX.Y.Z` runs the tests, quality checks (including the evalkit gate) and an image smoke test (read-only container, health, version, non-root, Trivy), then publishes
`ghcr.io/<owner>/aiops-console:vX.Y.Z` and a GitHub Release from the changelog. A pre-release tag never moves `latest`.
