# Auto AI Supervisor

A periodic, **read-only** review of the service state (alerts, incidents, new-pattern findings, proposals) by a *separate* model, so a larger
model can supervise while a small one triages. Off by default.

## Settings
- Endpoint: `SUPERVISOR_URL`, `SUPERVISOR_MODEL`; the key only in the environment variable `SUPERVISOR_KEY`.
- `SUPERVISOR_API`: `openai` (OpenAI-compatible), `ollama` (native `/api/chat`, see below) or `mock` (a deterministic report for tests and demos).
- `SUPERVISOR_MODE`: `off` (no model call), `report` (a report per run, Supervisor tab; never changes configuration) or `propose`
  (validated suggestions are filed as proposals; an admin approves each one).
- `SUPERVISOR_MAX_TOKENS_PER_DAY`: daily token budget; beyond it a rule-based report is written without calling the model.

## Guards
Secrets are redacted from the model input and output; the output is schema-checked and every unknown key is dropped; references the model returns
must exist in the input. It runs in its own thread, so a slow or dead model endpoint never delays triage. A run is `ok`, `partial` (a task failed),
`budget` or `error`.

## Tasks (`SUPERVISOR_TASKS`)
- `overview`: a state snapshot.
- `noise`: suggests a noise regex for open new-pattern findings. **Deterministic guards** reject a regex that is too short or broad, has nested
  quantifiers, matches generic error text, matches no referenced pattern, or matches any open finding that looks like an error, failure, SMART or OOM
  event. Rejected suggestions are listed with the reason.
- `incident_review`: reviews recent AI incidents for unsupported causes, ungrounded hosts and overconfident root causes.
- `coverage_gap`: see below.

Each task has its own prompt and input cap.

## Coverage gaps
The `coverage_gap` task looks for high-severity log lines of the last 24 h (journald PRIORITY 0-3, syslog severity emerg/alert/crit/err) that no alert covered in the
last 7 days (known noise is skipped; host and source values from logs are only used when they are safe identifiers). The model picks the groups that deserve an alert
and proposes a LogsQL **filter**; deterministic guards check it (filter-only syntax, it must keep the group's host and source, a 7-day backtest on VictoriaLogs: it
must match lines and would fire at most 14 times with a 24 h cooldown). Each accepted finding carries the backtest result and a **disabled `count` alert rule
draft** (60 min window, threshold 1, evaluated every 5 min). In `propose` mode the draft becomes a proposal on the `rules` key; the admin approves it, optionally
with "enable the new rule" in the same step. The **+ rule** button on a new-pattern finding builds the same kind of disabled draft without the model.

## Supervisor with Ollama
Use `SUPERVISOR_API=ollama` (native `/api/chat`): the OpenAI-compatible `/v1` endpoint cannot set the context window, and Ollama silently uses the
model's default (often 4096 tokens), which truncates the input and leaves no room for the output. The native API sends `SUPERVISOR_NUM_CTX` (use 16384 or more) and
`SUPERVISOR_REASONING` as `think` (`low` for gpt-oss). Check the loaded context with `GET /api/ps` (`context_length`).
