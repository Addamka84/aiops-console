# REST API reference

All endpoints are under `/api/v1` and take `Authorization: Bearer <token>`. Interactive docs: `http://<host>:8095/docs`.
With single sign-on (README) a request without a token is authenticated by the proxy's signed JWT in `SSO_HEADER`; the role comes from
`SSO_ADMIN` / `SSO_OPERATOR` / `SSO_READ`, and write requests (not GET/HEAD) also need `X-Aiops-UI: 1` (CSRF guard). A token, when sent, wins.

## Roles
Three roles, each with the rights of the ones below it:

| Role | Token | Rights |
|---|---|---|
| read | `CONSOLE_READ_TOKEN` | read, dry runs, create proposals |
| operator | `CONSOLE_OPERATOR_TOKEN` (optional) | incident state / notes / feedback, replays, maintenance windows, dismissing findings, a manual digest |
| admin | `CONSOLE_ADMIN_TOKEN` | everything, including config writes, approvals, rule sync, the supervisor and the audit log |

Endpoints marked (operator) accept an operator or admin token. A fourth, optional token, `CONSOLE_METRICS_TOKEN`, has no role:
it opens only `GET /metrics` (for a scraper), so the scraper's credential cannot read the API or file proposals.
`GET /api/v1/health` is open (`{"ok": true, "version": "..."}`) for external monitors.

## Endpoints
| | |
|---|---|
| `GET /status` (read) | endpoints, queue, last digest/incident, effective settings, next digest time |
| `GET /config/{known\|settings}` (read) | current document (`settings` also returns `effective` values and the `spec`) |
| `PUT /config/{key}` (admin) | `{"content": {...}, "comment": "..."}`: validate, store a new revision, apply immediately |
| `GET /config/{key}/revisions[/{id}]` (read), `POST /config/{key}/rollback/{id}` (admin) | history and rollback |
| `POST /config/{key}/diff`, `GET /config/{key}/revisions/{id}/diff` (read) | diff previews |
| `POST /test/known` (read) | dry run of `{"patch": {...}}` or `{"content": {...}}` against the last `hours` (1-168) of logs. Longer windows are read in pieces of at most 24 h, one after the other, and only one window is read at a time, so that alert rules keep getting their turn in the log store |
| `POST /proposals` (read) | propose a change: `{"key":"known","comment":"...","patch":{"add_noise":["regex"]}}` |
| `GET /proposals[/{id}]` (read), `POST /proposals/{id}/approve?force=` / `reject` (admin) | review (with diff). A proposal made on an older revision of the document is **merged** onto the current one when approved (`merge`: `clean`, the diff shows the merged result); real conflicts (`merge`: `conflict`, `conflicts` lists the paths) need `force` (the proposal then overwrites) |
| `GET /stats/volume?hours=24&by=pipeline` (read) | log message counts per time bucket for a stacked chart; `hours` 6/24/72/168, `by` `pipeline`/`host` (60 s cache) |
| `GET /stats/runs?kind=digest&limit=14` (read) | recent checks with their "what was reviewed" statistics (from the `pipeline:ai` events in VictoriaLogs) |
| `GET /novelty?status=open&limit=100` (read) | new-pattern / rate-spike findings plus the detector state (baseline size, last scan, errors); `status` `open`/`dismissed`/`all` |
| `POST /novelty/{id}/dismiss`, `POST /novelty/dismiss-all` (operator) | mark findings as reviewed |
| `GET/PUT /config/topology` (read/admin), `POST /proposals` with `"key":"topology"` and `content` | the topology document `{"assets": [...]}` (validated: unique ids/names/aliases/IPs, references must exist); versioned like the other documents |
| `POST /test/topology` (read) | `{"text": "...", "content": {...}?}`: the devices found in the text and the topology section the model would get (uses unsaved `content` if given) |
| `GET /topology/coverage?hours=168` (read) | hosts/containers seen in the logs but not in the topology (`unknown`) and topology hosts/containers not seen in the logs (`silent`); 2 min cache |
| `GET /incidents?hours=168&state=unresolved\|all\|open\|acknowledged\|resolved` (read) | AI-triaged incidents (from VictoriaLogs) with the console-side state, owner and latest feedback; `occurrences` / `last_occurrence` (recurring alerts folded into the incident, `RECUR_MODE`) and `recurs_of` (an earlier, resolved incident of the same alert) |
| `POST /proposals/{id}/revert` (admin) | undo an approved proposal: takes back only its own change, later changes stay (`{"status": "reverted", "rev": 12}`; `rev` is `null` if the change was no longer in effect). `409` with the paths if something changed the same item since |
| `GET /runs/{id}/llm-call` (operator) | the exact system and user prompt and the raw model answer (before the guards) of a digest or incident run; kept for `PROMPT_KEEP_DAYS` days, `404` if not stored |
| `GET /incidents/{id}` (read) | one incident: grouped alerts, issues, guard notes, timeline (state changes, notes, feedback, recurrences, alerts that joined a common restart: `OUTAGE_MODE`) |
| `POST /incidents/{id}/state` (operator) | `{"state": "open\|acknowledged\|resolved", "owner"?}` |
| `POST /incidents/{id}/notes` (operator) | `{"text": "..."}` (secrets are redacted) |
| `POST /incidents/{id}/feedback` (operator) | `{"root_cause": "correct\|wrong\|unsure\|n/a", "severity": "right\|too_high\|too_low", "grouping": "right\|should_split\|should_merge\|n/a", "comment"?}`; the latest one counts |
| `GET /incidents/quality?days=30` (read) | triage quality from the feedback: root cause correct, severity right, grouping right (rated / good / rate); `root_cause_by_basis`: root cause correct per cause label (`log`, `symptom`, `inferred`, `unknown`, `none` = no label) of the incident's first issue |
| `GET /maintenance` (read) | maintenance windows with state (active / upcoming / ended) and the devices each one actually covers |
| `POST /maintenance` (operator) | `{"targets": ["device"], "hours": 2, "start"?: "...Z", "include_dependents": true, "note"?}`: start a window (default: now). A read token proposes the `maintenance` document via `POST /proposals` |
| `POST /maintenance/{id}/end` (operator) | end an active window now, or cancel an upcoming one |
| `GET /replays/sources` (read) | stored digests and incidents of the last days that can be replayed |
| `POST /replays` (operator) | `{"source": "incident-...Z", "model"?: "name"}`: run a stored digest or incident again on the same window (today's noise list, topology and guards; the given or the current model). Runs in the background, one at a time; nothing is written or notified |
| `GET /replays`, `GET /replays/{id}` (read) | replay runs; one run with the original and the replayed output side by side |
| `POST /explain` (read) | `{"host", "ident", "message", "source": "syslog\|journald\|docker", "level"?, "hours": 24, "content": {...}?}`: why a log line is or is not in the model input, step by step (level filter, noise rule, snooze, known issue, volume cap in the live window); `hours: 0` checks the rules only |
| `GET /snoozes` (read) | temporary mutes with `active` and `remaining_s` |
| `POST /snoozes` (admin) | `{"regex": "...", "hours": 24, "note": "..."}`: mute now (1 h to 90 days). A read token proposes it instead: `{"key":"known","comment":"...","patch":{"add_snoozes":[{"regex":"...","hours":24}]}}` |
| `DELETE /snoozes/{id}` (admin) | un-mute / remove an expired entry |
| `GET /rules/preview` (read), `POST /rules/preview` (read) | the vmalert rule file rendered from the saved (or a posted unsaved) `rules` document, or the validation errors |
| `GET /rules/sync` (read), `POST /rules/sync` (admin) | state of the release to vmalert (last attempt, released revision, the live vmalert view of the managed groups); re-apply now (409 when sync is off) |
| `GET /config/detectors` (read) | read-only: the old detector engine was removed, its revisions stay readable; a save or proposal is refused |
| `POST /jobs/digest` (operator) / `POST /jobs/notify-test` (admin) | run a digest now / send a test notification |
| `POST /jobs/failed/{id}/retry` / `DELETE /jobs/failed/{id}` (admin) | queue a failed job again (error count and TTL restart) / drop it; the ids are in `/status` → `failed` |
| `GET /supervisor` (read), `GET /supervisor/runs?limit=20` (read), `POST /supervisor/run` (admin) | Auto AI Supervisor: state (mode, model, token budget, next run; never the key), run reports, run now (409 when off). See [supervisor.md](supervisor.md) |
| `GET /audit` (admin) | who changed what |
| `GET /audit/verify?days=7` (admin) | checks the audit hash chain, and that the hourly chain anchors written to VictoriaLogs are still in the local audit (a missing anchor means rows were removed or rewritten) |
| `GET /whoami` (read) | role, actor and `auth` (`token` or `sso`; with SSO also `logout_url` when set) |
| `GET /metrics` (metrics or read token) | Prometheus text format (outside `/api/v1`) |

## `known` patch keys
`add_noise`, `remove_noise`, `add_known_issues`, `remove_known_issue_ids`, `set_context`,
`add_snoozes` (`regex` + exactly one of `hours` / `until`, optional `note`), `remove_snooze_ids`, `prune_expired_snoozes`.

Settings are validated (types, ranges); `GET /config/settings` lists them. Not editable over the API: `VL_URL`, `VMALERT_URL`, `RULES_DIR`, `HA_WEBHOOK_URL`, `PUSHOVER_*`, tokens. `GET /status` lists the configured notification channels in `notify_channels` (names only).

## Example
```bash
# propose silencing a noisy container, check the effect first
curl -s -H "Authorization: Bearer $READ" -H 'Content-Type: application/json' \
  -d '{"hours":24,"patch":{"add_noise":["\\| mycontainer \\|"]}}' http://host:8095/api/v1/test/known
curl -s -H "Authorization: Bearer $READ" -H 'Content-Type: application/json' -H 'X-Actor: assistant' \
  -d '{"key":"known","comment":"silence mycontainer","patch":{"add_noise":["\\| mycontainer \\|"]}}' http://host:8095/api/v1/proposals
```
