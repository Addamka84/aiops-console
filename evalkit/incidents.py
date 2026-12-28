"""Incident model-quality gate (P2/10): fixed incident cases with expectations, run through the LIVE pipeline (jobs._run_job, replay mode).

Each case freezes what the console would read from the log store (the prefilter.collect sections and the log lines behind the alert, BEFORE the
noise rules) plus the job (alert text, labels, detector, correlation). The runner replaces only two seams:
  - the log store (prefilter.collect and vlogs.vl_query) -> the frozen lines;
  - the model call (llm.ollama_chat) -> a canned answer per case (CI) or a real endpoint (lab).
Everything else (input assembly, redaction, known-issue filter, grounding, cause check, every severity/stale/resolved/burst/monitor/focus
guard) is the code that runs in production, so the gate measures what is shipped.

Case file (one JSON object per file, in a case directory; `_set.json` in the same directory gives shared `known`, `topology`, `rules`):
  id, desc, synthetic (bool)
  job       {kind: incident|digest, window_from, window_to, key, alert_text, alert_labels, items, detector, correlation}
  raw       {a: syslog rows, b: journald rows, c: alert/Kuma events, d: docker rows, e: boots}  (the prefilter.collect shape)
  evidence  [{host, ident, msg, hits, prio}]   log lines behind the alert, before noise rules (journald / rule / detector queries)
  known / topology / rules   optional, override the set's
  bypass_noise   optional: ignore the noise rules and snoozes (measure the model on a line the live noise list would hide)
  canned    the model's JSON answer for the canned run (usually a typical real-model mistake the guards must fix)
  canned_expect  extra expectations for the canned run only (e.g. guard_must: "this guard must step in"); a real model that answers
            well needs no correction, so these do not apply to it
  expect    skipped (must skip), skip_ok (a skip is also fine), min, max, hosts, no_hosts, must, forbid, issues_max, side_min, cause_basis_in, input_must, input_forbid, guard_must

Verdicts: "final" judges the result after every guard; "raw" judges the parsed model answer alone (severity, hosts, text, issue count), to show
what the guards add. A real model is not deterministic: with --runs N a case passes when it passes in more than half of the runs.
"""
import contextlib
import copy
import io
import json
import os
import re
import time
from typing import Any

import core
import jobs
import knownrules
import llm
import prefilter
import topology
import vlogs
from guards import SEVERITIES

CANNED = "canned"
EXPECT_KEYS = {"skipped", "skip_ok", "min", "max", "hosts", "no_hosts", "must", "forbid", "issues_max", "side_min", "cause_basis_in",
               "input_must", "input_forbid", "guard_must"}
CASE_KEYS = {"id", "desc", "synthetic", "job", "raw", "evidence", "known", "topology", "rules", "canned", "expect", "canned_expect", "_comment",
             "bypass_noise"}
RAW_SECTIONS = ("a", "b", "c", "d", "e")


class CaseError(ValueError):
    """A malformed case file (the message names the file and the field)."""


# ------------------------------------------------------------------ loading
def load_cases(path: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Cases from a directory (every *.json except _set.json, sorted by name) or one file. -> (cases, set defaults)."""
    if os.path.isdir(path):
        files = sorted(f for f in os.listdir(path) if f.endswith(".json") and f != "_set.json")
        base = path
    else:
        files, base = [os.path.basename(path)], os.path.dirname(path)
    defaults: dict[str, Any] = {}
    set_file = os.path.join(base, "_set.json")
    if os.path.exists(set_file):
        with open(set_file, encoding="utf-8") as f:
            defaults = json.load(f)
    cases = []
    for name in files:
        with open(os.path.join(base, name), encoding="utf-8") as f:
            case = json.load(f)
        check_case(case, name)
        cases.append(case)
    ids = [c["id"] for c in cases]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        raise CaseError(f"duplicate case id(s): {', '.join(dup)}")
    return cases, defaults


def check_case(case: Any, name: str = "?") -> None:
    """Structure check, so that a typo in an expectation fails loudly instead of silently passing."""
    if not isinstance(case, dict):
        raise CaseError(f"{name}: not a JSON object")
    for k in ("id", "job", "expect"):
        if k not in case:
            raise CaseError(f"{name}: missing '{k}'")
    unknown = set(case) - CASE_KEYS
    if unknown:
        raise CaseError(f"{name}: unknown key(s) {sorted(unknown)}")
    job = case["job"]
    for k in ("kind", "window_from", "window_to"):
        if k not in job:
            raise CaseError(f"{name}: job.{k} missing")
    if job["kind"] not in ("incident", "digest"):
        raise CaseError(f"{name}: job.kind must be incident or digest")
    for part in ("expect", "canned_expect"):
        bad = set(case.get(part) or {}) - EXPECT_KEYS
        if bad:
            raise CaseError(f"{name}: unknown {part} key(s) {sorted(bad)}")
    exp = {**case["expect"], **(case.get("canned_expect") or {})}
    for k in ("min", "max"):
        if k in exp and exp[k] not in SEVERITIES:
            raise CaseError(f"{name}: expect.{k} must be one of {SEVERITIES}")
    for k in ("must", "forbid"):
        if k in exp:
            re.compile(exp[k])
    for k in ("input_must", "input_forbid", "guard_must"):
        for rx in exp.get(k, []):
            re.compile(rx)
    if not set(case.get("raw") or {}) <= set(RAW_SECTIONS):
        raise CaseError(f"{name}: raw sections must be among {RAW_SECTIONS}")


# ------------------------------------------------------------------ the two replaced seams
def _evidence_rows(case: dict[str, Any], q: str) -> list[dict[str, Any]]:
    """The fake log store for the evidence queries: journald (host + identifier) or a rule/detector filter (all evidence rows)."""
    rows = case.get("evidence") or []
    m_h = re.search(r'_HOSTNAME:"([^"]*)"', q)
    m_i = re.search(r'SYSLOG_IDENTIFIER:"([^"]*)"', q)
    if m_h and m_i:
        return [{"_msg": r["msg"], "hits": r.get("hits", 1), "prio": r.get("prio", 3)} for r in rows
                if r.get("host") == m_h.group(1) and r.get("ident") == m_i.group(1)]
    return [{"host": r.get("host", ""), "appname": r.get("ident", ""), "_msg": r["msg"], "hits": r.get("hits", 1)} for r in rows]


class _CannedPool:
    """Endpoint pool stand-in for the canned run (always one endpoint, never down)."""

    def pick(self) -> dict[str, Any]:
        return {"url": CANNED}

    def mark_down(self, ep: dict[str, Any], reason: Any) -> None:
        pass

    def answered(self, ep: dict[str, Any]) -> None:
        pass

    def no_answer(self, ep: dict[str, Any], reason: Any) -> None:
        pass


@contextlib.contextmanager
def _patched(case: dict[str, Any], defaults: dict[str, Any], model: str, captured: dict[str, Any]):
    """Frozen log store, model capture and the case's known/topology/rules; everything restored afterwards."""
    saved = (prefilter.collect, vlogs.vl_query, llm.ollama_chat, core.TOPOLOGY, core.RULES, core.DIGEST_EXTRAS, core.CFG.get("MODEL"))
    real_chat = llm.ollama_chat
    raw = {s: list((case.get("raw") or {}).get(s) or []) for s in RAW_SECTIONS}

    def fake_vl_query(q: str, *a: Any, **kw: Any) -> list[dict[str, Any]]:
        captured.setdefault("queries", []).append(q)
        return _evidence_rows(case, q)

    def chat(ep_url: str, system: str, user: str, model_name: str | None = None) -> Any:
        captured["system"], captured["user"] = system, user
        if model == CANNED:
            content = json.dumps(case.get("canned") or {"summary": "", "all_clear": True, "issues": []})
            resp: Any = {"message": {"content": content}, "prompt_eval_count": None, "eval_count": None}
        else:
            resp = real_chat(ep_url, system, user, model_name)
        captured["content"] = resp["message"]["content"]
        captured["tokens"] = resp.get("eval_count")
        return resp

    topo_doc = case.get("topology", defaults.get("topology"))
    try:
        prefilter.collect = lambda t_from, t_to: copy.deepcopy(raw)
        vlogs.vl_query = fake_vl_query
        llm.ollama_chat = chat
        core.TOPOLOGY = topology.Topology(topo_doc) if topo_doc else None
        core.RULES = dict(case.get("rules", defaults.get("rules")) or {})
        core.DIGEST_EXTRAS = None
        core.CFG["MODEL"] = model
        yield
    finally:
        (prefilter.collect, vlogs.vl_query, llm.ollama_chat, core.TOPOLOGY, core.RULES, core.DIGEST_EXTRAS, core.CFG["MODEL"]) = saved


# ------------------------------------------------------------------ judging
def _sev_index(sev: Any) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else -1


def _top(issues: list[dict[str, Any]]) -> str:
    top = max((_sev_index(i.get("severity")) for i in issues), default=-1)
    return SEVERITIES[top] if top >= 0 else "none"


def _issue_text(issues: list[dict[str, Any]]) -> str:
    return " ".join(f"{i.get('title', '')} {i.get('evidence', '')} {i.get('likely_cause', '')}" for i in issues)


def judge_issues(issues: list[dict[str, Any]], exp: dict[str, Any], summary: str = "") -> list[str]:
    """The checks that apply both to the raw model answer and to the final result. -> list of failures (empty = pass)."""
    fails = []
    top = max((_sev_index(i.get("severity")) for i in issues), default=-1)
    if "max" in exp and top > SEVERITIES.index(exp["max"]):
        fails.append(f"too severe ({SEVERITIES[top]} > {exp['max']})")
    if "min" in exp and top < SEVERITIES.index(exp["min"]):
        fails.append(f"too mild ({SEVERITIES[top] if top >= 0 else 'none'} < {exp['min']})")
    hosts = {str(h).lower() for i in issues for h in i.get("hosts") or []}
    miss = [h for h in exp.get("hosts", []) if h.lower() not in hosts]
    if miss:
        fails.append(f"missing host(s) {', '.join(miss)}")
    extra = [h for h in exp.get("no_hosts", []) if h.lower() in hosts]
    if extra:
        fails.append(f"forbidden host(s) {', '.join(extra)}")
    text = _issue_text(issues)
    if exp.get("must") and not re.search(exp["must"], text, re.I):
        fails.append(f"missing /{exp['must']}/")
    if exp.get("forbid") and re.search(exp["forbid"], f"{text} {summary}", re.I):
        fails.append(f"forbidden /{exp['forbid']}/")
    if "issues_max" in exp and len(issues) > exp["issues_max"]:
        fails.append(f"{len(issues)} issues > {exp['issues_max']}")
    return fails


def judge_final(res: dict[str, Any], exp: dict[str, Any], user: str) -> list[str]:
    """Every expectation on the result after the guards (skip, side issues, cause basis, model input, guard notes)."""
    if res.get("skipped"):
        return [] if exp.get("skipped") or exp.get("skip_ok") else [f"skipped without a model call ({res['skipped']})"]
    if exp.get("skipped"):
        return ["expected to be skipped without a model call, but the model was called"]
    issues = res.get("issues") or []
    fails = judge_issues(issues, exp, str(res.get("summary", "")))
    if "side_min" in exp and len(res.get("side_issues") or []) < exp["side_min"]:
        fails.append(f"{len(res.get('side_issues') or [])} side issue(s) < {exp['side_min']}")
    allowed = exp.get("cause_basis_in")
    if allowed:
        bad = sorted({str(i.get("cause_basis")) for i in issues} - set(allowed))
        if bad:
            fails.append(f"cause basis {', '.join(bad)} not in {allowed}")
    for rx in exp.get("input_must", []):
        if not re.search(rx, user):
            fails.append(f"model input lacks /{rx}/")
    for rx in exp.get("input_forbid", []):
        if re.search(rx, user):
            fails.append(f"model input contains /{rx}/")
    notes = " | ".join(res.get("guard_notes") or [])
    for rx in exp.get("guard_must", []):
        if not re.search(rx, notes):
            fails.append(f"no guard note /{rx}/")
    return fails


def judge_raw(res: dict[str, Any], exp: dict[str, Any], content: str | None) -> tuple[list[str], str]:
    """The parsed model answer alone (no guards). A skipped case is judged like the final one. -> (failures, top severity)."""
    if res.get("skipped") or content is None:
        return judge_final(res, exp, ""), "-"
    try:
        out = llm.parse_output(content)
    except (ValueError, KeyError) as e:
        return [f"unparsable model answer ({type(e).__name__})"], "-"
    return judge_issues(out["issues"], exp, str(out.get("summary", ""))), _top(out["issues"])


# ------------------------------------------------------------------ running
def run_case(case: dict[str, Any], defaults: dict[str, Any], model: str = CANNED, url: str | None = None) -> dict[str, Any]:
    """One run of one case through jobs._run_job(replay=True). -> {ok_final, ok_raw, fails_final, fails_raw, top_final, top_raw, secs, ...}"""
    captured: dict[str, Any] = {}
    known_doc = dict(case.get("known", defaults.get("known")) or {})
    if case.get("bypass_noise"):           # a modell minoseget meri egy olyan soron, amelyet az eles zajlista mar elnyelne
        known_doc.update(noise=[], snoozes=[])
    known = knownrules.Known(data=known_doc)
    pool: Any = _CannedPool() if model == CANNED else llm.EndpointPool([url or ""], model)
    job = dict(case["job"])
    t0 = time.monotonic()
    log_buf = io.StringIO()
    with _patched(case, defaults, model, captured), contextlib.redirect_stdout(log_buf):
        try:
            res = jobs.run_job(job, known, pool, model=None if model == CANNED else model, replay=True)
        except Exception as e:  # noqa: BLE001 - egy eset hibaja (ReplayError vagy a lanc kivetele) az eset eredmenye, nem allitja le a futast
            msg = str(e) if isinstance(e, jobs.ReplayError) else f"{type(e).__name__}: {e}"
            return {"id": case["id"], "error": msg, "ok_final": False, "ok_raw": False, "fails_final": [f"error: {msg}"],
                    "fails_raw": [f"error: {msg}"], "top_final": "-", "top_raw": "-", "secs": round(time.monotonic() - t0, 1)}
    user = captured.get("user", "")
    # canned_expect: csak a gepelt valaszra ervenyes (pl. "ez a vedelem lepjen kozbe"); egy valodi modell jo valaszanal nincs mit javitani
    exp = {**case["expect"], **(case.get("canned_expect") or {})} if model == CANNED else case["expect"]
    ff = judge_final(res, exp, user)
    fr, top_raw = judge_raw(res, exp, captured.get("content"))
    return {"id": case["id"], "ok_final": not ff, "ok_raw": not fr, "fails_final": ff, "fails_raw": fr,
            "top_final": "skip" if res.get("skipped") else _top(res.get("issues") or []), "top_raw": top_raw,
            "secs": res.get("secs", 0), "tokens": captured.get("tokens"), "guard_notes": res.get("guard_notes") or [],
            "input_chars": len(user)}


def run_all(cases: list[dict[str, Any]], defaults: dict[str, Any], model: str = CANNED, url: str | None = None,
            runs: int = 1) -> dict[str, Any]:
    """Every case `runs` times. A case passes when it passes in more than half of its runs. -> report dict (JSON-serialisable)."""
    out = []
    for case in cases:
        rs = [run_case(case, defaults, model, url) for _ in range(max(1, runs))]
        nf, nr = sum(r["ok_final"] for r in rs), sum(r["ok_raw"] for r in rs)
        worst = next((r for r in rs if not r["ok_final"]), rs[0])
        out.append({"id": case["id"], "synthetic": bool(case.get("synthetic")), "runs": len(rs),
                    "pass_final": nf, "pass_raw": nr, "ok_final": nf * 2 > len(rs), "ok_raw": nr * 2 > len(rs),
                    "top_final": worst["top_final"], "top_raw": worst["top_raw"], "fails_final": worst["fails_final"],
                    "fails_raw": next((r["fails_raw"] for r in rs if not r["ok_raw"]), []),
                    "error": next((r["error"] for r in rs if r.get("error")), None),
                    "secs": round(sum(r["secs"] or 0 for r in rs) / len(rs), 1),
                    "tokens": next((r["tokens"] for r in rs if r.get("tokens")), None)})
    n = len(out)
    return {"model": model, "runs": max(1, runs), "n": n,
            "score": {"final": sum(c["ok_final"] for c in out), "raw": sum(c["ok_raw"] for c in out)},
            "avg_secs": round(sum(c["secs"] for c in out) / n, 1) if n else 0.0, "cases": out}


def regressions(report: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    """Case ids that passed (final) in the baseline report and fail now."""
    before = {c["id"]: c["ok_final"] for c in baseline.get("cases", [])}
    return [c["id"] for c in report["cases"] if before.get(c["id"]) and not c["ok_final"]]


def format_report(report: dict[str, Any], regressed: list[str] | None = None) -> str:
    lines = [f"{'case':<28} {'R/S':<3} {'raw':<5} {'final':<6} {'severity raw -> final':<22} {'secs':>5}  notes"]
    for c in report["cases"]:
        runs = c["runs"]
        rk = ("ok" if c["ok_raw"] else "BAD") + (f" {c['pass_raw']}/{runs}" if runs > 1 else "")
        fk = ("ok" if c["ok_final"] else "BAD") + (f" {c['pass_final']}/{runs}" if runs > 1 else "")
        note = c["error"] or "; ".join(c["fails_final"]) or ("raw: " + "; ".join(c["fails_raw"]) if c["fails_raw"] else "")
        lines.append(f"{c['id']:<28} {'S' if c['synthetic'] else 'R':<3} {rk:<5} {fk:<6} {c['top_raw'] + ' -> ' + c['top_final']:<22} "
                     f"{c['secs']:>5}  {note}")
    s, n = report["score"], report["n"]
    lines.append(f"\nmodel {report['model']}, {report['runs']} run(s) per case: raw {s['raw']}/{n} | after guards {s['final']}/{n} | "
                 f"avg {report['avg_secs']} s")
    if regressed is not None:
        lines.append("regressions vs baseline: " + (", ".join(regressed) if regressed else "none"))
    return "\n".join(lines)
