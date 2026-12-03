"""A hatterszal munkasora (P2/9): valasztas, hibakezeles, hibas munkak listaja, pillanatkep a konzolnak.

A sor a hatterszal allapotaban (STATE_FILE, aiops.load_state/save_state) el: 'pending' (varakozo munkak) es 'failed' (a
JOB_MAX_ERRORS-szor kivetelt dobo munkak, az utolsok FAILED_KEEP darab). Csak a hatterszal modositja; a konzol a STATUS-bol
olvas pillanatkepet, es parancsot kuld (aiops.COMMANDS: job-retry / job-drop).

Munka-mezok (mind hozzaado, a regi allapotfajl betoltheto): id, created, attempts, errors, last_error, next_try (time.time;
0 = azonnal), started (az elso inditas ideje), stage ('written' = a VictoriaLogsba mar beirva, csak az ertesites van hatra),
notification (az ertesites tartalma a 'written' szakaszban).
"""
import time
import uuid
from typing import Any

import metrics
import vlogs
from core import CFG, iso, log, utcnow

FAILED_KEEP = 20          # ennyi hibas munka marad lathato (a legregebbi esik ki)
BACKOFF_BASE_S = 60       # kivetel utan: 1, 2, 4, 8 ... perc
BACKOFF_MAX_S = 1800
ERROR_MAX_CHARS = 300

State = dict[str, Any]


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def normalize(state: State) -> None:
    """Betolteskor: a regi (alpha.54 elotti) munkak id-t kapnak, a 'failed' lista letezik."""
    state.setdefault("failed", [])
    for j in state["pending"]:
        j.setdefault("id", new_id())
        j.setdefault("attempts", 0)
        j.setdefault("created", time.time())


def pick(state: State, now: float | None = None) -> dict[str, Any] | None:
    """A kovetkezo futtathato munka: eloszor a legregebbi esedekes incidens, utana a legregebbi esedekes digest.
    Esedekes: nincs kesleltetve (next_try <= most). A 'written' szakaszu munka (csak ertesites van hatra) mindig elsobbseget kap."""
    t = time.time() if now is None else now
    due = [j for j in state["pending"] if float(j.get("next_try") or 0) <= t]
    if not due:
        return None
    return min(due, key=lambda j: (j.get("stage") != "written", j.get("kind") != "incident", float(j.get("created") or 0)))


def remove(state: State, job: dict[str, Any]) -> None:
    state["pending"] = [j for j in state["pending"] if j is not job]


def mark_started(job: dict[str, Any], now: float | None = None) -> None:
    """Az elso inditaskor: a sorban toltott ido a metrikaba (aiops_job_wait_seconds)."""
    if job.get("started"):
        return
    t = time.time() if now is None else now
    job["started"] = t
    metrics.JOB_WAIT.observe(max(0.0, t - float(job.get("created") or t)), kind=job.get("kind") or "")


def on_error(state: State, job: dict[str, Any], exc: BaseException, now: float | None = None) -> bool:
    """Egy munka kivetelt dobott: hiba szamolasa, kesleltetett ujraproba; JOB_MAX_ERRORS utan a 'failed' listaba kerul.
    A sor tobbi munkaja kozben fut. -> True, ha a munka a 'failed' listaba kerult."""
    t = time.time() if now is None else now
    job["errors"] = int(job.get("errors") or 0) + 1
    job["last_error"] = f"{type(exc).__name__}: {exc}"[:ERROR_MAX_CHARS]
    key = job.get("key") or None
    if job["errors"] < max(1, int(CFG["JOB_MAX_ERRORS"])):
        delay = min(BACKOFF_MAX_S, BACKOFF_BASE_S * 2 ** (job["errors"] - 1))
        job["next_try"] = t + delay
        log(f"job failed ({job['errors']}/{CFG['JOB_MAX_ERRORS']}), retry in {delay} s: {job['kind']} {job.get('key', '')}: {job['last_error']}",
            key="job_error", event="job.error", level="error", kind=job["kind"], alert_key=key, errors=job["errors"], error=type(exc).__name__)
        return False
    remove(state, job)
    job["failed_at"] = t
    job.pop("next_try", None)
    state["failed"] = (state.get("failed") or [])[-(FAILED_KEEP - 1):] + [job]
    metrics.JOBS.inc(kind=job["kind"], outcome="failed")
    log(f"job moved to the failed list after {job['errors']} errors: {job['kind']} {job.get('key', '')}: {job['last_error']}",
        event="job.failed", level="warning", kind=job["kind"], alert_key=key, errors=job["errors"], error=type(exc).__name__)
    try:
        vlogs.vl_insert([{"_time": iso(utcnow()), "pipeline": "ai", "kind": "job_failed", "job_kind": job["kind"], "alert_key": job.get("key", ""),
                          "job_id": job["id"], "_msg": f"[aiops] job failed after {job['errors']} errors: {job['kind']} {job.get('key', '')}: {job['last_error']}"}])
    except OSError as e:
        log(f"VictoriaLogs write failed: {e}", key="vl_insert", event="vl.insert.failed", level="error", error=type(e).__name__)
    return True


def retry_failed(state: State, job_id: str, now: float | None = None) -> bool:
    """Hibas munka vissza a sorba (admin): a hibaszamlalo es a TTL ujraindul. -> volt-e ilyen."""
    t = time.time() if now is None else now
    for j in state.get("failed") or []:
        if j.get("id") == job_id:
            state["failed"] = [x for x in state["failed"] if x is not j]
            for k in ("failed_at", "next_try", "started"):
                j.pop(k, None)
            j["errors"] = 0
            j["created"] = t
            state["pending"].append(j)
            return True
    return False


def drop_failed(state: State, job_id: str) -> bool:
    before = len(state.get("failed") or [])
    state["failed"] = [j for j in state.get("failed") or [] if j.get("id") != job_id]
    return len(state["failed"]) != before


def _view(j: dict[str, Any], t: float) -> dict[str, Any]:
    v = {"id": j.get("id"), "kind": j.get("kind"), "key": j.get("key", ""), "manual": bool(j.get("manual")),
         "age_s": int(max(0.0, t - float(j.get("created") or t))), "attempts": int(j.get("attempts") or 0),
         "errors": int(j.get("errors") or 0), "last_error": j.get("last_error", ""), "stage": j.get("stage", ""),
         "window": f"{j.get('window_from', '')}..{j.get('window_to', '')}"}
    if j.get("next_try") and float(j["next_try"]) > t:
        v["retry_in_s"] = int(float(j["next_try"]) - t)
    if j.get("failed_at"):
        v["failed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(j["failed_at"])))
    return v


def snapshot(state: State, now: float | None = None, running: str | None = None) -> dict[str, list[dict[str, Any]]]:
    """Masolat a konzolnak (STATUS): a sor a futasi sorrendben, es a hibas munkak (a legujabb elol).
    running: az eppen futo munka id-je (az elol all, 'running': true)."""
    t = time.time() if now is None else now
    order = sorted(state["pending"], key=lambda j: (j.get("id") != running, float(j.get("next_try") or 0) > t,
                                                    j.get("stage") != "written", j.get("kind") != "incident", float(j.get("created") or 0)))
    queue = [_view(j, t) for j in order]
    for v in queue:
        v["running"] = running is not None and v["id"] == running
    return {"queue": queue, "failed": [_view(j, t) for j in reversed(state.get("failed") or [])]}
