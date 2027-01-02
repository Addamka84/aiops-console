"""Sajat metrikak Prometheus-szovegformatumban (0.0.4), fuggoseg nelkul (P1/4).

Harom tipus: Counter, Gauge, Histogram. Szalbiztos (egy kozos zar). A metrikak katalogusa ennek a modulnak a vegen van,
hogy egy helyen latsszon, mit merunk.

Cimkefegyelem: a cimkeertek sosem szabad szoveg (riasztasszoveg, hosztnev, URL). Ahol a cimkenek zart ertekkeszlete van,
azt `allowed`-ban adjuk meg (mas ertek -> "other"); minden metrikanak van sorozat-plafonja (`max_series`), azon felul az uj
kombinaciok "other"-be esnek. Igy egy hiba sem tudja a metrikatarat felrobbantani.

A pillanatnyi allapot (sor hossza, szabalykiadas, vegpontok) nem itt el: a `collect_runtime()` a lekerdezeskor olvassa ki a
meglevo STATUS/STATE dictekbol.
"""
import math
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Literal

_lock = threading.Lock()
_REGISTRY: list = []
OTHER = "other"
MAX_LABEL_LEN = 64

Samples = Sequence[tuple[tuple[tuple[str, Any], ...], Any]]    # [(((cimke, ertek), ...), szam), ...]
Family = tuple[str, str, str, Samples]


def _esc_label(v: str) -> str:
    return v.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _esc_help(v: str) -> str:
    return v.replace("\\", "\\\\").replace("\n", "\\n")


def _num(v: Any) -> str:
    if v == math.inf:
        return "+Inf"
    if v == -math.inf:
        return "-Inf"
    if isinstance(v, float) and math.isnan(v):
        return "NaN"
    if isinstance(v, float) and v.is_integer() and abs(v) < 1e15:
        return str(int(v))
    return repr(v) if isinstance(v, float) else str(v)


def _labels(names: Iterable[str], values: Iterable[Any], extra: Iterable[tuple[str, Any]] | None = None) -> str:
    pairs = list(zip(names, values)) + (list(extra) if extra else [])
    if not pairs:
        return ""
    return "{" + ",".join(f'{k}="{_esc_label(str(v))}"' for k, v in pairs) + "}"


class _Metric:
    kind = ""

    def __init__(self, name: str, help_: str, labels: Iterable[str] = (), allowed: Mapping[str, Iterable[str]] | None = None,
                 max_series: int = 50, register: bool = True) -> None:
        self.name, self.help, self.labelnames = name, help_, tuple(labels)
        self.allowed = {k: frozenset(v) for k, v in (allowed or {}).items()}
        self.max_series = max_series
        self._series: dict[tuple[str, ...], Any] = {}
        if register:            # register=False: csak tesztben (a /metrics kimenetbe nem kerul)
            with _lock:
                _REGISTRY.append(self)

    def _key(self, kw: Mapping[str, Any]) -> tuple[str, ...]:
        if set(kw) != set(self.labelnames):
            raise ValueError(f"{self.name}: labels {sorted(kw)} != {sorted(self.labelnames)}")
        vals = []
        for n in self.labelnames:
            v = str(kw[n])[:MAX_LABEL_LEN]
            al = self.allowed.get(n)
            if al is not None and v not in al:
                v = OTHER
            vals.append(v)
        key = tuple(vals)
        if key not in self._series and len(self._series) >= self.max_series:
            key = tuple(OTHER for _ in self.labelnames)
        return key

    def reset(self) -> None:
        with _lock:
            self._series.clear()


class Counter(_Metric):
    kind = "counter"

    def inc(self, amount: float = 1, **labels: Any) -> None:
        if amount < 0:
            raise ValueError("a counter only goes up")
        with _lock:
            k = self._key(labels)
            self._series[k] = self._series.get(k, 0) + amount

    def value(self, **labels: Any) -> float:
        with _lock:
            return self._series.get(self._key(labels), 0)

    def _lines(self) -> list[str]:
        return [f"{self.name}{_labels(self.labelnames, k)} {_num(v)}" for k, v in sorted(self._series.items())]


class Gauge(_Metric):
    kind = "gauge"

    def set(self, value: float, **labels: Any) -> None:
        with _lock:
            self._series[self._key(labels)] = value

    def value(self, **labels: Any) -> float:
        with _lock:
            return self._series.get(self._key(labels), 0)

    def _lines(self) -> list[str]:
        return [f"{self.name}{_labels(self.labelnames, k)} {_num(v)}" for k, v in sorted(self._series.items())]


# Masodpercben: a konzol HTTP-valaszaitol (ms) a modellhivasig (perc).
DEFAULT_BUCKETS = (0.005, 0.025, 0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600)


class Histogram(_Metric):
    kind = "histogram"

    def __init__(self, name: str, help_: str, labels: Iterable[str] = (), allowed: Mapping[str, Iterable[str]] | None = None,
                 max_series: int = 50, buckets: Iterable[float] = DEFAULT_BUCKETS, register: bool = True) -> None:
        super().__init__(name, help_, labels, allowed, max_series, register)
        self.buckets = tuple(sorted(buckets))

    def observe(self, value: float, **labels: Any) -> None:
        with _lock:
            k = self._key(labels)
            s = self._series.get(k)
            if s is None:
                s = self._series[k] = {"b": [0] * len(self.buckets), "sum": 0.0, "count": 0}
            for i, ub in enumerate(self.buckets):
                if value <= ub:
                    s["b"][i] += 1
            s["sum"] += value
            s["count"] += 1

    def count(self, **labels: Any) -> int:
        with _lock:
            s = self._series.get(self._key(labels))
            return s["count"] if s else 0

    def time(self, **labels: Any) -> "_Timer":
        return _Timer(self, labels)

    def _lines(self) -> list[str]:
        out = []
        for k, s in sorted(self._series.items()):
            for ub, n in zip(self.buckets, s["b"]):
                out.append(f"{self.name}_bucket{_labels(self.labelnames, k, [('le', _num(float(ub)))])} {n}")
            out.append(f"{self.name}_bucket{_labels(self.labelnames, k, [('le', '+Inf')])} {s['count']}")
            out.append(f"{self.name}_sum{_labels(self.labelnames, k)} {_num(round(s['sum'], 6))}")
            out.append(f"{self.name}_count{_labels(self.labelnames, k)} {s['count']}")
        return out


class _Timer:
    def __init__(self, h: Histogram, labels: dict[str, Any]) -> None:
        self.h, self.labels = h, labels

    def __enter__(self) -> "_Timer":
        self.t0 = time.monotonic()
        return self

    def __exit__(self, *exc: object) -> Literal[False]:
        self.h.observe(time.monotonic() - self.t0, **self.labels)
        return False


def _family(name: str, kind: str, help_: str, lines: list[str]) -> list[str]:
    return [f"# HELP {name} {_esc_help(help_)}", f"# TYPE {name} {kind}"] + lines


def render() -> str:
    """A teljes kimenet (text/plain; version=0.0.4)."""
    out: list[str] = []
    with _lock:
        for m in _REGISTRY:
            out += _family(m.name, m.kind, m.help, m._lines())
    for name, kind, help_, samples in collect_runtime():
        out += _family(name, kind, help_, [f"{name}{_labels([k for k, _ in lab], [v for _, v in lab])} {_num(v)}" for lab, v in samples])
    return "\n".join(out) + "\n"


def reset_all() -> None:
    """Teszthez: minden ertek torlese (a definiciok maradnak)."""
    with _lock:
        for m in _REGISTRY:
            m._series.clear()


SCHEMA = {"version": 0}     # a konzol (console.create_app) allitja be a tar semaverziojara


def _ts(iso_s: Any) -> float | None:
    import datetime as dt
    try:
        return dt.datetime.strptime(iso_s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def collect_runtime() -> list[Family]:
    """A lekerdezeskor kiolvasott allapot: [(nev, tipus, help, [(((cimke, ertek), ...), szam), ...]), ...].
    Egy modul hibaja csak a sajat sorait hagyja ki (a /metrics ne alljon le miatta)."""
    import aiops
    import lifecycle
    fams: list[Family] = []

    def add(name: str, kind: str, help_: str, samples: Samples) -> None:
        fams.append((name, kind, help_, samples))

    add("aiops_build_info", "gauge", "Version of the running console (always 1).", [((("version", aiops.__version__),), 1)])
    st = _ts(aiops.STATUS.get("started", ""))
    if st is not None:
        add("aiops_start_time_seconds", "gauge", "Start time of the service (unix seconds).", [((), st)])
    add("aiops_threads_running", "gauge", "Background threads started through lifecycle and still alive.", [((), len(lifecycle.running()))])
    add("aiops_audit_copy_queue", "gauge", "Audit events waiting to be copied to VictoriaLogs.", [((), len(aiops.AUDIT_OUT))])
    if SCHEMA["version"]:
        add("aiops_db_schema_version", "gauge", "Schema version of the console database (PRAGMA user_version).", [((), SCHEMA["version"])])
    add("aiops_pending_jobs", "gauge", "Analysis jobs (digest, incident) waiting in the queue.", [((), int(aiops.STATUS.get("pending") or 0))])
    try:
        eps = aiops.STATUS.get("endpoints") or []
        up = sum(1 for e in eps if e.get("state") == "up")
        stuck = sum(1 for e in eps if e.get("state") in ("stuck", "suspect"))
        add("aiops_llm_endpoints", "gauge", "Configured LLM endpoints by state: up, down (not reachable), stuck (reachable, but does not generate). Count, no URLs.",
            [((("state", "up"),), up), ((("state", "down"),), len(eps) - up - stuck), ((("state", "stuck"),), stuck)])
    except Exception:  # noqa: BLE001
        pass
    try:
        import rulesync
        rs = rulesync.STATE
        state = str(rs.get("state") or "off")
        states = ("off", "running", "ok", "error")
        add("aiops_rules_sync_state", "gauge", "Rule sync state (1 = current state).",
            [((("state", s),), 1 if state == s else 0) for s in states] + ([((("state", OTHER),), 1)] if state not in states else []))
        add("aiops_rules_revision", "gauge", "Rules revision: desired (approved) and applied (live in vmalert).",
            [((("which", "desired"),), int(rs.get("rev") or 0)), ((("which", "applied"),), int(rs.get("applied_rev") or 0))])
        add("aiops_rules_count", "gauge", "Rules rendered into the vmalert file at the last sync.", [((), int(rs.get("rules") or 0))])
    except Exception:  # noqa: BLE001
        pass
    try:
        import sys
        nov = sys.modules.get("novelty")
        t = _ts(nov.STATE.get("last_scan") or "") if nov else None
        if t is not None:
            add("aiops_novelty_last_scan_timestamp_seconds", "gauge", "Time of the last novelty scan (unix seconds).", [((), t)])
    except Exception:  # noqa: BLE001
        pass
    return fams


# ---------------------------------------------------------------- katalogus
KINDS = ("digest", "incident")
JOBS = Counter("aiops_jobs_total", "Analysis job attempts by result: done, retry (no endpoint / failure), skipped (all lines suppressed), "
               "expired (dropped after its TTL), error (unexpected exception), failed (moved to the failed list after JOB_MAX_ERRORS errors), "
               "resumed (finished after a restart: only the notification was left).",
               ("kind", "outcome"), {"kind": KINDS, "outcome": ("done", "retry", "skipped", "expired", "error", "failed", "resumed")})
JOB_DURATION = Histogram("aiops_job_duration_seconds", "Wall time of one analysis job attempt (collect, model call, guards, write).",
                         ("kind",), {"kind": KINDS})
JOB_WAIT = Histogram("aiops_job_wait_seconds", "Time an analysis job waited in the queue before its first start (P2/9).", ("kind",), {"kind": KINDS},
                     buckets=(1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600, 7200, 21600, 43200))
LLM_REQUESTS = Counter("aiops_llm_requests_total", "Model calls by model and outcome.", ("model", "outcome"),
                       {"outcome": ("ok", "error")}, max_series=20)
LLM_DURATION = Histogram("aiops_llm_request_duration_seconds", "Duration of one model call.", ("model",), max_series=10)
LLM_TOKENS = Counter("aiops_llm_tokens_total", "Tokens reported by the model.", ("model", "direction"),
                     {"direction": ("prompt", "output")}, max_series=20)
GUARDS = ("known_filter", "cause", "grounding", "grounding_text", "severity", "digest_level", "stale", "resolved", "burst", "monitor_hosts", "focus", "outage")
GUARD_INTERVENTIONS = Counter("aiops_guard_interventions_total", "Changes the deterministic guards made to the model output.",
                              ("guard",), {"guard": GUARDS})
SEVERITIES = ("info", "low", "medium", "high", "critical")
ISSUES = Counter("aiops_issues_total", "Issues in finished analyses, after the guards.", ("kind", "severity"),
                 {"kind": KINDS, "severity": SEVERITIES})
CAUSE_LABELS = ("log", "symptom", "inferred", "unknown")
CAUSE_BASIS = Counter("aiops_cause_basis_total", "Issues in finished analyses by the label of their cause: log (the quoted line is in the log evidence), "
                      "symptom (it only shows that it failed), inferred (no usable quote), unknown (the model says so).", ("kind", "basis"),
                      {"kind": KINDS, "basis": CAUSE_LABELS})
ALERTS_RECEIVED = Counter("aiops_alerts_received_total", "Firing alerts read from the alert log.")
SUPPRESS_REASONS = ("log_only", "known_issue", "maintenance", "repeat", "incident_cap", "flapping", "outage")
ALERTS_SUPPRESSED = Counter("aiops_alerts_suppressed_total", "Firing alerts that did not become an incident, by reason.",
                            ("reason",), {"reason": SUPPRESS_REASONS})
INCIDENTS = Counter("aiops_incidents_total", "Incident jobs created (correlated = more than one alert in the job).",
                    ("correlated",), {"correlated": ("true", "false")})
NOTIFY_KINDS = ("digest", "incident", "test")
NOTIFICATIONS = Counter("aiops_notifications_total", "Notifications to the phone (Pushover, or Home Assistant as the fallback).", ("kind", "outcome"),
                        {"kind": NOTIFY_KINDS, "outcome": ("ok", "error")})
VL_REQUESTS = Counter("aiops_vl_requests_total", "VictoriaLogs requests.", ("op", "outcome"),
                      {"op": ("query", "insert"), "outcome": ("ok", "error")})
VM_REQUESTS = Counter("aiops_vm_requests_total", "VictoriaMetrics queries for the incident metric context.", ("outcome",),
                      {"outcome": ("ok", "error")})
METRIC_CONTEXT = Counter("aiops_metric_context_total", "Incident metric context: added, no_host (no alerted host has node metrics), "
                         "error (VictoriaMetrics failed, the job ran without it), off.", ("outcome",),
                         {"outcome": ("added", "no_host", "error", "off")})
VL_DURATION = Histogram("aiops_vl_request_duration_seconds", "Duration of one VictoriaLogs request.", ("op",), {"op": ("query", "insert")})
AUDIT_SHIPPED = Counter("aiops_audit_copies_total", "Audit events copied to VictoriaLogs: ok, error (retried), dropped (queue full).",
                        ("outcome",), {"outcome": ("ok", "error", "dropped")})
SUPERVISOR_RUNS = Counter("aiops_supervisor_runs_total", "Supervisor runs by status.", ("status",),
                          {"status": ("ok", "partial", "budget", "error")})
HTTP_REQUESTS = Counter("aiops_http_requests_total", "Console HTTP requests (route = path template).", ("route", "method", "status"),
                        {"method": ("GET", "POST", "PUT", "PATCH", "DELETE"), "status": ("2xx", "3xx", "4xx", "5xx")}, max_series=300)
HTTP_DURATION = Histogram("aiops_http_request_duration_seconds", "Console HTTP request duration.", ("route", "method"),
                          {"method": ("GET", "POST", "PUT", "PATCH", "DELETE")}, max_series=150)
