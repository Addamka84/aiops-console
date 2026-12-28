"""Kozos alap (P1/7, az aiops.py szetbontasa): a konfig (CFG, ENV_CFG), a kivulrol felulirt kozos allapot (TOPOLOGY),
a sulyossagi skala, a naplo (log, LogFormatter, LOG_FORMAT) es az ido (utcnow, iso).
Projektmodult nem importal (csak a redact-ot), igy barmelyik modul importalhatja korkoros import nelkul.
A felulirt nevet (core.TOPOLOGY, core.LOG_FORMAT) mindig modulattributumkent kell olvasni/irni, nem 'from core import'-tal."""
import datetime as dt
import json
import logging
import os
from typing import Any

from redact import redact


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


CFG: dict[str, Any] = {
    "VL_URL": os.environ.get("VL_URL", "http://localhost:9428").rstrip("/"),
    # prioritasi sorrend (vesszovel elvalasztva): az elso elerheto vegpontot hasznalja
    "OLLAMA_URLS": [u.strip().rstrip("/") for u in os.environ.get("OLLAMA_URLS", "http://localhost:11434").split(",") if u.strip()],
    "MODEL": os.environ.get("MODEL", "qwen3.5:9b"),
    "NUM_CTX": _env_int("NUM_CTX", 8192),
    "KEEP_ALIVE": os.environ.get("KEEP_ALIVE", "2m"),  # a gamer gepen ne foglalja sokaig a VRAM-ot
    "PROBE_TIMEOUT": _env_int("PROBE_TIMEOUT", 3),     # mp: a vegpont elerhetosegi probe (connect + valasz)
    "GEN_TIMEOUT": _env_int("GEN_TIMEOUT", 240),       # mp: egy generalas legfeljebb ennyi ideig tarthat
    "GEN_CHECK_TIMEOUT": _env_int("GEN_CHECK_TIMEOUT", 60),  # mp: a probageneralas hatarideje egy valasz nelkul maradt munka utan (10-300)
    "BACKOFF_MIN": _env_int("BACKOFF_MIN", 120),       # mp: lent levo vegpont elso ujraprobalasa
    "BACKOFF_MAX": _env_int("BACKOFF_MAX", 1800),      # mp: az ujraprobalas felso hatara
    "ENDPOINT_CHECK_S": _env_int("ENDPOINT_CHECK_S", 60),  # mp: a hatterszal ennyi idonkent ellenorzi MINDEN LLM-vegpont elerhetoseget (modellhivas nelkul; 15-600)
    "DIGEST_UTC": os.environ.get("DIGEST_UTC", "06:30"),
    "DIGEST_HOURS": _env_int("DIGEST_HOURS", 24),
    "INCIDENT_POLL_S": _env_int("INCIDENT_POLL_S", 60),
    "INCIDENT_LOOKBACK_MIN": _env_int("INCIDENT_LOOKBACK_MIN", 20),
    "MAX_INCIDENTS_PER_HOUR": _env_int("MAX_INCIDENTS_PER_HOUR", 6),
    "DIGEST_JOB_TTL_S": _env_int("DIGEST_JOB_TTL_S", 12 * 3600),
    "INCIDENT_JOB_TTL_S": _env_int("INCIDENT_JOB_TTL_S", 2 * 3600),
    "JOB_MAX_ERRORS": _env_int("JOB_MAX_ERRORS", 5),   # ennyi kivetel utan a munka a hibas munkak listajaba kerul (P2/9)
    "LOOP_S": _env_int("LOOP_S", 20),
    "STATE_FILE": os.environ.get("STATE_FILE", "/data/state.json"),
    "KNOWN_FILE": os.environ.get("KNOWN_FILE", "/app/known.json"),
    "STATUS_PORT": _env_int("STATUS_PORT", 8095),
    "VL_TIMEOUT": _env_int("VL_TIMEOUT", 30),
    # Ertesites: Pushover (mindket kulcs kell), hiba eseten vagy kulcs nelkul a Home Assistant webhookja. Mind ures = ki van kapcsolva.
    "PUSHOVER_USER_KEY": os.environ.get("PUSHOVER_USER_KEY", "").strip(),
    "PUSHOVER_TOKEN": os.environ.get("PUSHOVER_TOKEN", "").strip(),
    "PUSHOVER_API_URL": os.environ.get("PUSHOVER_API_URL", "https://api.pushover.net/1/messages.json").strip(),
    "HA_WEBHOOK_URL": os.environ.get("HA_WEBHOOK_URL", "").strip(),
    "NOTIFY_MIN_SEVERITY": os.environ.get("NOTIFY_MIN_SEVERITY", "medium"),  # incidensekre: ettol a sulyossagtol kuld
    "NOTIFY_DIGEST": os.environ.get("NOTIFY_DIGEST", "always"),               # always | issues | off
    "NOTIFY_TZ": os.environ.get("NOTIFY_TZ", "UTC").strip(),                  # az uzenetben levo idopontok idozonaja, pl. Europe/Budapest
    "NOTIFY_TIMEOUT": _env_int("NOTIFY_TIMEOUT", 5),                          # mp / kiserlet (2 kiserlet)
    "PROMPT_KEEP_DAYS": _env_int("PROMPT_KEEP_DAYS", 30),   # nap: a modellhivasok (prompt + nyers valasz) megorzese; 0 = nem tarol
    "HEARTBEAT_S": _env_int("HEARTBEAT_S", 300),   # mp: eletjel a tarba (pipeline:ai kind:heartbeat); 0 = kikapcsolva
    # Ujdonsag- es gyakorisag-ugras eszleles (novelty.py). 'report': csak a Status oldalon es a napi osszefoglaloban jelenik meg.
    "NOVELTY_MODE": os.environ.get("NOVELTY_MODE", "report"),                    # off | report
    "NOVELTY_INTERVAL_MIN": _env_int("NOVELTY_INTERVAL_MIN", 15),               # perc: ennyi idonkent fesuli at az uj naplot
    "NOVELTY_BACKFILL_DAYS": _env_int("NOVELTY_BACKFILL_DAYS", 7),              # nap: az alapvonal elozetes feltoltese a tarbol (0 = nincs)
    "NOVELTY_LEARN_HOURS": _env_int("NOVELTY_LEARN_HOURS", 24),                 # ora: tanulasi idoszak, ha nincs elozetes alapvonal (nincs lelet)
    "NOVELTY_SPIKE_FACTOR": _env_int("NOVELTY_SPIKE_FACTOR", 20),               # a minta gyakorisaga a sajat atlaganak ennyiszerese
    "NOVELTY_SPIKE_MIN": _env_int("NOVELTY_SPIKE_MIN", 500),                    # ... es legalabb ennyi sor egy ablakban
    # Riasztas-korrelacio a topologian at (correlation.py): a rokon riasztasok egy incidensbe vonasa
    "CORRELATE_MODE": os.environ.get("CORRELATE_MODE", "on"),                    # on | off
    "NOISE_ADVISOR": os.environ.get("NOISE_ADVISOR", "on"),                      # on | off: "valoszinuleg zaj" tanacs a novelty-leleteken (noisemodel.py; csak jelzes, nem szur)
    "CORRELATE_SETTLE_S": _env_int("CORRELATE_SETTLE_S", 90),                    # mp: ennyit vár az utolso rokon riasztas utan, mielott az incidens indul
    "CORRELATE_WINDOW_MIN": _env_int("CORRELATE_WINDOW_MIN", 10),                # perc: ennyin belul erkezo riasztasok lehetnek rokonok
    # Ismetlodo incidensek (recurrence.py): ugyanaz a riasztas egy meg nyitott incidensre -> fold: csak bejegyzes, nincs uj elemzes
    "RECUR_MODE": os.environ.get("RECUR_MODE", "fold"),                         # off | link | fold
    "RECUR_WINDOW_D": _env_int("RECUR_WINDOW_D", 7),
    # Kozos leallas (outage.py): tobb gep egyideju ujraindulasanak kovetkezmenyei egy incidensben
    "OUTAGE_MODE": os.environ.get("OUTAGE_MODE", "shadow"),                     # off | shadow (csak naplozza, mit vonna ossze) | on
    "OUTAGE_MIN_HOSTS": _env_int("OUTAGE_MIN_HOSTS", 2),
    "OUTAGE_SPREAD_MIN": _env_int("OUTAGE_SPREAD_MIN", 5),                       # perc: a boot-idok legnagyobb elterese
    "OUTAGE_WINDOW_MIN": _env_int("OUTAGE_WINDOW_MIN", 15),                      # perc az utolso boot utan: osszevonas, majd utoellenorzes
    # Tervezett valtoztatasok (changes.py): ujra letrehozott konteinerek a konteinernaplokbol
    "CHANGE_CONTEXT": os.environ.get("CHANGE_CONTEXT", "on"),                   # on | off: "Recent changes" szakasz az incidens-elemzesben
    "CHANGE_WINDOW_MIN": _env_int("CHANGE_WINDOW_MIN", 30),                      # perc: ennyivel a riasztas elotti valtozasok szamitanak
    "PIPELINE_QUIET_MIN": _env_int("PIPELINE_QUIET_MIN", 5),                     # perc: a naplogyujto lanc ujraletrehozasa utan a tunetei csendben (0 = ki)
    "PIPELINE_CONTAINERS": os.environ.get("PIPELINE_CONTAINERS", "victorialogs,vector,vmalert,vmalert-metrics,alertmanager,victoriametrics"),                             # nap: ennyi napon belul nyilt korabbi incidenshez kotunk
    # Modell-API: ollama (alap) | openai (OpenAI-kompatibilis: vLLM, NIM, llama.cpp-szerver...). A kulcs CSAK kornyezeti valtozo.
    "LLM_API": os.environ.get("LLM_API", "ollama"),
    "LLM_API_KEY": os.environ.get("LLM_API_KEY", "").strip(),
    # Hova mehet az API-kulcs (LLM_API_KEY, SUPERVISOR_KEY): a kornyezeti valtozoban megadott vegpontok hosztjai + ez a lista (host vagy host:port,
    # vesszovel). A konzolban atallitott URL-re a kulcs NEM megy (audit M7); ha a lista nem ures, a beallitasok csak ezekre a hosztokra engednek URL-t.
    "ALLOWED_LLM_HOSTS": [h.strip().lower() for h in os.environ.get("ALLOWED_LLM_HOSTS", "").split(",") if h.strip()],
    # Flapping-szures a riasztasokra: ugyanaz a riasztas FLAP_COUNT-szor tuzelt FLAP_WINDOW_H ora alatt -> hosszabb szuneteltetes (kritikus nem)
    "FLAP_COUNT": _env_int("FLAP_COUNT", 4),                                     # 0 = kikapcsolva
    "FLAP_WINDOW_H": _env_int("FLAP_WINDOW_H", 6),
    "FLAP_COOLDOWN_MIN": _env_int("FLAP_COOLDOWN_MIN", 180),
    # Auto AI Supervisor (supervisor.py): idoszakos, CSAK OLVASO ellenorzes kulon modellel. Alapbol ki; a kulcs CSAK kornyezeti valtozo.
    "SUPERVISOR_MODE": os.environ.get("SUPERVISOR_MODE", "off"),                 # off | report | propose
    "SUPERVISOR_INTERVAL_MIN": _env_int("SUPERVISOR_INTERVAL_MIN", 360),         # perc
    "SUPERVISOR_API": os.environ.get("SUPERVISOR_API", "openai"),                # openai | mock (a mock csak teszthez/bemutatohoz: determinisztikus)
    "SUPERVISOR_URL": os.environ.get("SUPERVISOR_URL", "").strip().rstrip("/"),  # a supervisor modell vegpontja (http(s)://host:port)
    "SUPERVISOR_MODEL": os.environ.get("SUPERVISOR_MODEL", "").strip(),
    "SUPERVISOR_NUM_CTX": _env_int("SUPERVISOR_NUM_CTX", 32768),                 # a bemenet merethatara (tokenbecsles: 4 karakter / token)
    "SUPERVISOR_TIMEOUT_S": _env_int("SUPERVISOR_TIMEOUT_S", 300),
    "SUPERVISOR_MAX_TOKENS_PER_DAY": _env_int("SUPERVISOR_MAX_TOKENS_PER_DAY", 400000),  # koltsegkeret (UTC nap); tullepes utan modellhivas nelkuli jelentes
    "SUPERVISOR_KEY": os.environ.get("SUPERVISOR_KEY", "").strip(),
    "SUPERVISOR_TASKS": [t.strip() for t in os.environ.get("SUPERVISOR_TASKS", "overview,noise,incident_review,coverage_gap").split(",") if t.strip()],
    "SUPERVISOR_MAX_OUT_TOKENS": _env_int("SUPERVISOR_MAX_OUT_TOKENS", 4000),    # a modell kimenetenek felso hatara (gondolkodo modellnel a gondolkodas is beleszamit)
    "SUPERVISOR_REASONING": os.environ.get("SUPERVISOR_REASONING", "").strip(),  # "" | low | medium | high (reasoning_effort; ures = nem kuldjuk)
    "SUPERVISOR_MAX_PROPOSALS_PER_RUN": _env_int("SUPERVISOR_MAX_PROPOSALS_PER_RUN", 3),    # propose modban: egy futas legfeljebb ennyi javaslatot ad be
    "SUPERVISOR_MAX_PROPOSALS_PER_DAY": _env_int("SUPERVISOR_MAX_PROPOSALS_PER_DAY", 10),   # ... egy UTC napon ennyit
    "SUPERVISOR_MAX_ITEMS": _env_int("SUPERVISOR_MAX_ITEMS", 60),                # egy feladat bemenetenek elemszama (leletek; az incidensek ennek negyede)
    # vmalert-szabalyok kiadasa (rulesync.py): a VMALERT_URL es a RULES_DIR kornyezeti valtozo (infrastruktura, nem szerkesztheto az API-n at);
    # a RULES_SYNC kapcsolo alapbol KI: ekkor a mentett szabaly-revizio nem kerul a vmalerthez.
    "VMALERT_URL": os.environ.get("VMALERT_URL", "").strip().rstrip("/"),
    "RULES_DIR": os.environ.get("RULES_DIR", "").strip(),
    "RULES_SYNC": os.environ.get("RULES_SYNC", "off"),                           # on | off
    "RULES_SYNC_TIMEOUT_S": _env_int("RULES_SYNC_TIMEOUT_S", 40),                # mp: a reload utani ellenorzes idokerete
    # Gepmetrikak az incidens-elemzeshez (vmetrics.py): a VM_URL infrastruktura (csak kornyezeti valtozo); ures = kikapcsolva.
    "VM_URL": os.environ.get("VM_URL", "").strip().rstrip("/"),
    "VM_TIMEOUT": _env_int("VM_TIMEOUT", 5),                                     # mp / lekerdezes
    "METRIC_NODE_JOB": os.environ.get("METRIC_NODE_JOB", "node").strip() or "node",  # a node_exporter scrape-job neve a VictoriaMetricsben
    "METRIC_CONTEXT": os.environ.get("METRIC_CONTEXT", "on"),                    # on | off
    "METRIC_CONTEXT_MIN": _env_int("METRIC_CONTEXT_MIN", 60),                    # perc: az incidens elotti metrika-ablak
}
# A kornyezeti valtozokbol szarmazo alapertekek (a konzolbol szerkesztett felulirasok ezekre rakodnak ra).
ENV_CFG: dict[str, Any] = {k: (list(v) if isinstance(v, list) else v) for k, v in CFG.items()}

TOPOLOGY: Any = None    # topology.Topology (a konzol runtime-ja allitja; None = nincs topologia)
RULES: dict[str, dict] = {}  # alertname -> szabaly (rules.full alakban) a 'rules' konfigbol; a runtime allitja. A riasztas bizonyiteka es
                             # sulyossagi plafonja ebbol jon (a detektor-motor kivezetese, szabalykezelesi terv 6. lepes)
DIGEST_EXTRAS: Any = None    # opcionalis hivhato (t_from, t_to) -> [sorok]: kiegeszito szakasz a napi osszefoglalo bemenetehez
# A szolgaltatas allapota (a konzol /status-a mutatja); helyben modosul, a 'version'-t az aiops tolti ki.
STATUS: dict[str, Any] = {"version": "", "started": "", "pending": 0, "last_digest": None, "last_incident": None, "endpoints": []}

SEVERITIES = ["info", "low", "medium", "high", "critical"]

_log_last: dict = {}
# Naplo formatuma (P1/5): "json" (alap; egy sor egy objektum: ts, level, event, msg + mezok) vagy "text" (a regi, ember-olvashato sor).
LOG_FORMAT = os.environ.get("LOG_FORMAT", "json").strip().lower()
LOG_LEVELS = ("debug", "info", "warning", "error")
_LOG_RESERVED = ("ts", "level", "event", "msg")


def log_record(msg: Any, event: str, level: str, fields: dict[str, Any]) -> dict[str, Any]:
    """A JSON-naplosor (dict). A szoveg es a szoveges mezok a titokszuron mennek at; a None mezok kimaradnak."""
    rec: dict[str, Any] = {"ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "level": level if level in LOG_LEVELS else "info", "event": event or "log", "msg": redact(str(msg))}
    for k, v in fields.items():
        if v is None or k in _LOG_RESERVED:
            continue
        rec[k] = v if isinstance(v, (bool, int, float)) else redact(str(v))[:500]
    return rec


class LogFormatter(logging.Formatter):
    """A Python logging (uvicorn) sorai a konzol sajat naplo-formatumaban (LOG_FORMAT): event 'http.server', a logger neve mezokent."""

    def format(self, record: logging.LogRecord) -> str:
        lvl = {"DEBUG": "debug", "INFO": "info", "WARNING": "warning"}.get(record.levelname, "error")
        fields = {"logger": record.name}
        if record.exc_info and record.exc_info[0] is not None:
            fields["error"] = record.exc_info[0].__name__
            fields["detail"] = str(record.exc_info[1])
        rec = log_record(record.getMessage(), "http.server", lvl, fields)
        if LOG_FORMAT == "text":
            return f"{rec['ts']} {'' if lvl == 'info' else lvl.upper() + ' '}{rec['msg']}"
        return json.dumps(rec, ensure_ascii=False)


UVICORN_LOG_CONFIG = {
    "version": 1, "disable_existing_loggers": False,
    "formatters": {"aiops": {"()": "core.LogFormatter"}},
    "handlers": {"default": {"class": "logging.StreamHandler", "formatter": "aiops", "stream": "ext://sys.stdout"}},
    "loggers": {"uvicorn": {"handlers": ["default"], "level": "WARNING", "propagate": False},
                "uvicorn.error": {"handlers": ["default"], "level": "WARNING", "propagate": False}},
}


def log(msg: Any, key: Any = None, *, event: str = "", level: str = "info", **fields: Any) -> None:
    """Naplo. event: allando, angol, pontokkal tagolt nev (pl. 'job.done'), erre lehet szurni es riasztani; level: debug|info|warning|error;
    a tovabbi kulcsszavas argumentumok mezok (pl. duration_ms, alert_key, error). Azonos kulcsu (key) uzenet csak valtozaskor kerul ki."""
    if key is not None:
        if _log_last.get(key) == msg:
            return
        _log_last[key] = msg
    rec = log_record(msg, event, level, fields)
    if LOG_FORMAT == "text":
        print(rec["ts"], ("" if rec["level"] == "info" else rec["level"].upper() + " ") + rec["msg"], flush=True)
    else:
        print(json.dumps(rec, ensure_ascii=False), flush=True)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")
