"""Konfig-tar (SQLite): verziozott dokumentumok, javaslatok, auditnaplo.

Dokumentumkulcsok: 'known' (zaj + ismert ugyek + labor-tenyek), 'settings' (felulirasok).
Minden iras uj verzio (a regi megmarad, visszaallithato). Titkok SOHA nem kerulnek ide.
"""
import datetime as dt
import hashlib
import json
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable
from typing import Any

from merge import merge3, undo3

KEEP_REVISIONS = 200

# Semaverzio (PRAGMA user_version, P1/6). SZABALY: csak hozzaado migracio (uj tabla, uj oszlop alapertekkel, uj index), hogy egy
# rossz kiadas utan az elozo lemezkep az ujabb adatbazissal is fusson (a visszaallas egy image-csere). Ami ebbe nem fer bele,
# kulon terv, kulon jovahagyas, kezi visszaallitoval.
SCHEMA_VERSION = 3


def audit_hash(prev: str, ts: str, actor: str, action: str, detail: str) -> str:
    """Az audit hash-lanc egy eleme: az elozo sor hash-e + a sor tartalma. Modositas, torles vagy beszuras megtori a lancot."""
    return hashlib.sha256("\x1f".join((prev, ts, actor, action, detail)).encode("utf-8", "replace")).hexdigest()


def _m1_baseline(db: sqlite3.Connection) -> None:
    """1: a 2026-11-30-i sema (a CREATE TABLE IF NOT EXISTS mar letrehozta): nincs valtozas, csak a verzio kerul be."""


def _m2_audit_hash(db: sqlite3.Connection) -> None:
    """2: az audit hash-lanca (hash oszlop), a meglevo sorokra egyszer kiszamolva."""
    cols = {r[1] for r in db.execute("PRAGMA table_info(audit)")}
    if "hash" not in cols:
        db.execute("ALTER TABLE audit ADD COLUMN hash TEXT NOT NULL DEFAULT ''")
    prev = ""
    for r in db.execute("SELECT id, ts, actor, action, detail FROM audit ORDER BY id").fetchall():
        prev = audit_hash(prev, r[1], r[2], r[3], r[4])
        db.execute("UPDATE audit SET hash=? WHERE id=?", (prev, r[0]))


def _m3_revert_and_calls(db: sqlite3.Connection) -> None:
    """3: a javaslat visszavonasa (ki, mikor) es a modellhivasok (prompt, nyers valasz) tara."""
    cols = {r[1] for r in db.execute("PRAGMA table_info(proposals)")}
    for c in ("reverted_ts", "reverted_by"):
        if c not in cols:
            db.execute(f"ALTER TABLE proposals ADD COLUMN {c} TEXT")
    db.execute("""CREATE TABLE IF NOT EXISTS llm_calls (id TEXT PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, model TEXT NOT NULL,
                  endpoint TEXT NOT NULL, system TEXT NOT NULL, user TEXT NOT NULL, answer TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS llm_calls_ts ON llm_calls (ts)")


MIGRATIONS = {1: _m1_baseline, 2: _m2_audit_hash, 3: _m3_revert_and_calls}


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class StoreError(Exception):
    pass


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        existed = path != ":memory:" and os.path.exists(path) and os.path.getsize(path) > 0
        self.path = path
        self.schema_version, self.schema_warning = 0, ""
        self.on_audit: Callable[[dict[str, Any]], Any] | None = None        # hivhato(dict): minden audit-bejegyzes masolata (a VictoriaLogsba kuldi: aiops.queue_audit)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS config_rev (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, ts TEXT NOT NULL,
                    author TEXT NOT NULL, comment TEXT NOT NULL, content TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS config_rev_key ON config_rev (key, id);
                CREATE TABLE IF NOT EXISTS proposals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, author TEXT NOT NULL, key TEXT NOT NULL,
                    base_rev INTEGER NOT NULL, content TEXT NOT NULL, comment TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending', decided_ts TEXT, decided_by TEXT);
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL,
                    action TEXT NOT NULL, detail TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS nov_patterns (
                    key TEXT PRIMARY KEY, source TEXT NOT NULL, host TEXT NOT NULL, ident TEXT NOT NULL, level TEXT NOT NULL,
                    tmpl TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, total INTEGER NOT NULL,
                    since TEXT NOT NULL, last_spike TEXT NOT NULL DEFAULT '');
                CREATE INDEX IF NOT EXISTS nov_patterns_seen ON nov_patterns (last_seen);
                CREATE TABLE IF NOT EXISTS nov_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
                    source TEXT NOT NULL, host TEXT NOT NULL, ident TEXT NOT NULL, level TEXT NOT NULL, tmpl TEXT NOT NULL,
                    hits INTEGER NOT NULL, baseline REAL NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'open');
                CREATE INDEX IF NOT EXISTS nov_findings_ts ON nov_findings (ts);
                CREATE TABLE IF NOT EXISTS nov_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS sup_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, mode TEXT NOT NULL, model TEXT NOT NULL,
                    status TEXT NOT NULL, secs REAL NOT NULL, tokens INTEGER NOT NULL, report TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS inc_state (
                    inc TEXT PRIMARY KEY, state TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '', ts TEXT NOT NULL, actor TEXT NOT NULL,
                    feedback TEXT NOT NULL DEFAULT '');
                CREATE TABLE IF NOT EXISTS inc_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, inc TEXT NOT NULL, ts TEXT NOT NULL, actor TEXT NOT NULL,
                    kind TEXT NOT NULL, body TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS inc_events_inc ON inc_events (inc, id);
                CREATE TABLE IF NOT EXISTS replays (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, source TEXT NOT NULL,
                    kind TEXT NOT NULL, model TEXT NOT NULL, status TEXT NOT NULL, done_ts TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '[]', result TEXT NOT NULL DEFAULT '');
            """)
            # a konzol ujraindulasa felbeszakitja a futo visszajatszast: ne maradjon orokre 'running'
            self.db.execute("UPDATE replays SET status='error', error='interrupted by a restart', done_ts=? WHERE status='running'", (now_iso(),))
            self.db.commit()
            self._migrate(existed)
            r = self.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            self._audit_last = r["hash"] if r else ""

    def _migrate(self, existed: bool) -> None:
        """A sema a kodban ismert verziora. Elotte (letezo, nem ures fajlnal) egy <db>.pre-v<N> masolat; egy tranzakcioban fut,
        hibanal visszagordul es StoreError (a konzol nem indul). Ujabb adatbazis regebbi kodon: figyelmeztetes, de indul (lasd a szabalyt)."""
        cur = self.db.execute("PRAGMA user_version").fetchone()[0]
        if cur > SCHEMA_VERSION:
            self.schema_warning = (f"database schema v{cur} is newer than this code (v{SCHEMA_VERSION}): running anyway, "
                                   "migrations only add tables and columns")
        elif cur < SCHEMA_VERSION:
            if existed:
                bak = f"{self.path}.pre-v{SCHEMA_VERSION}"
                if not os.path.exists(bak):
                    dst = sqlite3.connect(bak)
                    try:
                        self.db.backup(dst)
                    finally:
                        dst.close()
            try:
                self.db.execute("BEGIN IMMEDIATE")
                for v in range(cur + 1, SCHEMA_VERSION + 1):
                    MIGRATIONS[v](self.db)
                    self.db.execute(f"PRAGMA user_version = {int(v)}")
                self.db.commit()
            except Exception as e:
                self.db.rollback()
                raise StoreError(f"schema migration v{cur} -> v{SCHEMA_VERSION} failed (rolled back): {type(e).__name__}: {e}") from e
            cur = SCHEMA_VERSION
        self.schema_version = cur

    # ---- konfig-verziok
    @staticmethod
    def _rev(row: sqlite3.Row, with_content: bool = True) -> dict[str, Any]:
        d = {"id": row["id"], "key": row["key"], "ts": row["ts"], "author": row["author"], "comment": row["comment"]}
        if with_content:
            d["content"] = json.loads(row["content"])
        return d

    def revision_id(self, key: str) -> int:
        """Az aktualis verzio azonositoja (0 = nincs); olcso, a hatterszal ezzel figyeli a valtozast."""
        with self.lock:
            r = self.db.execute("SELECT MAX(id) AS m FROM config_rev WHERE key=?", (key,)).fetchone()
        return r["m"] or 0

    def current(self, key: str) -> dict[str, Any] | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM config_rev WHERE key=? ORDER BY id DESC LIMIT 1", (key,)).fetchone()
        return self._rev(r) if r else None

    def put(self, key: str, content: Any, author: str, comment: str = "") -> int | None:
        with self.lock:
            cur = self.db.execute("INSERT INTO config_rev (key, ts, author, comment, content) VALUES (?,?,?,?,?)",
                                  (key, now_iso(), author, comment[:300], json.dumps(content, ensure_ascii=False, sort_keys=True)))
            rid = cur.lastrowid
            self.db.execute("""DELETE FROM config_rev WHERE key=? AND id NOT IN
                               (SELECT id FROM config_rev WHERE key=? ORDER BY id DESC LIMIT ?)""", (key, key, KEEP_REVISIONS))
            self._audit(author, f"config.put.{key}", f"rev {rid}: {comment[:120]}")
            self.db.commit()
        return rid

    def revisions(self, key: str, limit: int = 50) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM config_rev WHERE key=? ORDER BY id DESC LIMIT ?", (key, limit)).fetchall()
        return [self._rev(r, with_content=False) for r in rows]

    def revision(self, key: str, rid: int) -> dict[str, Any]:
        with self.lock:
            r = self.db.execute("SELECT * FROM config_rev WHERE key=? AND id=?", (key, rid)).fetchone()
        if not r:
            raise StoreError(f"no such revision: {key}/{rid}")
        return self._rev(r)

    def rollback(self, key: str, rid: int, author: str) -> int | None:
        old = self.revision(key, rid)
        return self.put(key, old["content"], author, f"rollback to rev {rid}")

    # ---- javaslatok (a felhasznalo hagyja jova)
    @staticmethod
    def _prop(row: sqlite3.Row) -> dict[str, Any]:
        d = {k: row[k] for k in ("id", "ts", "author", "key", "base_rev", "comment", "status", "decided_ts", "decided_by",
                                "reverted_ts", "reverted_by")}
        d["content"] = json.loads(row["content"])
        return d

    def add_proposal(self, key: str, content: Any, author: str, comment: str, base_rev: int) -> int | None:
        with self.lock:
            cur = self.db.execute("INSERT INTO proposals (ts, author, key, base_rev, content, comment) VALUES (?,?,?,?,?,?)",
                                  (now_iso(), author, key, base_rev, json.dumps(content, ensure_ascii=False, sort_keys=True), comment[:700]))
            self._audit(author, f"proposal.add.{key}", f"proposal {cur.lastrowid}: {comment[:120]}")
            self.db.commit()
            return cur.lastrowid

    def proposals(self, status: str | None = None, limit: int = 50, before: int | None = None) -> list[dict[str, Any]]:
        """Legujabb elol (id szerint csokkeno); before: csak az ennel kisebb azonositoju javaslatok (lapozas)."""
        args: list[Any]
        q, args = "SELECT * FROM proposals WHERE 1=1", []
        if status:
            q += " AND status=?"
            args.append(status)
        if before is not None:
            q += " AND id<?"
            args.append(int(before))
        with self.lock:
            rows = self.db.execute(q + " ORDER BY id DESC LIMIT ?", args + [int(limit)]).fetchall()
        return [self._prop(r) for r in rows]

    def proposal(self, pid: int) -> dict[str, Any]:
        with self.lock:
            r = self.db.execute("SELECT * FROM proposals WHERE id=?", (pid,)).fetchone()
        if not r:
            raise StoreError(f"no such proposal: {pid}")
        return self._prop(r)

    def merge_preview(self, p: dict[str, Any]) -> dict[str, Any]:
        """Elavult (kozben valtozott a konfig) fuggo javaslat osszefesulese az aktualis dokumentumra (merge.py).
        -> {"stale": bool, "merged": dokumentum | None, "conflicts": [utak]}; nem elavultnal merged = a javaslat tartalma."""
        if self.revision_id(p["key"]) == p["base_rev"]:
            return {"stale": False, "merged": p["content"], "conflicts": []}
        try:
            base = self.revision(p["key"], p["base_rev"])["content"] if p["base_rev"] else {}
        except StoreError:
            return {"stale": True, "merged": None, "conflicts": ["(base revision is gone)"]}
        cur = (self.current(p["key"]) or {"content": {}})["content"]
        merged, conflicts = merge3(base, cur, p["content"])
        return {"stale": True, "merged": None if conflicts else merged, "conflicts": conflicts}

    def decide(self, pid: int, approve: bool, actor: str, force: bool = False,
               validate: Callable[[str, Any], Any] | None = None) -> int | None:
        """Elfogad (-> uj konfig-verzio) vagy elutasit. Elavult javaslat (kozben valtozott a konfig): haromutas osszefesules az aktualis
        dokumentumra (a masik javaslat valtoztatasa nem vesz el); konfliktusnal csak force-szal fogadhato el (a javaslat tartalma felulir).
        validate: opcionalis hivhato (kulcs, dokumentum) -> dokumentum, hibaja kivetel (az osszefesult eredmenyt ellenorzi)."""
        with self.lock:
            p = self.proposal(pid)
            if p["status"] != "pending":
                raise StoreError(f"proposal {pid} is already {p['status']}")
            rid = None
            if approve:
                content, note = p["content"], ""
                mp = self.merge_preview(p)
                if mp["stale"]:
                    if mp["merged"] is not None:
                        content = validate(p["key"], mp["merged"]) if validate else mp["merged"]
                        note = " [merged onto a newer revision]"
                    elif not force:
                        raise StoreError("stale: conflicting changes in " + ", ".join(mp["conflicts"][:5]) + " (use force to apply the proposal as written, overwriting)")
                    else:
                        note = " [forced over a newer revision]"
                rid = self.put(p["key"], content, f"{p['author']} (approved by {actor}){note}", f"proposal {pid}: {p['comment']}")
            self.db.execute("UPDATE proposals SET status=?, decided_ts=?, decided_by=? WHERE id=?",
                            ("approved" if approve else "rejected", now_iso(), actor, pid))
            self._audit(actor, f"proposal.{'approve' if approve else 'reject'}", f"proposal {pid}")
            self.db.commit()
        return rid

    def revert(self, pid: int, actor: str, validate: Callable[[str, Any], Any] | None = None) -> int | None:
        """Egy elfogadott javaslat visszavonasa: csak az O valtoztatasa megy vissza, a kesobbiek maradnak (merge.undo3).
        -> az uj konfig-verzio, vagy None, ha a valtoztatas mar nem volt ervenyben (akkor csak az allapot valtozik)."""
        with self.lock:
            p = self.proposal(pid)
            if p["status"] != "approved":
                raise StoreError(f"proposal {pid} is already {p['status']}" if p["status"] != "pending" else f"proposal {pid} is still pending, not already approved")
            try:
                before = self.revision(p["key"], p["base_rev"])["content"] if p["base_rev"] else {}
            except StoreError:
                raise StoreError(f"cannot undo proposal {pid}, stale: the revision before it is no longer kept") from None
            cur = (self.current(p["key"]) or {"content": {}})["content"]
            merged, conflicts = undo3(before, p["content"], cur)
            if conflicts:
                raise StoreError("stale: changed again since the approval: " + ", ".join(conflicts[:5]) + "; undo it by hand or on the History page")
            rid = None
            if merged != cur:
                rid = self.put(p["key"], validate(p["key"], merged) if validate else merged, actor, f"undo of proposal {pid}: {p['comment']}")
            self.db.execute("UPDATE proposals SET status='reverted', reverted_ts=?, reverted_by=? WHERE id=?", (now_iso(), actor, pid))
            self._audit(actor, "proposal.revert", f"proposal {pid}" + ("" if rid else " (its change was no longer in effect)"))
            self.db.commit()
        return rid

    # ---- modellhivasok (prompt + nyers valasz): csak itt, a VictoriaLogsba nem kerul
    def llm_call_add(self, c: dict[str, Any]) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO llm_calls (id, ts, kind, model, endpoint, system, user, answer) VALUES (?,?,?,?,?,?,?,?)",
                            (c["id"], now_iso(), c["kind"], c["model"], c["endpoint"], c["system"], c["user"], c["answer"]))
            self.db.commit()

    def llm_call(self, rid: str) -> dict[str, Any] | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM llm_calls WHERE id=?", (rid,)).fetchone()
        return dict(r) if r else None

    def llm_prune(self, keep_days: int) -> int:
        """A keep_days napnal regebbiek torlese; 0 = mind. -> a torolt sorok szama"""
        cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=keep_days)).strftime("%Y-%m-%dT%H:%M:%SZ") if keep_days > 0 else "9999"
        with self.lock:
            n = self.db.execute("DELETE FROM llm_calls WHERE ts < ?", (cutoff,)).rowcount
            self.db.commit()
        return n

    # ---- ujdonsag-eszleles (novelty.py): minta-alapvonal, leletek, allapot. A konfig-verziozashoz nem tartozik.
    def nov_meta(self, k: str, default: str = "") -> str:
        with self.lock:
            r = self.db.execute("SELECT v FROM nov_meta WHERE k=?", (k,)).fetchone()
        return r["v"] if r else default

    def nov_set_meta(self, k: str, v: object) -> None:
        with self.lock:
            self.db.execute("INSERT INTO nov_meta (k, v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))
            self.db.commit()

    def nov_patterns(self, keys: Iterable[str]) -> dict[str, dict[str, Any]]:
        """kulcs -> sor (dict); egy lekerdezesben (a kulcsok szama nagy lehet, ezert darabolva)."""
        out: dict[str, dict[str, Any]] = {}
        keys_l = list(keys)
        with self.lock:
            for i in range(0, len(keys_l), 500):
                part = keys_l[i:i + 500]
                q = "SELECT * FROM nov_patterns WHERE key IN (%s)" % ",".join("?" * len(part))
                for r in self.db.execute(q, part).fetchall():
                    out[r["key"]] = dict(r)
        return out

    def nov_training_rows(self, limit: int = 40000) -> list[dict[str, Any]]:
        """A zaj-tanacsado tanitopeldai: a legutobb latott mintak (host, ident, level, tmpl, source)."""
        with self.lock:
            rs = self.db.execute("SELECT source, host, ident, level, tmpl FROM nov_patterns ORDER BY last_seen DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rs]

    def nov_upsert(self, rows: Iterable[dict[str, Any]]) -> None:
        """rows: dict-ek (key, source, host, ident, level, tmpl, first_seen, last_seen, total, since, last_spike).
        Letezo kulcsnal: az elso latas a kisebb, az utolso a nagyobb, az osszeg novekszik, a tobbi mezo marad."""
        with self.lock:
            self.db.executemany("""
                INSERT INTO nov_patterns (key, source, host, ident, level, tmpl, first_seen, last_seen, total, since, last_spike)
                VALUES (:key,:source,:host,:ident,:level,:tmpl,:first_seen,:last_seen,:total,:since,:last_spike)
                ON CONFLICT(key) DO UPDATE SET
                    first_seen = MIN(first_seen, excluded.first_seen), last_seen = MAX(last_seen, excluded.last_seen),
                    total = total + excluded.total, host = excluded.host, level = excluded.level,
                    since = MIN(since, excluded.since),
                    last_spike = CASE WHEN excluded.last_spike > last_spike THEN excluded.last_spike ELSE last_spike END
            """, rows)
            self.db.commit()

    def nov_rekey(self, fn: Callable[[dict[str, Any]], tuple[str, str]]) -> tuple[int, int]:
        """Az osszes minta ujrakulcsolasa: fn(sor) -> (uj_kulcs, uj_sablon). Az azonos uj kulcsra eso sorok osszevonodnak
        (osszeg, legkorabbi/legkesobbi latas). Egy tranzakcio: hiba eseten semmi sem valtozik. -> (elotte, utana)"""
        with self.lock:
            rows = [dict(r) for r in self.db.execute("SELECT * FROM nov_patterns").fetchall()]
            merged: dict = {}
            for r in rows:
                key, tmpl = fn(r)
                m = merged.get(key)
                if m is None:
                    merged[key] = dict(r, key=key, tmpl=tmpl)
                    continue
                newer = r["last_seen"] > m["last_seen"]
                m.update(total=m["total"] + r["total"], first_seen=min(m["first_seen"], r["first_seen"]),
                         last_seen=max(m["last_seen"], r["last_seen"]), since=min(m["since"], r["since"]),
                         last_spike=max(m["last_spike"], r["last_spike"]))
                if newer:
                    m.update(host=r["host"], level=r["level"])
            try:
                self.db.execute("BEGIN")
                self.db.execute("DELETE FROM nov_patterns")
                self.db.executemany("""INSERT INTO nov_patterns (key, source, host, ident, level, tmpl, first_seen, last_seen, total, since, last_spike)
                                       VALUES (:key,:source,:host,:ident,:level,:tmpl,:first_seen,:last_seen,:total,:since,:last_spike)""",
                                    list(merged.values()))
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise
        return len(rows), len(merged)

    def nov_add_findings(self, items: Iterable[dict[str, Any]]) -> None:
        with self.lock:
            self.db.executemany("""INSERT INTO nov_findings (ts, kind, key, source, host, ident, level, tmpl, hits, baseline)
                                   VALUES (:ts,:kind,:key,:source,:host,:ident,:level,:tmpl,:hits,:baseline)""", items)
            self.db.commit()

    def nov_findings(self, status: str | None = "open", since: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        args: list[Any]
        q, args = "SELECT * FROM nov_findings WHERE 1=1", []
        if status:
            q += " AND status=?"
            args.append(status)
        if since:
            q += " AND ts>=?"
            args.append(since)
        q += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self.lock:
            return [dict(r) for r in self.db.execute(q, args).fetchall()]

    def nov_finding(self, fid: int | str) -> dict[str, Any] | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM nov_findings WHERE id=?", (int(fid),)).fetchone()
        return dict(r) if r else None

    def nov_dismiss(self, fid: int | None = None, actor: str = "system") -> int:
        """Egy lelet (vagy mind) elintezettre allitasa. -> az erintett sorok szama"""
        with self.lock:
            if fid is None:
                cur = self.db.execute("UPDATE nov_findings SET status='dismissed' WHERE status='open'")
            else:
                cur = self.db.execute("UPDATE nov_findings SET status='dismissed' WHERE id=? AND status='open'", (fid,))
            self._audit(actor, "novelty.dismiss", "all" if fid is None else f"finding {fid}")
            self.db.commit()
            return cur.rowcount

    def nov_dismiss_ids(self, ids: Iterable[int | str], actor: str = "system", note: str = "") -> int:
        """A megadott NYITOTT leletek elintezettre allitasa (tomeges). -> az erintett sorok szama"""
        ids_l = [int(i) for i in ids][:500]
        if not ids_l:
            return 0
        with self.lock:
            cur = self.db.execute("UPDATE nov_findings SET status='dismissed' WHERE status='open' AND id IN (%s)" % ",".join("?" * len(ids_l)), ids_l)
            if cur.rowcount:
                self._audit(actor, "novelty.dismiss", (note or f"{cur.rowcount} finding(s)")[:200])
            self.db.commit()
            return cur.rowcount

    def nov_pattern_rows(self, limit: int = 60000) -> list[dict[str, Any]]:
        """A tarolt minta-alapvonal (host, ident, level, tmpl, total): a zajszabaly-javaslatok hatasvizsgalatahoz."""
        with self.lock:
            rs = self.db.execute("SELECT host, ident, level, tmpl, total FROM nov_patterns ORDER BY last_seen DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rs]

    def nov_counts(self) -> dict[str, int]:
        with self.lock:
            p = self.db.execute("SELECT COUNT(*) AS n FROM nov_patterns").fetchone()["n"]
            o = self.db.execute("SELECT COUNT(*) AS n FROM nov_findings WHERE status='open'").fetchone()["n"]
        return {"patterns": p, "open_findings": o}

    def nov_prune(self, keep_since_iso: str, max_patterns: int = 100000, findings_keep_iso: str | None = None,
                  max_findings: int = 500) -> None:
        with self.lock:
            self.db.execute("DELETE FROM nov_patterns WHERE last_seen < ?", (keep_since_iso,))
            self.db.execute("""DELETE FROM nov_patterns WHERE key IN
                               (SELECT key FROM nov_patterns ORDER BY last_seen DESC LIMIT -1 OFFSET ?)""", (max_patterns,))
            if findings_keep_iso:
                self.db.execute("DELETE FROM nov_findings WHERE ts < ?", (findings_keep_iso,))
            # A plafon folott elobb a lezart, aztan az info-szintu, vegul a legregebbi sulyos leletek esnek ki.
            self.db.execute("""DELETE FROM nov_findings WHERE id NOT IN
                               (SELECT id FROM nov_findings
                                ORDER BY status='open' DESC,
                                         level IN ('emerg','alert','crit','err','error','warning') DESC,
                                         id DESC
                                LIMIT ?)""", (max_findings,))
            self.db.commit()

    def nov_autodismiss(self, before_iso: str, severe_levels: Iterable[str]) -> int:
        """A `before_iso`-nal regebbi, nyitott, NEM sulyos leletek lezarasa (a rendszer zarja, az auditban latszik). -> sorok szama"""
        lv = list(severe_levels)
        with self.lock:
            cur = self.db.execute("UPDATE nov_findings SET status='dismissed' WHERE status='open' AND ts < ? AND level NOT IN (%s)"
                                  % ",".join("?" * len(lv)), [before_iso] + lv)
            if cur.rowcount:
                self._audit("system", "novelty.dismiss", f"{cur.rowcount} info finding(s) older than {before_iso} closed automatically")
            self.db.commit()
            return cur.rowcount

    # ---- supervisor (supervisor.py): futasok jelentesei. A konfig-verziozashoz nem tartozik.
    def sup_add_run(self, mode: str, model: str, status: str, secs: float, tokens: int, report: Any, keep: int = 200) -> int | None:
        with self.lock:
            cur = self.db.execute("INSERT INTO sup_runs (ts, mode, model, status, secs, tokens, report) VALUES (?,?,?,?,?,?,?)",
                                  (now_iso(), mode, model, status, round(float(secs), 1), int(tokens), json.dumps(report, ensure_ascii=False)))
            self.db.execute("DELETE FROM sup_runs WHERE id NOT IN (SELECT id FROM sup_runs ORDER BY id DESC LIMIT ?)", (keep,))
            self.db.commit()
            return cur.lastrowid

    def sup_runs(self, limit: int = 20, with_report: bool = True) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM sup_runs ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        out = []
        for r in rows:
            d = {k: r[k] for k in ("id", "ts", "mode", "model", "status", "secs", "tokens")}
            if with_report:
                d["report"] = json.loads(r["report"])
            out.append(d)
        return out

    # ---- audit
    AUDIT_KEEP_DAYS = 400        # az audit-naplo IDO szerint forog (korabban 2000 sor: egy read token kiszorithatta az admin-bejegyzeseket; audit M6)
    AUDIT_MAX_ROWS = 500000      # vedokorlat a tar meretere

    # ---- incidensek: allapot, jegyzet, visszajelzes (maga az incidens a VictoriaLogs pipeline:ai esemenyeiben van)
    INC_STATES = ("open", "acknowledged", "resolved")

    def inc_meta(self, ids: Iterable[str]) -> dict[str, dict[str, Any]]:
        """-> {inc: {state, owner, ts, actor, feedback(dict|None)}} a megadott incidensekre (nincs sor: nincs kulcs = 'open')."""
        ids_l = list(ids)
        out: dict[str, dict[str, Any]] = {}
        with self.lock:
            for i in range(0, len(ids_l), 500):
                part = ids_l[i:i + 500]
                q = f"SELECT * FROM inc_state WHERE inc IN ({','.join('?' * len(part))})"
                for r in self.db.execute(q, part):
                    out[r["inc"]] = {"state": r["state"], "owner": r["owner"], "ts": r["ts"], "actor": r["actor"],
                                     "feedback": json.loads(r["feedback"]) if r["feedback"] else None}
        return out

    def _inc_row(self, inc: str, actor: str) -> sqlite3.Row:
        cur = self.db.execute("SELECT * FROM inc_state WHERE inc=?", (inc,)).fetchone()
        if cur is None:
            self.db.execute("INSERT INTO inc_state (inc, state, owner, ts, actor) VALUES (?, 'open', '', ?, ?)", (inc, now_iso(), actor))
            cur = self.db.execute("SELECT * FROM inc_state WHERE inc=?", (inc,)).fetchone()
        return cur

    def inc_set_state(self, inc: str, state: str, actor: str, owner: str | None = None) -> None:
        if state not in self.INC_STATES:
            raise StoreError(f"state must be one of {', '.join(self.INC_STATES)}")
        with self.lock:
            cur = self._inc_row(inc, actor)
            new_owner = cur["owner"] if owner is None else owner
            self.db.execute("UPDATE inc_state SET state=?, owner=?, ts=?, actor=? WHERE inc=?", (state, new_owner, now_iso(), actor, inc))
            body = {"from": cur["state"], "to": state}
            if owner is not None and owner != cur["owner"]:
                body["owner"] = owner
            self.db.execute("INSERT INTO inc_events (inc, ts, actor, kind, body) VALUES (?, ?, ?, 'state', ?)", (inc, now_iso(), actor, json.dumps(body)))
            self._audit(actor, "incident.state", f"{inc}: {cur['state']} -> {state}" + (f", owner {owner}" if "owner" in body else ""))
            self.db.commit()

    def inc_set_state_bulk(self, incs: Iterable[str], state: str, actor: str, owner: str | None = None,
                           note: str = "") -> dict[str, list[str]]:
        """Tobb incidens allapota egy tranzakcioban (pl. egy karbantartas utan). Incidensenkent ugyanaz az idovonal- es audit-bejegyzes, mint
        az egyesevel valtasnal; a mar a cel-allapotban levo (es tulajdonos-valtozas nelkuli) incidens kimarad. Az opcionalis jegyzet minden
        megvaltozott incidensre felkerul. -> {"changed": [...], "unchanged": [...]}"""
        if state not in self.INC_STATES:
            raise StoreError(f"state must be one of {', '.join(self.INC_STATES)}")
        changed: list[str] = []
        unchanged: list[str] = []
        with self.lock:
            for inc in dict.fromkeys(incs):
                cur = self._inc_row(inc, actor)
                new_owner = cur["owner"] if owner is None else owner
                if cur["state"] == state and new_owner == cur["owner"]:
                    unchanged.append(inc)
                    continue
                ts = now_iso()
                self.db.execute("UPDATE inc_state SET state=?, owner=?, ts=?, actor=? WHERE inc=?", (state, new_owner, ts, actor, inc))
                body = {"from": cur["state"], "to": state, "bulk": True}
                if owner is not None and owner != cur["owner"]:
                    body["owner"] = owner
                self.db.execute("INSERT INTO inc_events (inc, ts, actor, kind, body) VALUES (?, ?, ?, 'state', ?)", (inc, ts, actor, json.dumps(body)))
                self._audit(actor, "incident.state", f"{inc}: {cur['state']} -> {state} (bulk)" + (f", owner {owner}" if "owner" in body else ""))
                if note:
                    self.db.execute("INSERT INTO inc_events (inc, ts, actor, kind, body) VALUES (?, ?, ?, 'note', ?)", (inc, ts, actor, json.dumps({"text": note})))
                    self._audit(actor, "incident.note", f"{inc}: {note[:120]}")
                changed.append(inc)
            self.db.commit()
        return {"changed": changed, "unchanged": unchanged}

    def inc_add_note(self, inc: str, text: str, actor: str) -> None:
        with self.lock:
            self._inc_row(inc, actor)
            self.db.execute("INSERT INTO inc_events (inc, ts, actor, kind, body) VALUES (?, ?, ?, 'note', ?)", (inc, now_iso(), actor, json.dumps({"text": text})))
            self._audit(actor, "incident.note", f"{inc}: {text[:120]}")
            self.db.commit()

    def inc_add_recurrence(self, inc: str, body: dict[str, Any], actor: str = "aiops") -> int:
        """Ismetlodo riasztas a (meg nyitott) incidensen (recurrence.py). Az allapotot nem valtoztatja, auditba nem kerul (nem emberi
        muvelet; a VictoriaLogsba a pipeline kulon esemenyt ir). -> az elofordulasok szama az eredetivel egyutt."""
        with self.lock:
            self.db.execute("INSERT INTO inc_events (inc, ts, actor, kind, body) VALUES (?, ?, ?, 'recurrence', ?)",
                            (inc, now_iso(), actor, json.dumps(body)))
            n = self.db.execute("SELECT COUNT(*) FROM inc_events WHERE inc=? AND kind='recurrence'", (inc,)).fetchone()[0]
            self.db.commit()
        return int(n) + 1

    def inc_add_outage(self, inc: str, body: dict[str, Any], actor: str = "aiops") -> None:
        """A kozos leallashoz (outage.py) kesobb csatlakozo riasztas az incidens idovonalan; az allapotot nem valtoztatja, auditba nem kerul."""
        with self.lock:
            self.db.execute("INSERT INTO inc_events (inc, ts, actor, kind, body) VALUES (?, ?, ?, 'outage', ?)", (inc, now_iso(), actor, json.dumps(body)))
            self.db.commit()

    def inc_recurrences(self, ids: Iterable[str]) -> dict[str, dict[str, Any]]:
        """-> {inc: {"count": elofordulasok az eredetivel, "last": az utolso ismetles ideje}} (csak ahol volt ismetles)."""
        ids_l = list(ids)
        out: dict[str, dict[str, Any]] = {}
        with self.lock:
            for i in range(0, len(ids_l), 500):
                part = ids_l[i:i + 500]
                q = (f"SELECT inc, COUNT(*) AS n, MAX(ts) AS last FROM inc_events WHERE kind='recurrence' AND inc IN ({','.join('?' * len(part))}) "
                     "GROUP BY inc")
                for r in self.db.execute(q, part):
                    out[r["inc"]] = {"count": int(r["n"]) + 1, "last": r["last"]}
        return out

    def inc_set_feedback(self, inc: str, fb: dict[str, Any], actor: str) -> None:
        """A legutobbi visszajelzes szamit (a minosegi statisztikaban); a korabbiak az idovonalon maradnak."""
        with self.lock:
            self._inc_row(inc, actor)
            self.db.execute("UPDATE inc_state SET feedback=? WHERE inc=?", (json.dumps(fb), inc))
            self.db.execute("INSERT INTO inc_events (inc, ts, actor, kind, body) VALUES (?, ?, ?, 'feedback', ?)", (inc, now_iso(), actor, json.dumps(fb)))
            self._audit(actor, "incident.feedback", f"{inc}: " + ", ".join(f"{k}={v}" for k, v in fb.items() if k != "comment"))
            self.db.commit()

    def inc_timings(self, since_inc: str) -> dict[str, dict[str, Any]]:
        """MTTA/MTTR alapadatai (2.1): incidensenkent az elso nyugtazas (acknowledged vagy resolved) es - ha most resolved - az utolso
        lezaras ideje, es hogy az tomeges valtas volt-e. since_inc: 'incident-<ISO>' also korlat (az azonosito az incidens ideje)."""
        out: dict[str, dict[str, Any]] = {}
        with self.lock:
            rows = self.db.execute("SELECT e.inc, e.ts, e.body, s.state FROM inc_events e JOIN inc_state s ON s.inc=e.inc "
                                   "WHERE e.kind='state' AND e.inc>=? ORDER BY e.id", (since_inc,)).fetchall()
        for r in rows:
            b = json.loads(r["body"])
            t = out.setdefault(r["inc"], {"ack": None, "ack_bulk": False, "res": None, "res_bulk": False, "state": r["state"]})
            if b.get("to") in ("acknowledged", "resolved") and t["ack"] is None:
                t["ack"], t["ack_bulk"] = r["ts"], bool(b.get("bulk"))
            if b.get("to") == "resolved":
                t["res"], t["res_bulk"] = r["ts"], bool(b.get("bulk"))
            elif b.get("to") == "open":                 # ujranyitas: a korabbi lezaras nem ervenyes
                t["res"], t["res_bulk"] = None, False
        for t in out.values():
            if t["state"] != "resolved":
                t["res"], t["res_bulk"] = None, False
        return out

    def inc_events(self, inc: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM inc_events WHERE inc=? ORDER BY id", (inc,)).fetchall()
        return [{"ts": r["ts"], "actor": r["actor"], "kind": r["kind"], "body": json.loads(r["body"])} for r in rows]

    # ---- visszajatszasok (egy tarolt digest / incidens ujrafuttatasa masik modellel / a mai konfiguracioval)
    REPLAY_KEEP = 200

    def replay_add(self, actor: str, source: str, kind: str, model: str, notes: Any) -> int | None:
        """-> az uj futas azonositoja, vagy None, ha mar fut egy (egyszerre egy: a modellgep terhelese miatt)."""
        with self.lock:
            if self.db.execute("SELECT COUNT(*) FROM replays WHERE status='running'").fetchone()[0]:
                return None
            cur = self.db.execute("INSERT INTO replays (ts, actor, source, kind, model, status, notes) VALUES (?,?,?,?,?, 'running', ?)",
                                  (now_iso(), actor, source, kind, model, json.dumps(notes)))
            self._audit(actor, "replay", f"{source} with model {model}")
            self.db.execute("DELETE FROM replays WHERE id <= (SELECT MAX(id) FROM replays) - ?", (self.REPLAY_KEEP,))
            self.db.commit()
            return cur.lastrowid

    def replay_finish(self, rid: int, result: Any = None, error: str = "") -> None:
        with self.lock:
            self.db.execute("UPDATE replays SET status=?, done_ts=?, error=?, result=? WHERE id=?",
                            ("error" if error else "done", now_iso(), str(error)[:500], json.dumps(result) if result is not None else "", rid))
            self.db.commit()

    def replay_running(self) -> int:
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM replays WHERE status='running'").fetchone()[0]

    @staticmethod
    def _replay(r: sqlite3.Row, with_result: bool = True) -> dict[str, Any]:
        d = {"id": r["id"], "ts": r["ts"], "actor": r["actor"], "source": r["source"], "kind": r["kind"], "model": r["model"],
             "status": r["status"], "done_ts": r["done_ts"], "error": r["error"], "notes": json.loads(r["notes"] or "[]")}
        res = json.loads(r["result"]) if r["result"] else None
        if with_result:
            d["result"] = res
        elif res:
            d["summary"] = {"issues": len(res.get("issues") or []), "skipped": res.get("skipped", ""),
                            "max_severity": max((i.get("severity") for i in res.get("issues") or []),
                                                key=lambda s: ("info", "low", "medium", "high", "critical").index(s)
                                                if s in ("info", "low", "medium", "high", "critical") else -1, default="none"),
                            "secs": res.get("secs")}
        return d

    def replay_list(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM replays ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [self._replay(r, with_result=False) for r in rows]

    def replay_get(self, rid: int | str) -> dict[str, Any] | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM replays WHERE id=?", (int(rid),)).fetchone()
        return self._replay(r) if r else None

    def _audit(self, actor: str, action: str, detail: str) -> None:
        ts = now_iso()
        h = audit_hash(self._audit_last, ts, actor, action, detail)
        cur = self.db.execute("INSERT INTO audit (ts, actor, action, detail, hash) VALUES (?,?,?,?,?)", (ts, actor, action, detail, h))
        self._audit_last = h
        if self.on_audit is not None:
            try:
                self.on_audit({"audit_id": cur.lastrowid, "ts": ts, "actor": actor, "action": action, "detail": detail, "hash": h})
            except Exception:  # noqa: BLE001 - a masolat hibaja nem allithatja meg az audit irasat
                pass
        if time.monotonic() - getattr(self, "_audit_pruned", -1e9) >= 3600:      # a takaritas legfeljebb orankent fut
            self._audit_pruned = time.monotonic()
            cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=self.AUDIT_KEEP_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.db.execute("DELETE FROM audit WHERE ts < ?", (cutoff,))
            self.db.execute("DELETE FROM audit WHERE id <= (SELECT MAX(id) FROM audit) - ?", (self.AUDIT_MAX_ROWS,))

    def count_pending(self, role: str) -> int:
        """Fuggo javaslatok szama egy SZEREPKORBOL (a szerzo 'read' vagy 'read:<cimke>'): a cimke (X-Actor) szabadon valaszthato, ezert a korlat
        a szerepkorre vonatkozik, nem a cimkere (audit M6). COUNT, nem a javaslatok betoltese."""
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM proposals WHERE status = 'pending' AND (author = ? OR author LIKE ?)",
                                   (role, role + ":%")).fetchone()[0]

    def audit(self, actor: str, action: str, detail: str = "") -> None:
        with self.lock:
            self._audit(actor, action, detail)
            self.db.commit()

    def audit_head(self) -> dict[str, Any]:
        """A lanc vege: {id, hash} (ures auditnal id 0) - ezt horgonyozzuk orankent a VictoriaLogsba."""
        with self.lock:
            r = self.db.execute("SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        return {"id": r["id"], "hash": r["hash"]} if r else {"id": 0, "hash": ""}

    def audit_has(self, aid: int | str, h: str) -> bool:
        with self.lock:
            return self.db.execute("SELECT 1 FROM audit WHERE id=? AND hash=?", (int(aid), h)).fetchone() is not None

    def audit_verify(self, last: int | None = None) -> dict[str, Any]:
        """A hash-lanc ellenorzese (az utolso `last` soron, vagy az egeszen). A legregebbi vizsgalt sor a kiindulas: annak hash-et
        elfogadjuk (az ido szerinti forgatas a lanc elejet levagja), minden tovabbit ujraszamolunk. -> {ok, checked, first_id, last_id, broken}"""
        with self.lock:
            q = "SELECT id, ts, actor, action, detail, hash FROM audit"
            rows = (self.db.execute(q + " ORDER BY id DESC LIMIT ?", (int(last),)).fetchall()[::-1] if last
                    else self.db.execute(q + " ORDER BY id").fetchall())
        broken, prev = [], None
        for r in rows:
            if prev is not None and audit_hash(prev, r["ts"], r["actor"], r["action"], r["detail"]) != r["hash"]:
                broken.append(r["id"])
            prev = r["hash"]
        return {"ok": not broken, "checked": len(rows), "first_id": rows[0]["id"] if rows else 0,
                "last_id": rows[-1]["id"] if rows else 0, "broken": broken[:20]}

    def audit_list(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.db.execute("SELECT ts, actor, action, detail FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
