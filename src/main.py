#!/usr/bin/env python3
"""aiops-console belepesi pont: szolgaltatas (hatterszal + API) vagy egyszeri futtatas.

  python3 main.py                                   # szolgaltatas: utemezo + sor + REST API (STATUS_PORT)
  python3 main.py --once input|digest|notify-test   # egyszeri futtatas (a tarolt konfiggal)
"""
import argparse
import os
import sys

import aiops
import core
import console
import lifecycle
import runtime
from store import Store


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", choices=["input", "digest", "notify-test"])
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    data_dir = os.environ.get("DATA_DIR", "/data")
    os.makedirs(data_dir, exist_ok=True)
    rt = runtime.Runtime(Store(os.path.join(data_dir, "console.db")))
    if rt.store.schema_warning:
        core.log(f"console database: {rt.store.schema_warning}", event="db.schema.newer", level="warning", schema_version=rt.store.schema_version)
    rt.store.on_audit = aiops.queue_audit       # minden audit-bejegyzes masolata a VictoriaLogsba (a fo ciklus kuldi, P1/6)
    rt.bootstrap()

    if args.once:
        return aiops.run_once(args.once, rt.get_known(), args.hours, args.dry_run)

    import uvicorn
    import noisemodel
    noisemodel.ADVISOR.attach(rt.store)
    lifecycle.start(aiops.service_loop, "aiops-worker", args=(rt.get_known, rt.store))
    try:
        uvicorn.run(console.create_app(rt), host="0.0.0.0", port=core.CFG["STATUS_PORT"], log_level="warning", access_log=False,
                    log_config=core.UVICORN_LOG_CONFIG)   # az uvicorn hibai is a konzol naplo-formatumaban (P1/5)
    finally:
        # Az uvicorn SIGTERM/SIGINT-re rendben leall; utana a hatterszalak is (legfeljebb 10 mp, a Docker stop alapertelmezett ideje alatt).
        report_left_threads(lifecycle.stop_all(timeout=8), core.STATUS)
    return 0


def report_left_threads(left: list[str], status: dict) -> None:
    """Leallaskor a meg futo szalak. Ha csak a munkaszal maradt, mert egy munka fut (pl. hosszu modellhivas), az nem hiba: a munka a
    futas elott a lemezre kerult (P2/9, on_start), ujrainditas utan folytatodik -> info. Minden mas eset warning."""
    if not left:
        return
    running = [j for j in status.get("queue") or [] if j.get("running")]
    if left == ["aiops-worker"] and running:
        j = running[0]
        core.log(f"shutdown: job {j.get('id')} ({j.get('kind')}) interrupted; it is saved in the queue and resumes after restart",
                 event="service.stop.job_interrupted", job_id=j.get("id"), kind=j.get("kind"))
        return
    core.log(f"shutdown: threads still running: {', '.join(left)}", event="service.stop.threads_left", level="warning", threads=", ".join(left))


if __name__ == "__main__":
    sys.exit(main())
