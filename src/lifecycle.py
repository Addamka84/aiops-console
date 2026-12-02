"""Hatterszalak kozos leallitasa (P0 3/3).

Minden hosszan futo hurok (aiops-worker, endpoint-check, novelty, supervisor) es az alkalmi munkaszalak
(rules-sync, noise-advisor, replay) ezen at indul. A hurkok `sleep()`-pel varnak, ami a STOP jelzesre azonnal visszater,
igy a `stop_all()` determinisztikusan, `join(timeout)`-tal allitja le oket.

Elesben ebbol lesz a rendezett leallas (SIGTERM, P1); tesztben a szalak varakozas helyett azonnal megallnak.
A modul nem importal semmit a projektbol (az aiops es tarsai importaljak).
"""
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

STOP = threading.Event()
_lock = threading.Lock()
_threads: list[threading.Thread] = []
_wakers: list[threading.Event] = []   # a hurkok sajat ebreszto esemenyei (aiops.WAKE, supervisor.RUN_NOW): leallitaskor ezeket is jelezzuk


def stopping() -> bool:
    return STOP.is_set()


def sleep(seconds: float) -> bool:
    """Varakozas, ami leallitasra azonnal visszater. -> True, ha le kell allni."""
    return STOP.wait(max(0.0, seconds))


def on_stop(event: threading.Event) -> None:
    """Egy esemeny, amin egy hurok var: leallitaskor ezt is jelezzuk, hogy a varakozasbol azonnal kijojjon."""
    with _lock:
        if event not in _wakers:
            _wakers.append(event)


def start(target: Callable[..., object], name: str, args: Iterable[Any] = (), kwargs: Mapping[str, Any] | None = None) -> threading.Thread:
    """Daemon szal inditasa es nyilvantartasba vetele. -> a Thread."""
    t = threading.Thread(target=target, args=args, kwargs=kwargs or {}, daemon=True, name=name)
    with _lock:
        _threads[:] = [x for x in _threads if x.is_alive()]
        _threads.append(t)
    t.start()
    return t


def running() -> list[threading.Thread]:
    with _lock:
        return [t for t in _threads if t.is_alive()]


def stop_all(timeout: float = 10.0) -> list[str]:
    """Jelzi a leallast, felebreszti a varakozo hurkokat, es osszesen legfeljebb `timeout` masodpercig var a szalakra.
    -> a meg futo szalak neve (ures lista = minden leallt). Utana a STOP jelzes ervenyben marad; ujrainditas elott reset()."""
    STOP.set()
    with _lock:
        wakers, threads = list(_wakers), list(_threads)
    for ev in wakers:
        ev.set()
    deadline = time.monotonic() + timeout
    me = threading.current_thread()
    for t in threads:
        if t is not me:
            t.join(max(0.0, deadline - time.monotonic()))
    left = [t.name for t in threads if t.is_alive() and t is not me]
    with _lock:
        _threads[:] = [x for x in _threads if x.is_alive()]
    return left


def reset() -> None:
    """Ujrainditashoz / tesztekhez: a STOP jelzes torlese (a meg futo szalakat nem erinti)."""
    STOP.clear()
