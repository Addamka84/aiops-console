"""P2/8 SSO: egy hitelesito proxy (Cloudflare Access, oauth2-proxy, Authentik, ...) altal alairt JWT ellenorzese.

Alapbol KI (nincs SSO_HEADER). A konzol nem bizik vakon egy felhasznalo-fejlecben: az alairast a kiado JWKS-ebol ellenorzi,
es kotelezo az iss, az aud es az exp. A szerepkor e-mail-listabol (vagy a 'groups' claimbol, ha a proxy atadja) jon.
A tokenes belepes (console.py) ettol fuggetlenul megmarad.

Kornyezeti valtozok:
  SSO_HEADER     a JWT-t hordozo fejlec (Cloudflare Access: Cf-Access-Jwt-Assertion)
  SSO_JWKS_URL   a kiado kulcsai, https (Cloudflare: https://<csapat>.cloudflareaccess.com/cdn-cgi/access/certs)
  SSO_ISSUER     az elvart 'iss' (Cloudflare: https://<csapat>.cloudflareaccess.com)
  SSO_AUDIENCE   az elvart 'aud' (Cloudflare: az Access-alkalmazas AUD tagje); tobb is lehet, vesszovel
  SSO_ADMIN, SSO_OPERATOR, SSO_READ   e-mailek vagy 'group:<nev>' elemek, vesszovel
  SSO_LOGOUT_URL a kijelentkezes cime a UI-nak (Cloudflare: /cdn-cgi/access/logout); opcionalis
"""
import json
import os
import re
import threading
import time
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import jwt

import core

ALGS = ("RS256", "ES256")       # aszimmetrikus csak: HS256-tal a nyilvanos kulcs titokkent lenne hasznalhato (kulcszavaras)
LEEWAY_S = 60                   # oraelteres a proxy es a konzol kozott
JWKS_TTL_S = 3600               # a kulcsok ennyi ideig a gyorsitotarban; ismeretlen 'kid'-nel azonnali frissites
JWKS_MIN_REFRESH_S = 60         # ket letoltes kozott legalabb ennyi: hamis 'kid'-del ne lehessen a kiadot terhelni
JWKS_MAX_BYTES = 65536
JWKS_TIMEOUT_S = 5
ROLE_ORDER = ("admin", "operator", "read")
EMAIL_RX = re.compile(r"[^A-Za-z0-9_.@+-]")


class SSOError(Exception):
    """Ervenytelen vagy nem ellenorizheto SSO-allitas (401)."""


@dataclass
class Config:
    header: str
    jwks_url: str
    issuer: str
    audience: list[str]
    roles: dict[str, tuple[frozenset[str], frozenset[str]]] = field(default_factory=dict)   # szerepkor -> (e-mailek, csoportok)
    logout_url: str = ""


def _split(v: str) -> list[str]:
    return [x.strip() for x in (v or "").split(",") if x.strip()]


def load_config(env: Mapping[str, str] | None = None) -> Config | None:
    """A kornyezetbol. Nincs SSO_HEADER -> None (SSO ki). Hianyos/hibas beallitas -> None + error-naplo (biztonsagos irany: nincs SSO)."""
    env = os.environ if env is None else env
    header = (env.get("SSO_HEADER") or "").strip()
    if not header:
        return None
    vals = {k: (env.get(k) or "").strip() for k in ("SSO_JWKS_URL", "SSO_ISSUER", "SSO_AUDIENCE")}
    missing = [k for k, v in vals.items() if not v]
    if missing:
        core.log(f"sso: disabled, missing {', '.join(missing)}", event="sso.config.invalid", level="error", missing=missing)
        return None
    if not vals["SSO_JWKS_URL"].lower().startswith("https://"):
        core.log("sso: disabled, SSO_JWKS_URL must be https", event="sso.config.invalid", level="error")
        return None
    roles = {}
    for r in ROLE_ORDER:
        items = _split(env.get("SSO_" + r.upper(), ""))
        emails = frozenset(x.lower() for x in items if not x.lower().startswith("group:"))
        groups = frozenset(x[6:].strip() for x in items if x.lower().startswith("group:") and x[6:].strip())
        roles[r] = (emails, groups)
    if not any(e or g for e, g in roles.values()):
        core.log("sso: no SSO_ADMIN / SSO_OPERATOR / SSO_READ set: every SSO user gets 403", event="sso.config.no_roles", level="error")
    return Config(header=header, jwks_url=vals["SSO_JWKS_URL"], issuer=vals["SSO_ISSUER"], audience=_split(vals["SSO_AUDIENCE"]),
                  roles=roles, logout_url=(env.get("SSO_LOGOUT_URL") or "").strip())


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "aiops-console"})
    with urllib.request.urlopen(req, timeout=JWKS_TIMEOUT_S) as r:     # noqa: S310 - https-re korlatozva (load_config)
        data: bytes = r.read(JWKS_MAX_BYTES + 1)
    if len(data) > JWKS_MAX_BYTES:
        raise ValueError("JWKS too large")
    return data


class Verifier:
    def __init__(self, cfg: Config, fetch: Callable[[str], bytes] | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        self.cfg = cfg
        self._fetch = fetch or _fetch
        self._clock = clock
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched = 0.0
        self._last_try: float | None = None
        self._lock = threading.Lock()

    def _refresh(self, force: bool) -> None:
        with self._lock:
            now = self._clock()
            if not force and self._keys and now - self._fetched < JWKS_TTL_S:
                return
            if self._last_try is not None and now - self._last_try < JWKS_MIN_REFRESH_S:
                return
            self._last_try = now
            try:
                doc = json.loads(self._fetch(self.cfg.jwks_url))
                keys = {}
                for k in doc["keys"]:
                    if not isinstance(k, dict) or not k.get("kid") or k.get("use", "sig") != "sig" or k.get("kty") not in ("RSA", "EC"):
                        continue
                    try:
                        keys[str(k["kid"])] = jwt.PyJWK(k)
                    except jwt.PyJWTError:
                        continue
                if not keys:
                    raise ValueError("no usable signing key in the JWKS")
            except (OSError, ValueError, KeyError, TypeError) as e:
                core.log(f"sso: JWKS download failed: {type(e).__name__}: {e}", key="sso_jwks", event="sso.jwks.failed", level="warning",
                         error=type(e).__name__)
                return
            self._keys, self._fetched = keys, now

    def verify(self, token: str) -> dict[str, Any]:
        """-> a claimek; SSOError, ha az allitas nem ervenyes. A kivetel szovege nem tartalmazza a tokent."""
        try:
            head = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise SSOError("malformed assertion") from None
        alg, kid = head.get("alg"), str(head.get("kid") or "")
        if alg not in ALGS:
            raise SSOError(f"algorithm not allowed: {alg!r}")
        self._refresh(False)
        key = self._keys.get(kid)
        if key is None:
            self._refresh(True)
            key = self._keys.get(kid)
        if key is None:
            raise SSOError("unknown signing key")
        if key.algorithm_name != alg:
            raise SSOError("algorithm does not match the key")
        try:
            claims: dict[str, Any] = jwt.decode(token, key.key, algorithms=[alg], audience=self.cfg.audience, issuer=self.cfg.issuer,
                                                leeway=LEEWAY_S, options={"require": ["exp", "iss", "aud"]})
        except jwt.PyJWTError as e:
            raise SSOError(type(e).__name__) from None
        return claims


def identity(claims: Mapping[str, Any]) -> tuple[str, list[str]]:
    """-> (e-mail kisbetusen, csoportok). Az e-mail a 'email' claim (Cloudflare Access, OIDC); a csoportok a 'groups' (ha van)."""
    email = claims.get("email")
    email = email.strip().lower() if isinstance(email, str) else ""
    groups = claims.get("groups")
    return email, [g for g in groups if isinstance(g, str)] if isinstance(groups, list) else []


def role_for(cfg: Config, email: str, groups: list[str]) -> str | None:
    """A legmagasabb szerepkor, amelynek a listajaban az e-mail vagy egy csoport szerepel; nincs -> None (403)."""
    gs = set(groups)
    for r in ROLE_ORDER:
        emails, rgroups = cfg.roles.get(r, (frozenset(), frozenset()))
        if (email and email in emails) or (gs & rgroups):
            return r
    return None


def actor_label(email: str) -> str:
    return EMAIL_RX.sub("", email)[:64] or "unknown"
