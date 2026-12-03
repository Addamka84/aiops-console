"""P2/8 SSO: a proxy alairt JWT-jenek ellenorzese (sso.py) es a konzol belepese vele (console.py).
Futtatas (a stacks/aiops-console mappabol): python3 -m unittest discover -s tests -p test_sso.py
"""
import json
import os
import sys
import time
import unittest
from unittest import mock
from _base import IsolatedTestCase

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("STATE_FILE", os.path.join(os.environ.get("TEMP", "/tmp"), "aiops-test-state.json"))
os.environ["KNOWN_FILE"] = os.path.join(HERE, "fixtures", "known.json")
sys.path.insert(0, os.path.join(HERE, "..", "src"))

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import console  # noqa: E402
import runtime  # noqa: E402
import sso  # noqa: E402
from store import Store  # noqa: E402

ISS = "https://team.example.com"
AUD = "aud-0123"
HDR = "Cf-Access-Jwt-Assertion"
RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RSA_OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())


def jwk(pub, kid, cls=jwt.algorithms.RSAAlgorithm):
    d = json.loads(cls.to_jwk(pub))
    d.update(kid=kid, use="sig")
    return d


JWKS = {"keys": [jwk(RSA_KEY.public_key(), "k1"), jwk(EC_KEY.public_key(), "e1", jwt.algorithms.ECAlgorithm)]}


def token(email="admin@example.com", key=RSA_KEY, kid="k1", alg="RS256", **over):
    now = int(time.time())
    claims = {"iss": ISS, "aud": [AUD], "exp": now + 600, "iat": now, "nbf": now, "email": email, "sub": "x"}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})


def cfg(**env):
    base = {"SSO_HEADER": HDR, "SSO_JWKS_URL": ISS + "/cdn-cgi/access/certs", "SSO_ISSUER": ISS, "SSO_AUDIENCE": AUD,
            "SSO_ADMIN": "Admin@Example.com", "SSO_OPERATOR": "op@example.com,group:ops", "SSO_READ": "group:viewers",
            "SSO_LOGOUT_URL": "/cdn-cgi/access/logout"}
    base.update(env)
    return sso.load_config({k: v for k, v in base.items() if v is not None})


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class ConfigTests(IsolatedTestCase):
    def test_off_without_header(self):
        self.assertIsNone(sso.load_config({}))

    def test_missing_or_http_jwks_disables_with_error(self):
        with mock.patch.object(sso.core, "log") as lg:
            self.assertIsNone(cfg(SSO_AUDIENCE=None))
            self.assertIsNone(cfg(SSO_JWKS_URL="http://team.example.com/certs"))
        self.assertEqual([c.kwargs["level"] for c in lg.call_args_list], ["error", "error"])

    def test_roles_parsed(self):
        c = cfg()
        self.assertEqual(c.roles["admin"], (frozenset({"admin@example.com"}), frozenset()))
        self.assertEqual(c.roles["operator"], (frozenset({"op@example.com"}), frozenset({"ops"})))
        self.assertEqual(sso.role_for(c, "admin@example.com", []), "admin")
        self.assertEqual(sso.role_for(c, "someone@example.com", ["viewers", "ops"]), "operator")
        self.assertEqual(sso.role_for(c, "someone@example.com", ["viewers"]), "read")
        self.assertIsNone(sso.role_for(c, "someone@example.com", []))
        self.assertIsNone(sso.role_for(c, "", []))


class VerifyTests(IsolatedTestCase):
    def setUp(self):
        self.calls = 0
        self.jwks = JWKS
        self.clock = Clock()

        def fetch(url):
            self.calls += 1
            if isinstance(self.jwks, Exception):
                raise self.jwks
            return json.dumps(self.jwks).encode()
        self.v = sso.Verifier(cfg(), fetch=fetch, clock=self.clock)

    def bad(self, tok, why=None):
        with self.assertRaises(sso.SSOError) as cm:
            self.v.verify(tok)
        if why:
            self.assertIn(why, str(cm.exception))

    def test_valid_rsa_and_ec(self):
        self.assertEqual(self.v.verify(token())["email"], "admin@example.com")
        self.assertEqual(self.v.verify(token(key=EC_KEY, kid="e1", alg="ES256"))["email"], "admin@example.com")
        self.assertEqual(self.calls, 1)     # gyorsitotar

    def test_rejections(self):
        self.bad(token(exp=int(time.time()) - 3600), "ExpiredSignature")
        self.bad(token(aud=["other"]), "InvalidAudience")
        self.bad(token(iss="https://evil.example.com"), "InvalidIssuer")
        self.bad(token(aud=None), "MissingRequiredClaim")
        self.bad(token(exp=None), "MissingRequiredClaim")
        self.bad(token(key=RSA_OTHER), "InvalidSignature")
        self.bad(token(nbf=int(time.time()) + 3600), "ImmatureSignature")
        self.bad("not-a-jwt", "malformed")
        self.bad(token(key=EC_KEY, kid="k1", alg="ES256"), "does not match")

    def test_alg_none_and_hs256_key_confusion(self):
        none = jwt.encode({"iss": ISS, "aud": AUD, "exp": int(time.time()) + 60, "email": "admin@example.com"}, None, algorithm="none",
                          headers={"kid": "k1"})
        self.bad(none, "not allowed")
        hs = jwt.encode({"iss": ISS, "aud": AUD, "exp": int(time.time()) + 60}, "s" * 32, algorithm="HS256", headers={"kid": "k1"})
        self.bad(hs, "not allowed")

    def test_unknown_kid_refreshes_once_per_minute(self):
        self.v.verify(token())
        self.bad(token(kid="new"), "unknown signing key")
        self.assertEqual(self.calls, 1)     # az elso letoltes utan 60 mp-ig nincs ujabb
        self.clock.t += 61
        self.jwks = {"keys": JWKS["keys"] + [jwk(RSA_OTHER.public_key(), "new")]}
        self.assertEqual(self.v.verify(token(kid="new", key=RSA_OTHER))["email"], "admin@example.com")
        self.assertEqual(self.calls, 2)

    def test_jwks_failure_keeps_cache_and_logs(self):
        self.v.verify(token())
        self.clock.t += sso.JWKS_TTL_S + 1
        self.jwks = OSError("down")
        with mock.patch.object(sso.core, "log") as lg:
            self.assertEqual(self.v.verify(token())["email"], "admin@example.com")    # a regi kulcs marad
        self.assertEqual(lg.call_args.kwargs["event"], "sso.jwks.failed")

    def test_no_jwks_at_all(self):
        self.jwks = OSError("down")
        with mock.patch.object(sso.core, "log"):
            self.bad(token(), "unknown signing key")


class ConsoleSsoTests(IsolatedTestCase):
    def setUp(self):
        self.rt = runtime.Runtime(Store())
        self.rt.bootstrap()
        self.v = sso.Verifier(cfg(), fetch=lambda url: json.dumps(JWKS).encode())
        self.c = TestClient(console.create_app(self.rt, tokens={"read": "r-token", "admin": "a-token"}, sso_verifier=self.v))

    def h(self, **kw):
        return {HDR: token(**kw)}

    def test_whoami_sso(self):
        r = self.c.get("/api/v1/whoami", headers=self.h())
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {"role": "admin", "actor": "sso:admin@example.com", "auth": "sso", "logout_url": "/cdn-cgi/access/logout"})
        self.assertEqual(self.c.get("/api/v1/whoami", headers={"Authorization": "Bearer r-token"}).json()["auth"], "token")

    def test_x_actor_ignored_for_sso(self):
        r = self.c.get("/api/v1/whoami", headers=self.h(email="op@example.com") | {"X-Actor": "admin"})
        self.assertEqual(r.json()["actor"], "sso:op@example.com")

    def test_invalid_assertion_401_no_role_403(self):
        self.assertEqual(self.c.get("/api/v1/status", headers=self.h(aud=["x"])).status_code, 401)
        self.assertEqual(self.c.get("/api/v1/status", headers=self.h(email="nobody@example.com")).status_code, 403)
        self.assertEqual(self.c.get("/api/v1/status").status_code, 401)

    def test_role_limits(self):
        viewer = self.h(email="v@example.com", groups=["viewers"])
        self.assertEqual(self.c.get("/api/v1/status", headers=viewer).status_code, 200)
        self.assertEqual(self.c.post("/api/v1/jobs/digest", json={"hours": 1}, headers=viewer | {"X-Aiops-UI": "1"}).status_code, 403)
        op = self.h(email="op@example.com")
        self.assertEqual(self.c.post("/api/v1/jobs/digest", json={"hours": 1}, headers=op | {"X-Aiops-UI": "1"}).status_code, 200)

    def test_csrf_header_required_for_sso_writes(self):
        r = self.c.post("/api/v1/jobs/digest", json={"hours": 1}, headers=self.h())
        self.assertEqual(r.status_code, 403)
        self.assertIn("X-Aiops-UI", r.json()["detail"])
        self.assertEqual(self.c.post("/api/v1/jobs/digest", json={"hours": 1}, headers=self.h() | {"X-Aiops-UI": "1"}).status_code, 200)
        # tokennel nem kell (a token nem megy automatikusan)
        self.assertEqual(self.c.post("/api/v1/jobs/digest", json={"hours": 1}, headers={"Authorization": "Bearer a-token"}).status_code, 200)

    def test_token_wins_and_bad_token_is_not_rescued_by_sso(self):
        self.assertEqual(self.c.get("/api/v1/whoami", headers=self.h() | {"Authorization": "Bearer r-token"}).json()["role"], "read")
        self.assertEqual(self.c.get("/api/v1/whoami", headers=self.h() | {"Authorization": "Bearer wrong"}).status_code, 401)

    def test_failed_assertions_are_rate_limited(self):
        codes = [self.c.get("/api/v1/status", headers=self.h(aud=["x"])).status_code for _ in range(console.AUTH_FAIL_LIMIT + 2)]
        self.assertEqual(codes[-1], 429)

    def test_sso_only_without_tokens(self):
        c = TestClient(console.create_app(self.rt, tokens={"read": "", "admin": ""}, sso_verifier=self.v))
        self.assertEqual(c.get("/api/v1/status", headers=self.h()).status_code, 200)
        self.assertEqual(c.get("/api/v1/status").status_code, 401)

    def test_sso_off_header_ignored(self):
        c = TestClient(console.create_app(self.rt, tokens={"read": "r-token", "admin": "a-token"}))
        self.assertEqual(c.get("/api/v1/status", headers=self.h()).status_code, 401)

    def test_metrics_with_sso(self):
        self.assertEqual(self.c.get("/metrics", headers=self.h()).status_code, 200)


if __name__ == "__main__":
    unittest.main()
