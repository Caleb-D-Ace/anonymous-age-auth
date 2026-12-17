"""Shared setup for the attack scripts: an in-memory world with an issuer, verifiers and wallets.

Everything runs in-process through Flask test clients, so runs are fast, reproducible
and need no servers. The services are the real ones from `ageauth/`; only the
transport is different.
"""

import json
import math
import os
import shutil
import tempfile
from datetime import date, datetime, timezone

from ageauth import issuer as issuer_mod
from ageauth import verifier as verifier_mod
from ageauth.wallet import Wallet

TODAY = date(2026, 12, 16)
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
EPOCH = "2026-12"
PASSWORD = "correct horse"


class FlaskTransport:
    """Same interface as wallet.Http, backed by a Flask test client."""

    def __init__(self, app):
        self.app = app
        self.client = app.test_client()

    def get(self, path):
        resp = self.client.get(path)
        return resp.status_code, resp.get_json()

    def post(self, path, body):
        resp = self.client.post(path, json=body)
        return resp.status_code, resp.get_json()


class World:
    """One issuer, any number of verifiers and wallets, all in a temporary directory."""

    def __init__(self, batch_size=5):
        self.dir = tempfile.mkdtemp(prefix="ageauth-attack-")
        self.batch_size = batch_size
        self.issuer_dir = os.path.join(self.dir, "issuer")
        self.issuer_app = issuer_mod.create_app(self.issuer_dir, today=lambda: TODAY, batch_size=batch_size)
        self.issuer = FlaskTransport(self.issuer_app)
        self.keys = {e: bytes.fromhex(pk) for e, pk in self.issuer.get("/keys")[1].items()}
        self._verifiers = 0

    def verifier(self, key_source=None, **kwargs):
        self._verifiers += 1
        path = os.path.join(self.dir, "verifier%d" % self._verifiers)
        kwargs.setdefault("now", lambda: NOW)
        app = verifier_mod.create_app(key_source or self.keys.get, path, **kwargs)
        app.state_dir = path
        return FlaskTransport(app)

    def wallet(self, user, birthdate="1990-05-01", refresh=True, issuer=None, **refresh_kwargs):
        w = Wallet(os.path.join(self.dir, "wallet-%s.json" % user), now=lambda: NOW)
        w.enroll(self.issuer, "in-memory", user, PASSWORD, birthdate)
        if refresh:
            result = w.refresh(issuer or self.issuer, PASSWORD, include_next=False, **refresh_kwargs)
            assert result[EPOCH].startswith("got"), result
        return w

    # What a curious issuer and verifier keep on disk: the adversary's raw material.

    def issuer_log(self):
        return _read_jsonl(os.path.join(self.issuer_dir, "issuance_log.jsonl"))

    def issuer_secret_keys(self):
        with open(os.path.join(self.issuer_dir, "issuer_keys.json")) as f:
            return {e: int(s, 16) for e, s in json.load(f).items()}

    @staticmethod
    def verifier_log(verifier):
        return _read_jsonl(os.path.join(verifier.app.state_dir, "verifier_log.jsonl"))

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def _read_jsonl(path):
    try:
        with open(path) as f:
            return [json.loads(line) for line in f]
    except FileNotFoundError:
        return []


# ---------------------------------------------------------------- reporting


class Report:
    """Collects checks as (name, expected, observed, ok) and prints them as it goes."""

    def __init__(self, title):
        self.title = title
        self.checks = []
        print("\n" + "=" * 72 + "\n" + title + "\n" + "=" * 72)

    def section(self, text):
        print("\n--- %s" % text)

    def note(self, text):
        print("    " + text)

    def check(self, name, ok, expected, observed):
        self.checks.append((name, ok, expected, observed))
        print("    %s %s\n        expected: %s\n        observed: %s" % ("✔" if ok else "✘", name, expected, observed))
        return ok

    def conclude(self, *lines):
        """Print the conclusion only if every check passed; otherwise say which failed."""
        self.section("Conclusion")
        if self.ok:
            for line in lines:
                self.note(line)
        else:
            failed = [c[0] for c in self.checks if not c[1]]
            self.note("NOT CONFIRMED: %d check(s) failed: %s" % (len(failed), "; ".join(failed)))

    @property
    def ok(self):
        return all(c[1] for c in self.checks)


def wilson_interval(successes, n, z=1.96):
    """95% confidence interval for a proportion (Wilson score), used for the collusion accuracy."""
    if n == 0:
        return 0.0, 1.0
    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, center - half), min(1.0, center + half)
