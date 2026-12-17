"""Verifier service: an age-gated website that accepts tokens and learns nothing else.

Endpoints
    GET  /          the gate: a form to paste a token
    GET  /issuer-keys   the issuer keys this site trusts, so wallets can check they were given the same ones
    POST /enter     token in form field "token", or JSON {"token": ...}
                    -> 200 with the restricted page, or 4xx with the reason

Checks, in order, from cheapest to most expensive:
    1. format   Token.decode (length, version, epoch syntax, base64url)
    2. expiry   token.epoch must be the current month
    3. key      a published issuer key exists for that epoch
    4. crypto   the pairing check (about 0.3 s in py_ecc, so it runs after the cheap checks)
    5. replay   spend_id inserted into the spent set; a duplicate means it was already used

The replay check is an atomic SQLite INSERT on a primary key, so two
requests with the same token at the same moment can't both succeed.

Like the issuer, the verifier logs what it sees (verifier_log.jsonl) so
the collusion attack script can give both logs to an adversary.
"""

import html
import json
import os
import sqlite3
import threading
import urllib.request
from datetime import datetime, timezone

from flask import Flask, jsonify, request

from .token import Token, TokenFormatError, current_epoch, next_epoch


class IssuerKeyDirectory:
    """Fetches the issuer's published {epoch: pk} directory and caches it.

    Every verifier and every wallet must see the SAME key for an epoch. If the
    issuer handed out different keys, it could tell users apart by which key
    their tokens verify under (a tagging attack). Here, "same" means "fetched from
    the one published URL"; in production it would be a transparency log.
    """

    def __init__(self, issuer_url: str):
        self.url = issuer_url.rstrip("/") + "/keys"
        self.keys = {}
        self.lock = threading.Lock()

    def __call__(self, epoch: str):
        with self.lock:
            if epoch not in self.keys:
                with urllib.request.urlopen(self.url, timeout=5) as resp:
                    published = json.load(resp)
                for e, pk in published.items():
                    # Keys are append-only: once seen, an epoch's key may not change.
                    if self.keys.setdefault(e, bytes.fromhex(pk)) != bytes.fromhex(pk):
                        raise RuntimeError("issuer changed the key for %s" % e)
            return self.keys.get(epoch)


class SpentSet:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("CREATE TABLE IF NOT EXISTS spent (id BLOB PRIMARY KEY, epoch TEXT)")
        self.lock = threading.Lock()

    def add(self, spend_id: bytes, epoch: str) -> bool:
        """True if newly added, False if it was already spent."""
        with self.lock:
            try:
                self.db.execute("INSERT INTO spent VALUES (?, ?)", (spend_id, epoch))
                return True
            except sqlite3.IntegrityError:
                return False

    def purge_before(self, epoch: str):
        """Old epochs' tokens are expired anyway, so their spent entries can be dropped."""
        with self.lock:
            self.db.execute("DELETE FROM spent WHERE epoch < ?", (epoch,))


PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{title}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem}}
textarea{{width:100%;font-family:monospace}}.bad{{color:#b00020}}.ok{{color:#0a7d32}}</style></head>
<body><h1>{title}</h1>{body}</body></html>"""

GATE = """<p>This site is restricted to adults. Paste an age token from your wallet.
The site learns only that the token is valid; it can't tell who you are.</p>
{message}
<form method="post" action="/enter"><textarea name="token" rows="4"></textarea>
<p><button>Enter</button></p></form>"""


def create_app(key_source, state_dir: str = "state/verifier", now=None, spent=None) -> Flask:
    """`key_source(epoch) -> pk bytes or None`: an IssuerKeyDirectory, or a dict lookup in tests.

    `spent` replaces the spent set (anything with add(spend_id, epoch) -> bool); the replay
    attack script uses it to swap in a deliberately broken one as a control.
    """
    os.makedirs(state_dir, exist_ok=True)
    now = now or (lambda: datetime.now(timezone.utc))
    spent = spent or SpentSet(os.path.join(state_dir, "spent.sqlite"))
    log_path = os.path.join(state_dir, "verifier_log.jsonl")
    app = Flask(__name__)

    def log(event):
        event["time"] = now().isoformat()
        with open(log_path, "a") as f:
            f.write(json.dumps(event) + "\n")

    def check(text):
        """Return (status, reason, token or None)."""
        try:
            token = Token.decode(text.strip())
        except TokenFormatError as e:
            return 400, "malformed token: %s" % e, None
        epoch = current_epoch(now())
        if token.epoch != epoch:
            return 403, "token is for %s, but it's %s" % (token.epoch, epoch), token
        pk = key_source(token.epoch)
        if pk is None:
            return 403, "no issuer key for %s" % token.epoch, token
        if not token.verify(pk):
            return 403, "invalid signature", token
        if not spent.add(token.spend_id, token.epoch):
            return 409, "token already used", token
        return 200, "ok", token

    def wants_json():
        return request.is_json or request.accept_mimetypes.best == "application/json"

    @app.get("/")
    def gate():
        return PAGE.format(title="Age-restricted site", body=GATE.format(message=""))

    @app.get("/issuer-keys")
    def issuer_keys():
        epoch = current_epoch(now())
        found = {e: key_source(e) for e in (epoch, next_epoch(epoch))}
        return jsonify({e: pk.hex() for e, pk in found.items() if pk is not None})

    @app.post("/enter")
    def enter():
        if request.is_json:
            text = (request.get_json(silent=True) or {}).get("token", "")
        else:
            text = request.form.get("token", "")
        status, reason, token = check(text if isinstance(text, str) else "")
        log({
            "event": "verify",
            "result": reason,
            "epoch": token.epoch if token else None,
            "nonce": token.nonce.hex() if token else None,
            "signature": token.signature.hex() if token else None,
        })
        if wants_json():
            return jsonify(ok=status == 200, reason=reason), status
        if status == 200:
            body = '<p class="ok">✔ Age verified. Welcome.</p><p>(Restricted content would be here.)</p>'
            return PAGE.format(title="Welcome", body=body)
        message = '<p class="bad">✘ %s</p>' % html.escape(reason)
        return PAGE.format(title="Age-restricted site", body=GATE.format(message=message)), status

    app.spent = spent  # tests and maintenance scripts use it
    return app


if __name__ == "__main__":
    import sys

    issuer_url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5001"
    create_app(IssuerKeyDirectory(issuer_url)).run(port=5002)
