"""Issuer service: the "government" (DMV, bank) that checks age once and hands out blind-signed tokens.

Endpoints
    GET  /keys     public key directory: {"2026-12": "<hex pk>", ...}
    GET  /params   {"batch_size": N}
    POST /enroll   {"user_id", "password", "birthdate": "YYYY-MM-DD"}   (the stand-in for an ID check)
    POST /issue    {"user_id", "password", "epoch", "blinded": [hex, ...]}  -> {"signatures": [hex, ...]}

Rules for /issue
    * the account holder must be 18+ on max(today, first day of the epoch): tokens can only be
      spent after they're issued and inside their epoch, so that's the earliest moment one can be used
    * the epoch must be the current or the next month (the wallet may fetch early)
    * exactly BATCH_SIZE blinded points, so the batch size doesn't reveal how much someone browses
    * one batch per account per epoch

The ID check is FAKE: the user types a birthdate. Never put a real ID into this demo.

The issuer keeps a log of everything it sees (issuance_log.jsonl). A real issuer
might promise not to, but this design assumes it does anyway: the attack
scripts give that log to an adversary to show it can't link tokens.
"""

import hashlib
import hmac
import json
import os
import secrets
import threading
from datetime import date, datetime, timezone

from flask import Flask, jsonify, request

from .blind_bls import IssuerKey
from .token import TokenFormatError, check_epoch, current_epoch, next_epoch

BATCH_SIZE = 30
ADULT_AGE = 18


def age_on(birthdate: date, day: date) -> int:
    return day.year - birthdate.year - ((day.month, day.day) < (birthdate.month, birthdate.day))


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)


class IssuerState:
    """Accounts and per-epoch keys, saved as JSON files in state_dir. One lock: this is a demo, not a bank."""

    def __init__(self, state_dir: str):
        os.makedirs(state_dir, exist_ok=True)
        self.dir = state_dir
        self.lock = threading.Lock()
        self.accounts = self._load("accounts.json")
        self.keys = {e: IssuerKey(int(s, 16)) for e, s in self._load("issuer_keys.json").items()}

    def _path(self, name):
        return os.path.join(self.dir, name)

    def _load(self, name):
        try:
            with open(self._path(name)) as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

    def _save(self, name, data):
        tmp = self._path(name + ".tmp")
        with open(tmp, "w") as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, self._path(name))  # atomic, so a crash can't leave a half-written file

    def key_for(self, epoch: str) -> IssuerKey:
        """Return the key for an epoch, creating it on first use. Call with the lock held."""
        if epoch not in self.keys:
            self.keys[epoch] = IssuerKey.generate()
            # Secret keys stored as plain JSON: fine for a demo, an HSM in real life.
            self._save("issuer_keys.json", {e: "%x" % k.secret for e, k in self.keys.items()})
        return self.keys[epoch]

    def log(self, event: dict):
        event["time"] = datetime.now(timezone.utc).isoformat()
        with open(self._path("issuance_log.jsonl"), "a") as f:
            f.write(json.dumps(event) + "\n")


def create_app(state_dir: str = "state/issuer", today=None, batch_size: int = BATCH_SIZE) -> Flask:
    """`today` lets tests fix the date: a function returning a date."""
    today = today or (lambda: datetime.now(timezone.utc).date())
    state = IssuerState(state_dir)
    app = Flask(__name__)

    def this_epoch():
        return current_epoch(datetime(*today().timetuple()[:3], tzinfo=timezone.utc))

    def error(message, status=400):
        return jsonify(error=message), status

    def authenticate(body):
        account = state.accounts.get(str(body.get("user_id", "")))
        password = str(body.get("password", ""))
        if account is None:
            _hash_password(password, b"0" * 16)  # same work either way, so timing doesn't reveal which accounts exist
            return None
        expected = bytes.fromhex(account["password_hash"])
        if not hmac.compare_digest(_hash_password(password, bytes.fromhex(account["salt"])), expected):
            return None
        return account

    @app.get("/keys")
    def keys():
        with state.lock:
            epoch = this_epoch()
            for e in (epoch, next_epoch(epoch)):  # publish next month's key early so wallets can refresh ahead
                state.key_for(e)
            return jsonify({e: k.public.hex() for e, k in sorted(state.keys.items())})

    @app.get("/params")
    def params():
        return jsonify(batch_size=batch_size)

    @app.post("/enroll")
    def enroll():
        body = request.get_json(silent=True) or {}
        user_id, password = body.get("user_id"), body.get("password")
        if not isinstance(user_id, str) or not user_id or not isinstance(password, str) or len(password) < 8:
            return error("user_id and a password of at least 8 characters are required")
        try:
            birthdate = date.fromisoformat(str(body.get("birthdate")))
        except ValueError:
            return error("birthdate must be YYYY-MM-DD")
        if birthdate > today():
            return error("birthdate is in the future")
        with state.lock:
            if user_id in state.accounts:
                return error("account already exists", 409)
            salt = secrets.token_bytes(16)
            state.accounts[user_id] = {
                "birthdate": birthdate.isoformat(),
                "salt": salt.hex(),
                "password_hash": _hash_password(password, salt).hex(),
                "issued_epochs": [],
            }
            state._save("accounts.json", state.accounts)
            state.log({"event": "enroll", "user_id": user_id})
        return jsonify(user_id=user_id, adult=age_on(birthdate, today()) >= ADULT_AGE), 201

    @app.post("/issue")
    def issue():
        body = request.get_json(silent=True) or {}
        account = authenticate(body)
        if account is None:
            return error("bad user_id or password", 401)

        try:
            epoch = check_epoch(body.get("epoch"))
        except TokenFormatError as e:
            return error(str(e))
        now = this_epoch()
        if epoch not in (now, next_epoch(now)):
            return error("can only issue for %s or %s" % (now, next_epoch(now)))

        # Earliest day any of these tokens could be spent: today for this month, the 1st for next month.
        first_use = max(today(), date(*map(int, epoch.split("-")), 1))
        if age_on(date.fromisoformat(account["birthdate"]), first_use) < ADULT_AGE:
            return error("not %d+ on %s" % (ADULT_AGE, first_use), 403)

        blinded = body.get("blinded")
        if not isinstance(blinded, list) or len(blinded) != batch_size:
            return error("send exactly %d blinded points" % batch_size)
        try:
            points = [bytes.fromhex(b) for b in blinded]
        except (TypeError, ValueError):
            return error("blinded points must be hex")

        with state.lock:
            if epoch in account["issued_epochs"]:
                return error("already issued for %s" % epoch, 409)
            key = state.key_for(epoch)
            try:
                sigs = [key.sign_blinded(p).hex() for p in points]
            except (ValueError, AssertionError) as e:
                # Reject the whole batch, and don't use up the account's epoch on a bad request.
                return error("invalid blinded point: %s" % e)
            account["issued_epochs"].append(epoch)
            state._save("accounts.json", state.accounts)
            state.log({"event": "issue", "user_id": body["user_id"], "epoch": epoch, "blinded": blinded, "signatures": sigs})
        return jsonify(epoch=epoch, signatures=sigs)

    return app


if __name__ == "__main__":
    create_app().run(port=5001)
