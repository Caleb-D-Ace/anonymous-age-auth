"""Holder wallet: the user's side. Enrolls once, refreshes monthly, spends one fresh token per visit.

    python -m ageauth.wallet enroll --user alice --birthdate 1990-05-01
    python -m ageauth.wallet refresh
    python -m ageauth.wallet list
    python -m ageauth.wallet spend            # sends a token to the verifier site
    python -m ageauth.wallet token            # prints a token to paste into the browser form

Passwords are prompted for, or read from AGEAUTH_PASSWORD (for scripts).

What the wallet protects:
  * Blinding: the nonces and blinding factors are made here and never leave
    this device. The issuer only ever sees blinded points.
  * Key consistency (anti-tagging): the issuer's per-epoch key is pinned the
    first time it's seen, and a later change aborts. With --mirror, the key is
    also compared against another party's view (e.g. a verifier's /issuer-keys),
    so an issuer that shows one user a special key gets caught.
  * Every signature from the issuer is checked as it's unblinded, so a cheating
    issuer is caught at refresh time, not at a website.
  * A token is deleted from the wallet *before* it is sent. Sending the same
    token twice would let sites link the two visits, so a failed send costs a
    token rather than risking reuse.
"""

import argparse
import getpass
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .token import Token, current_epoch, finish, next_epoch, request

DEFAULT_WALLET = "state/wallet.json"
DEFAULT_ISSUER = "http://127.0.0.1:5001"
DEFAULT_VERIFIER = "http://127.0.0.1:5002"


class WalletError(Exception):
    pass


class KeyConsistencyError(WalletError):
    """The issuer's key for an epoch differs between what we were shown and what someone else sees: a tagging attempt."""


# ---------------------------------------------------------------- transport


class Http:
    """Tiny JSON-over-HTTP client. Returns (status, parsed JSON) and never raises on 4xx."""

    def __init__(self, base_url: str):
        self.base = base_url.rstrip("/")

    def _send(self, req):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.load(resp)
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.load(e)
            except ValueError:
                return e.code, {"error": e.reason}
        except urllib.error.URLError as e:
            raise WalletError("can't reach %s: %s" % (self.base, e.reason))

    def get(self, path):
        return self._send(urllib.request.Request(self.base + path, headers={"Accept": "application/json"}))

    def post(self, path, body):
        data = json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        return self._send(urllib.request.Request(self.base + path, data=data, headers=headers))


# ---------------------------------------------------------------- wallet


class Wallet:
    def __init__(self, path: str, now=None):
        self.path = path
        self.now = now or (lambda: datetime.now(timezone.utc))
        try:
            with open(path) as f:
                self.data = json.load(f)
        except FileNotFoundError:
            self.data = {"issuer": None, "user_id": None, "keys": {}, "issued": [], "tokens": {}}

    def save(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        tmp = self.path + ".tmp"
        # 0600: tokens are bearer credentials; anyone who reads this file can spend them.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f, indent=1)
        os.replace(tmp, self.path)

    # -- enrollment and refresh

    def enroll(self, issuer: Http, issuer_url: str, user_id: str, password: str, birthdate: str) -> dict:
        status, body = issuer.post("/enroll", {"user_id": user_id, "password": password, "birthdate": birthdate})
        if status != 201:
            raise WalletError("enroll failed: %s" % body.get("error", status))
        self.data.update(issuer=issuer_url, user_id=user_id)
        self.save()
        return body

    def check_keys(self, issuer: Http, mirrors=()) -> dict:
        """Fetch the issuer's directory, compare it with pinned keys and with every mirror, then pin it."""
        status, published = issuer.get("/keys")
        if status != 200:
            raise WalletError("couldn't fetch issuer keys")
        for name, mirror in mirrors:
            status, seen = mirror.get("/issuer-keys")
            if status != 200:
                raise WalletError("couldn't fetch keys from mirror %s" % name)
            for epoch in set(seen) & set(published):
                if seen[epoch] != published[epoch]:
                    raise KeyConsistencyError(
                        "issuer showed us a different %s key than %s sees: possible tagging attack" % (epoch, name)
                    )
        pinned = self.data["keys"]
        for epoch, pk in published.items():
            if pinned.setdefault(epoch, pk) != pk:
                raise KeyConsistencyError("issuer changed its %s key since we last saw it" % epoch)
        self.save()
        return pinned

    def refresh(self, issuer: Http, password: str, mirrors=(), include_next: bool = True) -> dict:
        """Fetch a batch for this month (and next month, unless include_next=False) if we haven't yet.

        Returns {epoch: result}.
        """
        if not self.data["user_id"]:
            raise WalletError("not enrolled")
        keys = self.check_keys(issuer, mirrors)
        status, params = issuer.get("/params")
        if status != 200:
            raise WalletError("couldn't fetch issuer parameters")
        batch_size = params["batch_size"]

        results = {}
        epoch = current_epoch(self.now())
        for e in (epoch, next_epoch(epoch)) if include_next else (epoch,):
            if e in self.data["issued"]:
                results[e] = "already have"
                continue
            if e not in keys:
                results[e] = "issuer has no key yet"
                continue
            pending, blinded = zip(*(request(e) for _ in range(batch_size)))
            status, body = issuer.post("/issue", {
                "user_id": self.data["user_id"],
                "password": password,
                "epoch": e,
                "blinded": [b.hex() for b in blinded],
            })
            if status == 403:
                results[e] = "refused: %s" % body.get("error")
                continue
            if status == 409:  # the issuer says we already got this batch (maybe from another device)
                self.data["issued"].append(e)
                results[e] = "issuer says already issued"
                continue
            if status != 200:
                raise WalletError("issue failed: %s" % body.get("error", status))
            sigs = body.get("signatures", [])
            if len(sigs) != batch_size:
                raise WalletError("issuer returned %d signatures for %d requests" % (len(sigs), batch_size))
            pk = bytes.fromhex(keys[e])
            try:
                tokens = [finish(p, bytes.fromhex(s), pk) for p, s in zip(pending, sigs)]
            except ValueError:
                raise WalletError("issuer returned a signature that doesn't verify under its published %s key" % e)
            self.data["issued"].append(e)
            self.data["tokens"].setdefault(e, []).extend(t.encode() for t in tokens)
            results[e] = "got %d tokens" % len(tokens)
        self.prune()
        self.save()
        return results

    # -- spending

    def prune(self):
        """Drop tokens from past months; nobody will accept them."""
        epoch = current_epoch(self.now())
        for e in [e for e in self.data["tokens"] if e < epoch]:
            del self.data["tokens"][e]

    def counts(self) -> dict:
        return {e: len(t) for e, t in sorted(self.data["tokens"].items())}

    def take(self) -> Token:
        """Remove and return one token for the current month. It's gone from the wallet before anyone sees it."""
        self.prune()
        epoch = current_epoch(self.now())
        available = self.data["tokens"].get(epoch, [])
        if not available:
            raise WalletError("no tokens left for %s; run `refresh`" % epoch)
        token = available.pop()
        self.save()
        return Token.decode(token)

    def spend(self, verifier: Http):
        token = self.take()
        status, body = verifier.post("/enter", {"token": token.encode()})
        return status == 200, body.get("reason", status)


# ---------------------------------------------------------------- CLI


def _password():
    return os.environ.get("AGEAUTH_PASSWORD") or getpass.getpass("Issuer password: ")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m ageauth.wallet", description="Anonymous age-token wallet")
    ap.add_argument("--wallet", default=DEFAULT_WALLET, help="wallet file (default %(default)s)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("enroll", help="create an account with the issuer (one-time 'ID check')")
    p.add_argument("--user", required=True)
    p.add_argument("--birthdate", required=True, help="YYYY-MM-DD (fake data only)")
    p.add_argument("--issuer", default=DEFAULT_ISSUER)

    p = sub.add_parser("refresh", help="get this month's (and next month's) batch")
    p.add_argument("--mirror", action="append", default=[], metavar="URL",
                   help="also compare issuer keys with this site's /issuer-keys (repeatable)")

    sub.add_parser("list", help="show how many tokens you have")

    p = sub.add_parser("spend", help="use one token at the verifier site")
    p.add_argument("--verifier", default=DEFAULT_VERIFIER)

    sub.add_parser("token", help="print one token to paste into a browser (removes it from the wallet)")

    args = ap.parse_args(argv)
    wallet = Wallet(args.wallet)
    try:
        if args.cmd == "enroll":
            body = wallet.enroll(Http(args.issuer), args.issuer, args.user, _password(), args.birthdate)
            print("Enrolled %s (adult today: %s)" % (args.user, body.get("adult")))
        elif args.cmd == "refresh":
            if not wallet.data["issuer"]:
                raise WalletError("not enrolled")
            mirrors = [(url, Http(url)) for url in args.mirror]
            for epoch, result in wallet.refresh(Http(wallet.data["issuer"]), _password(), mirrors).items():
                print("%s: %s" % (epoch, result))
        elif args.cmd == "list":
            counts = wallet.counts()
            if not counts:
                print("No tokens. Run `refresh`.")
            for epoch, n in counts.items():
                print("%s: %d token(s)%s" % (epoch, n, "  (current)" if epoch == current_epoch() else ""))
        elif args.cmd == "spend":
            ok, reason = wallet.spend(Http(args.verifier))
            print(("✔ accepted" if ok else "✘ rejected") + ": %s" % reason)
            return 0 if ok else 1
        elif args.cmd == "token":
            print(wallet.take().encode())
    except WalletError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
