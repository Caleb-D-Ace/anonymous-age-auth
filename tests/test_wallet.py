import os
import stat
from datetime import date, datetime, timezone

import pytest

from ageauth import issuer as issuer_mod
from ageauth import verifier as verifier_mod
from ageauth.wallet import KeyConsistencyError, Wallet, WalletError

TODAY = date(2026, 12, 16)
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
BATCH = 3
PASSWORD = "correct horse"


class FlaskTransport:
    """Same interface as wallet.Http, backed by a Flask test client."""

    def __init__(self, client):
        self.client = client

    def get(self, path):
        resp = self.client.get(path)
        return resp.status_code, resp.get_json()

    def post(self, path, body):
        resp = self.client.post(path, json=body)
        return resp.status_code, resp.get_json()


class FakeMirror:
    def __init__(self, keys):
        self.keys = keys

    def get(self, path):
        return 200, self.keys


@pytest.fixture
def issuer(tmp_path):
    app = issuer_mod.create_app(str(tmp_path / "issuer"), today=lambda: TODAY, batch_size=BATCH)
    return FlaskTransport(app.test_client())


@pytest.fixture
def verifier(tmp_path, issuer):
    keys = {e: bytes.fromhex(pk) for e, pk in issuer.get("/keys")[1].items()}
    app = verifier_mod.create_app(keys.get, str(tmp_path / "verifier"), now=lambda: NOW)
    return FlaskTransport(app.test_client())


@pytest.fixture
def wallet(tmp_path, issuer):
    w = Wallet(str(tmp_path / "wallet.json"), now=lambda: NOW)
    w.enroll(issuer, "http://issuer", "alice", PASSWORD, "1990-05-01")
    return w


def test_refresh_gets_this_and_next_month(wallet, issuer):
    results = wallet.refresh(issuer, PASSWORD)
    assert results == {"2026-12": "got 3 tokens", "2027-01": "got 3 tokens"}
    assert wallet.counts() == {"2026-12": 3, "2027-01": 3}


def test_second_refresh_is_a_no_op(wallet, issuer):
    wallet.refresh(issuer, PASSWORD)
    assert set(wallet.refresh(issuer, PASSWORD).values()) == {"already have"}
    assert wallet.counts() == {"2026-12": 3, "2027-01": 3}


def test_spend_until_empty(wallet, issuer, verifier):
    wallet.refresh(issuer, PASSWORD)
    for _ in range(BATCH):
        ok, reason = wallet.spend(verifier)
        assert ok, reason
    with pytest.raises(WalletError, match="no tokens left"):
        wallet.spend(verifier)
    assert wallet.counts() == {"2026-12": 0, "2027-01": 3}


def test_tokens_survive_reload(wallet, issuer, verifier, tmp_path):
    wallet.refresh(issuer, PASSWORD)
    again = Wallet(wallet.path, now=lambda: NOW)
    assert again.counts() == wallet.counts()
    assert again.spend(verifier)[0]


def test_token_removed_even_if_rejected(wallet, issuer, tmp_path):
    # A verifier that trusts no keys rejects everything; the token must still be gone so it can't be reused.
    picky = verifier_mod.create_app(lambda e: None, str(tmp_path / "picky"), now=lambda: NOW)
    wallet.refresh(issuer, PASSWORD)
    ok, _ = wallet.spend(FlaskTransport(picky.test_client()))
    assert not ok
    assert wallet.counts()["2026-12"] == BATCH - 1


def test_old_tokens_pruned(wallet, issuer):
    wallet.refresh(issuer, PASSWORD)
    wallet.now = lambda: datetime(2027, 1, 2, tzinfo=timezone.utc)
    wallet.prune()
    assert wallet.counts() == {"2027-01": 3}


def test_wallet_file_is_private(wallet, issuer):
    wallet.refresh(issuer, PASSWORD)
    assert stat.S_IMODE(os.stat(wallet.path).st_mode) == 0o600


def test_minor_gets_nothing(tmp_path, issuer):
    w = Wallet(str(tmp_path / "kid.json"), now=lambda: NOW)
    w.enroll(issuer, "http://issuer", "kid", PASSWORD, "2010-01-01")
    assert all(r.startswith("refused") for r in w.refresh(issuer, PASSWORD).values())
    assert w.counts() == {}


def test_wrong_password(wallet, issuer):
    with pytest.raises(WalletError, match="bad user_id or password"):
        wallet.refresh(issuer, "wrong password")


# ------------------------------------------------ key consistency (anti-tagging)


def test_mirror_agreeing_is_fine(wallet, issuer, verifier):
    assert wallet.refresh(issuer, PASSWORD, mirrors=[("verifier", verifier)])["2026-12"] == "got 3 tokens"


def test_mirror_disagreeing_aborts(wallet, issuer):
    _, keys = issuer.get("/keys")
    lying = dict(keys, **{"2026-12": "aa" * 48})
    with pytest.raises(KeyConsistencyError):
        wallet.refresh(issuer, PASSWORD, mirrors=[("other", FakeMirror(lying))])
    assert wallet.counts() == {}


def test_issuer_changing_key_aborts(wallet, issuer):
    wallet.check_keys(issuer)
    wallet.data["keys"]["2026-12"] = "bb" * 48  # pretend we pinned a different key earlier
    with pytest.raises(KeyConsistencyError):
        wallet.refresh(issuer, PASSWORD)


def test_issuer_signing_with_unpublished_key_caught(wallet, issuer, tmp_path):
    # The issuer publishes key A but signs with key B (to tag this user). Unblinding catches it.
    from ageauth.blind_bls import IssuerKey

    class TaggingIssuer:
        rogue = IssuerKey.generate()

        def get(self, path):
            return issuer.get(path)

        def post(self, path, body):
            if path != "/issue":
                return issuer.post(path, body)
            sigs = [self.rogue.sign_blinded(bytes.fromhex(b)).hex() for b in body["blinded"]]
            return 200, {"epoch": body["epoch"], "signatures": sigs}

    with pytest.raises(WalletError, match="doesn't verify"):
        wallet.refresh(TaggingIssuer(), PASSWORD)
    assert wallet.counts() == {}
