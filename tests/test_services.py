"""End-to-end tests: enroll, issue, unblind, spend at the verifier, using Flask test clients."""

from datetime import date, datetime, timezone

import pytest

from ageauth import issuer as issuer_mod
from ageauth import verifier as verifier_mod
from ageauth.token import Token, finish, request

TODAY = date(2026, 12, 16)
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
BATCH = 3


@pytest.fixture
def issuer(tmp_path):
    app = issuer_mod.create_app(str(tmp_path / "issuer"), today=lambda: TODAY, batch_size=BATCH)
    return app.test_client()


@pytest.fixture
def keys(issuer):
    return {e: bytes.fromhex(pk) for e, pk in issuer.get("/keys").get_json().items()}


@pytest.fixture
def verifier(tmp_path, keys):
    app = verifier_mod.create_app(keys.get, str(tmp_path / "verifier"), now=lambda: NOW)
    return app.test_client()


def enroll(issuer, user="alice", birthdate="1990-05-01"):
    return issuer.post("/enroll", json={"user_id": user, "password": "correct horse", "birthdate": birthdate})


def get_tokens(issuer, keys, user="alice", epoch="2026-12", password="correct horse"):
    pending, blinded = zip(*(request(epoch) for _ in range(BATCH)))
    resp = issuer.post("/issue", json={"user_id": user, "password": password, "epoch": epoch, "blinded": [b.hex() for b in blinded]})
    if resp.status_code != 200:
        return resp, None
    sigs = [bytes.fromhex(s) for s in resp.get_json()["signatures"]]
    return resp, [finish(p, s, keys[epoch]) for p, s in zip(pending, sigs)]


def spend(verifier, token):
    return verifier.post("/enter", json={"token": token if isinstance(token, str) else token.encode()})


# ------------------------------------------------------------ issuer


def test_keys_published_for_this_and_next_month(keys):
    assert set(keys) == {"2026-12", "2027-01"}
    assert keys["2026-12"] != keys["2027-01"]


def test_keys_are_stable(issuer, keys):
    again = {e: bytes.fromhex(pk) for e, pk in issuer.get("/keys").get_json().items()}
    assert again == keys


def test_enroll_and_issue(issuer, keys):
    assert enroll(issuer).status_code == 201
    resp, tokens = get_tokens(issuer, keys)
    assert resp.status_code == 200
    assert all(t.verify(keys["2026-12"]) for t in tokens)


def test_one_batch_per_epoch(issuer, keys):
    enroll(issuer)
    get_tokens(issuer, keys)
    resp, _ = get_tokens(issuer, keys)
    assert resp.status_code == 409


def test_next_month_allowed_month_after_not(issuer, keys):
    enroll(issuer)
    assert get_tokens(issuer, keys, epoch="2027-01")[0].status_code == 200
    blinded = [request("2027-02")[1].hex() for _ in range(BATCH)]
    resp = issuer.post("/issue", json={"user_id": "alice", "password": "correct horse", "epoch": "2027-02", "blinded": blinded})
    assert resp.status_code == 400


def test_minor_refused(issuer, keys):
    enroll(issuer, "kid", "2010-01-01")
    assert get_tokens(issuer, keys, user="kid")[0].status_code == 403


def test_turned_18_earlier_this_month_gets_this_month(issuer, keys):
    # Today is 2026-12-16. Born 2008-12-02: turned 18 two weeks ago, so December tokens are fine.
    enroll(issuer, "bday", "2008-12-02")
    assert get_tokens(issuer, keys, user="bday")[0].status_code == 200


def test_turns_18_later_this_month(tmp_path):
    # Born 2008-12-20. Refused on the 16th, allowed from the 20th; January can be fetched early either way.
    day = {"today": date(2026, 12, 16)}
    app = issuer_mod.create_app(str(tmp_path / "issuer"), today=lambda: day["today"], batch_size=BATCH)
    issuer = app.test_client()
    keys = {e: bytes.fromhex(pk) for e, pk in issuer.get("/keys").get_json().items()}
    enroll(issuer, "bday", "2008-12-20")
    assert get_tokens(issuer, keys, user="bday")[0].status_code == 403
    assert get_tokens(issuer, keys, user="bday", epoch="2027-01")[0].status_code == 200
    day["today"] = date(2026, 12, 20)
    assert get_tokens(issuer, keys, user="bday")[0].status_code == 200


def test_turns_18_next_month_after_the_first(issuer, keys):
    # Born 2009-01-05: still 17 on Jan 1, so January can't be fetched early.
    enroll(issuer, "jan", "2009-01-05")
    assert get_tokens(issuer, keys, user="jan", epoch="2027-01")[0].status_code == 403


def test_wrong_password(issuer, keys):
    enroll(issuer)
    assert get_tokens(issuer, keys, password="wrong password")[0].status_code == 401


def test_wrong_batch_size(issuer):
    enroll(issuer)
    blinded = [request("2026-12")[1].hex() for _ in range(BATCH + 1)]
    resp = issuer.post("/issue", json={"user_id": "alice", "password": "correct horse", "epoch": "2026-12", "blinded": blinded})
    assert resp.status_code == 400


def test_bad_point_rejects_batch_without_using_epoch(issuer, keys):
    enroll(issuer)
    blinded = [request("2026-12")[1].hex() for _ in range(BATCH - 1)] + ["c0" + "00" * 95]  # identity point
    resp = issuer.post("/issue", json={"user_id": "alice", "password": "correct horse", "epoch": "2026-12", "blinded": blinded})
    assert resp.status_code == 400
    assert get_tokens(issuer, keys)[0].status_code == 200  # the account can still get its batch


def test_duplicate_enroll(issuer):
    enroll(issuer)
    assert enroll(issuer).status_code == 409


# ------------------------------------------------------------ verifier


def test_valid_token_accepted_once(issuer, keys, verifier):
    enroll(issuer)
    _, tokens = get_tokens(issuer, keys)
    assert spend(verifier, tokens[0]).status_code == 200
    assert spend(verifier, tokens[0]).status_code == 409  # replay
    assert spend(verifier, tokens[1]).status_code == 200  # other tokens still work


def test_next_month_token_not_yet_valid(issuer, keys, verifier):
    enroll(issuer)
    _, tokens = get_tokens(issuer, keys, epoch="2027-01")
    assert spend(verifier, tokens[0]).status_code == 403


def test_forged_token_rejected(verifier):
    forged = Token("2026-12", b"\x01" * 32, bytes.fromhex("c0" + "00" * 95))
    assert spend(verifier, forged).status_code == 403


def test_token_from_other_issuer_rejected(tmp_path, verifier):
    rogue = issuer_mod.create_app(str(tmp_path / "rogue"), today=lambda: TODAY, batch_size=BATCH).test_client()
    rogue_keys = {e: bytes.fromhex(pk) for e, pk in rogue.get("/keys").get_json().items()}
    enroll(rogue)
    _, tokens = get_tokens(rogue, rogue_keys)
    assert spend(verifier, tokens[0]).status_code == 403


def test_garbage_rejected(verifier):
    assert spend(verifier, "hello").status_code == 400
    assert verifier.post("/enter", json={"token": 42}).status_code == 400


def test_html_form_flow(issuer, keys, verifier):
    enroll(issuer)
    _, tokens = get_tokens(issuer, keys)
    assert b"<form" in verifier.get("/").data
    resp = verifier.post("/enter", data={"token": tokens[0].encode()})
    assert resp.status_code == 200 and b"Age verified" in resp.data
    resp = verifier.post("/enter", data={"token": tokens[0].encode()})
    assert resp.status_code == 409 and b"already used" in resp.data


def test_error_message_is_escaped(verifier):
    resp = verifier.post("/enter", data={"token": "<script>"})
    assert b"<script>" not in resp.data
