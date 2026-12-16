from datetime import datetime, timezone

import pytest

from ageauth.blind_bls import IssuerKey
from ageauth.token import (
    TOKEN_LEN,
    Token,
    TokenFormatError,
    current_epoch,
    finish,
    request,
)

EPOCH = "2026-12"


@pytest.fixture(scope="module")
def issuer():
    return IssuerKey.generate()


@pytest.fixture(scope="module")
def token(issuer):
    pending, blinded = request(EPOCH)
    return finish(pending, issuer.sign_blinded(blinded), issuer.public)


def test_issue_and_verify(issuer, token):
    assert token.epoch == EPOCH
    assert token.verify(issuer.public)


def test_encode_decode_round_trip(issuer, token):
    text = token.encode()
    assert len(token.to_bytes()) == TOKEN_LEN
    assert "=" not in text
    again = Token.decode(text)
    assert again == token and again.verify(issuer.public)


def test_relabeling_epoch_breaks_signature(issuer, token):
    # The epoch is signed: moving a December token to January is detected even under the same key.
    moved = Token("2027-01", token.nonce, token.signature)
    assert not moved.verify(issuer.public)


def test_changing_nonce_breaks_signature(issuer, token):
    flipped = bytes([token.nonce[0] ^ 1]) + token.nonce[1:]
    assert not Token(EPOCH, flipped, token.signature).verify(issuer.public)


def test_spend_id_ignores_signature_bytes(token):
    assert token.spend_id == token.to_bytes()[: len(token.spend_id)]
    assert token.spend_id == Token(token.epoch, token.nonce, b"\x00" * 96).spend_id


def test_tokens_are_unique(issuer):
    a, _ = request(EPOCH)
    b, _ = request(EPOCH)
    assert a.nonce != b.nonce


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b[:-1],                  # too short
        lambda b: b + b"\x00",             # too long
        lambda b: b"\x02" + b[1:],         # unknown version
        lambda b: b[:1] + b"2026-13" + b[8:],  # month 13
        lambda b: b[:1] + b"\xff" * 7 + b[8:],  # not ASCII
    ],
)
def test_malformed_bytes_rejected(token, mutate):
    with pytest.raises(TokenFormatError):
        Token.from_bytes(mutate(token.to_bytes()))


@pytest.mark.parametrize("text", ["", "not base64!", "AAAA", "a+b/"])
def test_malformed_text_rejected(text):
    with pytest.raises(TokenFormatError):
        Token.decode(text)


def test_bad_epoch_rejected_at_request():
    with pytest.raises(TokenFormatError):
        request("December")


def test_current_epoch():
    assert current_epoch(datetime(2026, 1, 31, tzinfo=timezone.utc)) == "2026-01"
