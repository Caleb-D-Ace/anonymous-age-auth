import secrets

import pytest
from py_ecc.bls.g2_primitives import G2_to_signature
from py_ecc.optimized_bls12_381 import Z2

from ageauth.blind_bls import IssuerKey, blind, unblind, verify


@pytest.fixture(scope="module")
def issuer():
    return IssuerKey.generate()


@pytest.fixture(scope="module")
def token(issuer):
    state, blinded = blind(secrets.token_bytes(32))
    sig = unblind(state, issuer.sign_blinded(blinded), issuer.public)
    return state.message, sig


def test_round_trip(issuer, token):
    nonce, sig = token
    assert verify(issuer.public, nonce, sig)


def test_wrong_issuer_key_rejected(token):
    nonce, sig = token
    assert not verify(IssuerKey.generate().public, nonce, sig)


def test_tampered_nonce_rejected(issuer, token):
    nonce, sig = token
    assert not verify(issuer.public, bytes([nonce[0] ^ 1]) + nonce[1:], sig)


def test_same_nonce_blinds_differently():
    # Blinding is randomized: the issuer can't spot the same message requested twice.
    nonce = secrets.token_bytes(32)
    _, b1 = blind(nonce)
    _, b2 = blind(nonce)
    assert b1 != b2


def test_blinded_point_is_not_the_final_signature(issuer, token):
    # What the issuer saw (blinded point and its blind signature) never equals what is spent.
    state, blinded = blind(secrets.token_bytes(32))
    blind_sig = issuer.sign_blinded(blinded)
    sig = unblind(state, blind_sig, issuer.public)
    assert sig != blind_sig and verify(issuer.public, state.message, sig)


def test_unblind_detects_wrong_issuer_key(issuer):
    # A cheating issuer signing with a different key (a tagging attack) is caught by the holder.
    rogue = IssuerKey.generate()
    state, blinded = blind(secrets.token_bytes(32))
    with pytest.raises(ValueError):
        unblind(state, rogue.sign_blinded(blinded), issuer.public)


def test_issuer_rejects_identity_point(issuer):
    with pytest.raises(ValueError):
        issuer.sign_blinded(G2_to_signature(Z2))


def test_garbage_signature_rejected(issuer, token):
    nonce, _ = token
    assert not verify(issuer.public, nonce, b"\x00" * 96)
