"""Blind BLS signatures on BLS12-381 (Boldyreva, PKC 2003).

Arrangement: public keys in G1, signatures and hashed messages in G2
(the "minimal-pubkey-size" variant, because py_ecc implements RFC 9380
hash-to-curve only for G2).

Protocol, for issuer secret key x and public key pk = x*G1:

    holder:   H = hash_to_G2(m)                  m = random 32-byte nonce
              r <- random scalar
              B = r*H                            sent to the issuer
    issuer:   (checks the holder's ID out of band)
              S' = x*B                           sent back
    holder:   S = r^-1 * S' = x*H                the finished token signature
    anyone:   e(S, G1) == e(H, pk)               verify

Why the issuer learns nothing: H is a fixed point of prime order q and
r is uniform in [1, q-1], so B = r*H is a uniformly random non-identity
point of the group. B is independent of m, so the issuer's transcript
says nothing about which (m, S) the holder later shows.

Why tokens can't be forged: making k+1 valid signatures from k issuer
interactions is the "one-more CDH" problem (Boldyreva 2003).
"""

import secrets
from dataclasses import dataclass
from hashlib import sha256

from py_ecc.bls.g2_primitives import (
    G1_to_pubkey,
    G2_to_signature,
    pubkey_to_G1,
    signature_to_G2,
)
from py_ecc.bls.hash_to_curve import hash_to_G2
from py_ecc.fields import optimized_bls12_381_FQ12 as FQ12
from py_ecc.optimized_bls12_381 import (
    G1,
    b2,
    curve_order,
    is_inf,
    is_on_curve,
    multiply,
    neg,
    final_exponentiate,
    pairing,
)

# Domain separation tag (RFC 9380 section 3.1): a hash used only for this protocol.
DST = b"ANON-AGE-AUTH-V01-CS01-with-BLS12381G2_XMD:SHA-256_SSWU_RO_"

NONCE_LEN = 32


def _random_scalar() -> int:
    """Uniform scalar in [1, q-1]."""
    return secrets.randbelow(curve_order - 1) + 1


def _hash_message(message: bytes):
    return hash_to_G2(message, DST, sha256)


def _check_g2(point) -> None:
    """Reject points that are off the curve, the identity, or outside the prime-order subgroup.

    Without this check a malicious peer could send a point of small order.
    Multiplying it by a secret key would then leak the key modulo that small order
    (a small-subgroup attack).
    """
    if is_inf(point):
        raise ValueError("point is the identity")
    if not is_on_curve(point, b2):
        raise ValueError("point is not on the curve")
    if not is_inf(multiply(point, curve_order)):
        raise ValueError("point is not in the prime-order subgroup")


# ---------------------------------------------------------------- issuer


@dataclass(frozen=True)
class IssuerKey:
    secret: int

    @staticmethod
    def generate() -> "IssuerKey":
        return IssuerKey(_random_scalar())

    @property
    def public(self) -> bytes:
        return G1_to_pubkey(multiply(G1, self.secret))

    def sign_blinded(self, blinded: bytes) -> bytes:
        """Sign a blinded point. The issuer never sees the message being signed."""
        point = signature_to_G2(blinded)
        _check_g2(point)
        return G2_to_signature(multiply(point, self.secret))


# ---------------------------------------------------------------- holder


@dataclass(frozen=True)
class BlindingState:
    """What the holder keeps between sending a request and finishing the token. Never sent anywhere."""

    nonce: bytes
    r: int


def blind(nonce: bytes = None):
    """Start a token request. Returns (state to keep, blinded point to send)."""
    if nonce is None:
        nonce = secrets.token_bytes(NONCE_LEN)
    r = _random_scalar()
    blinded = multiply(_hash_message(nonce), r)
    return BlindingState(nonce, r), G2_to_signature(blinded)


def unblind(state: BlindingState, blind_sig: bytes, issuer_pk: bytes) -> bytes:
    """Finish a token and check it.

    The holder verifies here so that a misbehaving issuer (one using a wrong key or
    returning garbage) is caught right away, not when the token is spent.
    """
    point = signature_to_G2(blind_sig)
    _check_g2(point)
    r_inv = pow(state.r, -1, curve_order)
    sig = G2_to_signature(multiply(point, r_inv))
    if not verify(issuer_pk, state.nonce, sig):
        raise ValueError("issuer returned an invalid signature")
    return sig


# ---------------------------------------------------------------- verifier


def verify(issuer_pk: bytes, nonce: bytes, signature: bytes) -> bool:
    """Check e(S, G1) == e(H(m), pk), computed as one product e(S, -G1) * e(H, pk) == 1."""
    try:
        pk = pubkey_to_G1(issuer_pk)
        sig = signature_to_G2(signature)
        if is_inf(pk):
            return False
        _check_g2(sig)
    except (ValueError, AssertionError):
        return False
    h = _hash_message(nonce)
    product = pairing(sig, neg(G1), final_exponentiate=False) * pairing(
        h, pk, final_exponentiate=False
    )
    return final_exponentiate(product) == FQ12.one()
