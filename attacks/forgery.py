"""Attack 2: forgery. Make tokens you weren't issued, or attack the issuer's key.

Claim A: a user holding some real tokens can't create a new valid one or alter one.
         (In theory this is one-more-CDH hardness; here every obvious attempt is shown failing.)
Claim B: the issuer rejects blinded points outside the prime-order subgroup.

Control for B: an issuer WITHOUT the subgroup check is attacked for real. BLS12-381's
G2 curve has order h2*r, and the cofactor h2 has small prime factors (13, 23, 2713,
11953, ...). The attacker sends a point T of small order p as a "blinded point".
The unchecked issuer returns x*T, which is one of only p possible points, so
trying all k*T reveals x mod p. Combining several primes with the Chinese Remainder
Theorem recovers part of the secret key.

    python -m attacks.forgery
"""

import secrets
from datetime import datetime, timezone
from hashlib import sha256

from py_ecc.bls.g2_primitives import G2_to_signature, signature_to_G2
from py_ecc.bls.hash_to_curve import hash_to_field_FQ2, hash_to_G2, map_to_curve_G2
from py_ecc.optimized_bls12_381 import G1, Z2, add, b2, curve_order, eq, is_inf, is_on_curve, multiply, pairing

from ageauth import blind_bls
from ageauth.token import Token

from .common import EPOCH, World, Report

# Cofactor of the BLS12-381 G2 curve (IETF draft-irtf-cfrg-pairing-friendly-curves, section 4.2.1).
# Checked at runtime: h2 * r * Q is the identity for a random curve point Q.
H2 = 0x5D543A95414E7F1091D50792876A202CD91DE4547085ABAA68A205B2E5A7DDFA628F1CB4D9E82EF21537E293A6691AE1616EC6E786F0C70CF1C38E31C7238E5
SMALL_PRIMES = [13, 23, 2713, 11953]  # small factors of H2 we brute-force (262069 also divides it; skipped for speed)


def random_curve_point():
    """A point on the G2 curve that is (almost certainly) NOT in the prime-order subgroup: hash-to-curve minus the cofactor clearing."""
    u = hash_to_field_FQ2(secrets.token_bytes(16), 1, b"forgery-demo", sha256)[0]
    q = map_to_curve_G2(u)
    assert is_on_curve(q, b2) and is_inf(multiply(q, H2 * curve_order))
    return q


def point_of_order(p):
    """A point of order exactly p.

    Multiplying by n/p isn't enough: p^2 divides the group order for p = 13 and 23, and the group
    isn't cyclic there, so n/p sends every point to the identity. Instead, remove every factor p
    from n, then multiply by p until one more step would reach the identity.
    """
    m = H2 * curve_order
    while m % p == 0:
        m //= p
    while True:
        t = multiply(random_curve_point(), m)  # order is now a power of p
        if is_inf(t):
            continue
        while not is_inf(multiply(t, p)):
            t = multiply(t, p)
        return t


def unchecked_sign(secret, blinded: bytes) -> bytes:
    """What sign_blinded would be WITHOUT _check_g2. Used only as the control."""
    return G2_to_signature(multiply(signature_to_G2(blinded), secret))


def small_subgroup_attack(sign_oracle):
    """Recover the issuer key modulo prod(SMALL_PRIMES) using only the signing oracle."""
    residues = []
    for p in SMALL_PRIMES:
        t = point_of_order(p)
        response = signature_to_G2(sign_oracle(G2_to_signature(t)))
        guess, k = Z2, 0
        while not eq(guess, response):  # find k with k*T == x*T
            guess, k = add(guess, t), k + 1
            if k > p:
                raise RuntimeError("no match mod %d" % p)
        residues.append((k % p, p))
    m = 1
    for _, p in residues:
        m *= p
    x = sum(r * (m // p) * pow(m // p, -1, p) for r, p in residues) % m  # Chinese Remainder Theorem
    return x, m


def run():
    report = Report("ATTACK 2: forgery (make or alter tokens; attack the issuer key)")
    world = World(batch_size=5)
    try:
        wallet = world.wallet("mallory")
        verifier = world.verifier()
        pk = world.keys[EPOCH]
        real = [wallet.take() for _ in range(3)]

        def attempt(name, token, expect_reason=None):
            status, body = verifier.post("/enter", {"token": token.encode() if isinstance(token, Token) else token})
            ok = status != 200 and (expect_reason is None or expect_reason in body["reason"])
            report.check(name, ok, "rejected" + (" (%s)" % expect_reason if expect_reason else ""),
                         "%d %s" % (status, body["reason"]))

        report.section("Baseline")
        status, _ = verifier.post("/enter", {"token": real[0].encode()})
        report.check("a real token", status == 200, "accepted", str(status))

        report.section("Claim A: making or altering tokens (all should be rejected)")
        nonce = secrets.token_bytes(32)
        attempt("random 96 bytes as the signature", Token(EPOCH, nonce, secrets.token_bytes(96)), "invalid signature")
        attempt("a random valid curve point as the signature",
                Token(EPOCH, nonce, G2_to_signature(hash_to_G2(nonce, b"x", sha256))), "invalid signature")
        attempt("the identity point as the signature", Token(EPOCH, nonce, G2_to_signature(Z2)), "invalid signature")
        flipped = bytes([real[1].nonce[0] ^ 1]) + real[1].nonce[1:]
        attempt("a real token with one nonce bit flipped", Token(EPOCH, flipped, real[1].signature), "invalid signature")
        attempt("a real signature on a new nonce", Token(EPOCH, nonce, real[1].signature), "invalid signature")

        moved = Token("2027-01", real[1].nonce, real[1].signature)
        report.check("relabel the epoch to 2027-01 (checked with both months' keys)",
                     not moved.verify(world.keys["2027-01"]) and not moved.verify(pk),
                     "invalid under both keys", "valid under Jan key: %s, under Dec key: %s"
                     % (moved.verify(world.keys["2027-01"]), moved.verify(pk)))

        january = world.verifier(now=lambda: datetime(2027, 1, 2, tzinfo=timezone.utc))
        status, body = january.post("/enter", {"token": real[2].encode()})
        report.check("a real December token used in January", status == 403 and "token is for" in body["reason"],
                     "rejected (expired)", "%d %s" % (status, body["reason"]))

        other = World(batch_size=5)
        try:
            foreign = other.wallet("eve").take()
        finally:
            other.close()
        attempt("a real token from a different issuer", foreign, "invalid signature")

        report.section("Claim A, algebraic: BLS signatures add up, but the sum isn't a token")
        t1, t2 = real[1], real[2]
        s1, s2 = signature_to_G2(t1.signature), signature_to_G2(t2.signature)
        h1, h2 = blind_bls._hash_message(t1.message), blind_bls._hash_message(t2.message)
        pk_point = multiply(G1, world.issuer_secret_keys()[EPOCH])
        homomorphic = pairing(add(s1, s2), G1) == pairing(add(h1, h2), pk_point)
        report.note("e(S1+S2, G1) == e(H1+H2, pk)? %s: the sum IS a signature, on the point H1+H2..." % homomorphic)
        report.note("...but no message hashes to H1+H2 (hash-to-curve is one-way), so it can't be presented.")
        attempt("S1+S2 presented with nonce 1", Token(EPOCH, t1.nonce, G2_to_signature(add(s1, s2))), "invalid signature")
        attempt("2*S1 presented with nonce 1", Token(EPOCH, t1.nonce, G2_to_signature(multiply(s1, 2))), "invalid signature")

        report.section("Claim B: small-subgroup attack on the issuer")
        t = point_of_order(13)
        blinded = [G2_to_signature(t).hex()] + [
            blind_bls.blind(secrets.token_bytes(40))[1].hex() for _ in range(world.batch_size - 1)
        ]
        world.wallet("mallory2", refresh=False)
        status, body = world.issuer.post("/issue", {"user_id": "mallory2", "password": "correct horse",
                                                    "epoch": EPOCH, "blinded": blinded})
        report.check("real issuer: batch containing a point of order 13", status == 400 and "subgroup" in body["error"],
                     "rejected (not in prime-order subgroup)", "%d %s" % (status, body.get("error")))

        report.section("Control: an issuer WITHOUT the subgroup check (SHOULD leak its key)")
        secret = world.issuer_secret_keys()[EPOCH]
        recovered, modulus = small_subgroup_attack(lambda b: unchecked_sign(secret, b))
        report.note("Sent points of order %s; brute-forced each response." % ", ".join(map(str, SMALL_PRIMES)))
        report.check("control, unchecked issuer: recover x mod %d (~%d bits)" % (modulus, modulus.bit_length()),
                     recovered == secret % modulus,
                     "recovered value == true key mod %d" % modulus,
                     "recovered %d, true %d" % (recovered, secret % modulus))
        report.note("Adding the next factor (262069) would give ~52 bits. The other ~200 bits stay out of reach")
        report.note("of brute force, so the key isn't fully broken here, but any leak of secret-key bits is a")
        report.note("critical bug (on curves with smoother cofactors, the same attack recovers the whole key).")

        report.conclude(
            "Every attempt to make, change, combine or move a token was rejected. The subgroup check",
            "stops an attack that, without it, really extracts part of the issuer's secret key.",
        )
    finally:
        world.close()
    return report


if __name__ == "__main__":
    raise SystemExit(0 if run().ok else 1)
