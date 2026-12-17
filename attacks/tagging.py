"""Attack 3: tagging. A malicious issuer secretly puts one target user under a special key.

Goal of the attacker (issuer + a colluding verifier): recognize the target's visits.
The issuer shows the target a special "tag" key for the month and signs the
target's batch with it. Any token that verifies under the tag key must be the
target's, so the colluding verifier can pick the target's visits out of its log.

Claim: the wallet's key-consistency checks stop this:
  * --mirror: compare the issuer's /keys with an independent public directory
    (a stand-in for a transparency log). A special key shows up as a mismatch.
  * pinning:  once a month's key is seen, any later change aborts.
  * unblind:  every signature is checked against the published key, so signing
    with an *unpublished* key is caught even without a mirror.

Control: the same attack with no mirror. The target is identified.
Limitation shown: if the "mirror" is also run by the attackers, it can lie too.

    python -m attacks.tagging
"""

from ageauth.blind_bls import IssuerKey
from ageauth.token import Token
from ageauth.wallet import KeyConsistencyError, WalletError

from .common import EPOCH, PASSWORD, World, Report

TARGET = "target"
OTHERS = ["user%d" % i for i in range(4)]
SPENDS = 3


class TaggingIssuer:
    """The real issuer as seen by the target (recognized by, say, IP address): a special key, and signing with it."""

    def __init__(self, world, tag_key, publish_tag=True):
        self.world, self.tag_key, self.publish_tag = world, tag_key, publish_tag

    def get(self, path):
        status, body = self.world.issuer.get(path)
        if path == "/keys" and self.publish_tag:
            body = dict(body, **{EPOCH: self.tag_key.public.hex()})
        return status, body

    def post(self, path, body):
        status, resp = self.world.issuer.post(path, body)  # the real issuer still checks age and quota
        if path == "/issue" and status == 200:
            resp = dict(resp, signatures=[self.tag_key.sign_blinded(bytes.fromhex(b)).hex() for b in body["blinded"]])
        return status, resp


class PublicDirectory:
    """An independent party publishing the keys it was given (stand-in for a transparency log)."""

    def __init__(self, keys):
        self.keys = {e: pk.hex() for e, pk in keys.items()}

    def get(self, path):
        return 200, self.keys


class ColludingVerifier:
    """A verifier working with the issuer: accepts the tag key too and flags every token it signed."""

    def __init__(self, world, tag_key):
        self.real = world.verifier()
        self.tag_pk = tag_key.public
        self.flagged = []

    def post(self, path, body):
        token = Token.decode(body["token"])
        if token.epoch == EPOCH and token.verify(self.tag_pk):
            self.flagged.append(token.nonce)
            return 200, {"ok": True, "reason": "ok"}
        return self.real.post(path, body)


def spend_everyone(wallets, verifier):
    """Everyone spends SPENDS tokens; returns {nonce: user} (ground truth, not given to the attacker)."""
    owner = {}
    for _ in range(SPENDS):
        for user, wallet in wallets.items():
            if not wallet.counts().get(EPOCH):
                continue
            token = wallet.take()
            status, _ = verifier.post("/enter", {"token": token.encode()})
            assert status == 200, user
            owner[token.nonce] = user
    return owner


def attack(mirror_factory=None, label=""):
    """Run the attack once. Returns (target got tokens?, error from the wallet, flagged nonces, ground truth)."""
    world = World(batch_size=SPENDS)
    try:
        tag = IssuerKey.generate()
        wallets = {u: world.wallet(u) for u in OTHERS}
        mirrors = [("directory", mirror_factory(world, tag))] if mirror_factory else ()
        target = world.wallet(TARGET, refresh=False)
        error = None
        try:
            target.refresh(TaggingIssuer(world, tag), PASSWORD, mirrors=mirrors, include_next=False)
            wallets[TARGET] = target
        except (KeyConsistencyError, WalletError) as e:
            error = str(e)
        verifier = ColludingVerifier(world, tag)
        owner = spend_everyone(wallets, verifier)
        return error, verifier.flagged, owner
    finally:
        world.close()


def run():
    report = Report("ATTACK 3: tagging (issuer singles out one user with a special key)")
    report.note("%d ordinary users and 1 target; everyone spends %d tokens at a colluding verifier." % (len(OTHERS), SPENDS))

    def identified(flagged, owner):
        hits = [owner[n] for n in flagged]
        return hits.count(TARGET), len(hits) - hits.count(TARGET)

    report.section("Control: no mirror check (the attack SHOULD work)")
    error, flagged, owner = attack()
    tp, fp = identified(flagged, owner)
    report.check("control, target identified without a mirror", error is None and tp == SPENDS and fp == 0,
                 "all %d of the target's visits flagged, no one else" % SPENDS,
                 "%d target visits flagged, %d other users flagged" % (tp, fp))

    report.section("Defense: wallet compares keys with an independent public directory (--mirror)")
    error, flagged, owner = attack(lambda world, tag: PublicDirectory(world.keys))
    report.check("target's refresh aborted", error is not None and "tagging" in error,
                 "KeyConsistencyError", error or "no error: refresh succeeded")
    report.check("no visits identified", not flagged, "0 flagged", "%d flagged" % len(flagged))

    report.section("Variant: issuer publishes the normal key but signs with the tag key")
    world = World(batch_size=SPENDS)
    try:
        target = world.wallet(TARGET, refresh=False)
        try:
            target.refresh(TaggingIssuer(world, IssuerKey.generate(), publish_tag=False), PASSWORD, include_next=False)
            observed = "refresh succeeded"
        except WalletError as e:
            observed = str(e)
        report.check("caught while unblinding (no mirror needed)", "doesn't verify" in observed,
                     "WalletError: signature doesn't verify", observed)

        report.section("Variant: issuer switches to a tag key after the target already pinned the real one")
        target.check_keys(world.issuer)  # the target saw the real key earlier
        try:
            target.refresh(TaggingIssuer(world, IssuerKey.generate()), PASSWORD, include_next=False)
            observed = "refresh succeeded"
        except KeyConsistencyError as e:
            observed = str(e)
        report.check("caught by key pinning", "changed" in observed, "KeyConsistencyError: key changed", observed)
    finally:
        world.close()

    report.section("Limitation: the 'mirror' is the colluding verifier, and it lies (the attack SHOULD work)")

    def lying_mirror(world, tag):
        return PublicDirectory(dict(world.keys, **{EPOCH: tag.public}))

    error, flagged, owner = attack(lying_mirror)
    tp, fp = identified(flagged, owner)
    report.check("limitation, lying mirror: target identified", error is None and tp == SPENDS,
                 "target identified (defense needs an honest, independent directory)",
                 "%d target visits flagged" % tp)

    report.conclude(
        "Without a consistency check, a malicious issuer can tag a user and a colluding verifier",
        "identifies every visit. Comparing keys with an independent directory, pinning keys, and",
        "checking each signature at unblind time each stop a version of the attack. The check is",
        "only as good as the directory: real systems use public, append-only transparency logs.",
    )
    return report


if __name__ == "__main__":
    raise SystemExit(0 if run().ok else 1)
