"""Attack 4: issuer and verifier collude to link spent tokens to users.

Claim: even with the issuer's full log (who requested what, every blinded point,
every blind signature), the verifier's full log (every spent token), and the
issuer's SECRET KEY, an adversary can't match spent tokens to users better than
random guessing (1/N for N users).

Setup: N users each get a batch and spend a few tokens in random order. The
adversary sees only the logs; the ground truth (which user spent which token)
is kept aside for scoring.

Adversary strategies:
  1. exact match     look for any spent signature or message hash in the issuer log
  2. small-r search  assume the wallet's blinding factor r is small (bad randomness):
                     test B == k*H(m) for k = 1..K
  3. issuance order  guess that spending order follows refresh order
  4. timing          guess the user who refreshed most recently before the spend
                     (timestamps are SIMULATED here; see below)

Controls (the defense turned off, to show the experiment can detect linking):
  * no blinding: the wallet uses r = 1, so the issuer sees H(m) itself.
                 Strategies 1 and 2 should then reach 100%.
  * no batching: each user refreshes right before each visit.
                 The timing strategy should then reach ~100%.

Scoring: each strategy gives, for each spent token, a set of candidate users;
the score is P(true user) = 1/|candidates| if the true user is among them, else 0.
Accuracy is the mean over spent tokens. A strategy with no information returns all N
users and scores exactly 1/N. Point guesses are scored 0/1 and get a 95% interval.

About timestamps: the in-process run issues everything first and then spends,
so the real log timestamps say nothing. The timing scenarios therefore assign
simulated times: "batched" = refreshes on Dec 1, spends spread over the month;
"on-demand" = each spend comes seconds after its owner's refresh.

    python -m attacks.collusion               # 10 users (quick)
    python -m attacks.collusion --users 30    # tighter statistics
"""

import argparse
import contextlib
import random

from py_ecc.bls.g2_primitives import G2_to_signature
from py_ecc.optimized_bls12_381 import add

from ageauth import blind_bls
from ageauth.token import Token

from .common import World, Report, wilson_interval


@contextlib.contextmanager
def broken_blinding():
    """Control: make the wallet's blinding factor r = 1, so B = H(m) and nothing is hidden."""
    original = blind_bls._random_scalar
    blind_bls._random_scalar = lambda: 1
    try:
        yield
    finally:
        blind_bls._random_scalar = original


def run_scenario(n_users, spends_per_user, batch, rng, unblinded=False):
    """Issue and spend for real. Returns (adversary_view, ground_truth)."""
    world = World(batch_size=batch)
    try:
        users = ["user%02d" % i for i in range(n_users)]
        ctx = broken_blinding() if unblinded else contextlib.nullcontext()
        with ctx:
            wallets = {u: world.wallet(u) for u in users}
        verifier = world.verifier()

        plan = [u for u in users for _ in range(spends_per_user)]
        rng.shuffle(plan)
        truth = []  # owner of each spent token, in spend order
        for user in plan:
            token = wallets[user].take()
            status, _ = verifier.post("/enter", {"token": token.encode()})
            assert status == 200
            truth.append(user)

        view = {
            "issuer_log": [e for e in world.issuer_log() if e["event"] == "issue"],
            "verifier_log": [e for e in World.verifier_log(verifier) if e["result"] == "ok"],
            "issuer_secret_keys": world.issuer_secret_keys(),  # the adversary has even this
            "users": users,
        }
        return view, truth
    finally:
        world.close()


# ---------------------------------------------------------------- adversary strategies


def _spent_tokens(view):
    return [Token(e["epoch"], bytes.fromhex(e["nonce"]), bytes.fromhex(e["signature"])) for e in view["verifier_log"]]


def exact_match(view):
    """For each token: users whose issuance contained this token's signature or its H(m)."""
    seen = {}
    for e in view["issuer_log"]:
        for value in e["blinded"] + e["signatures"]:
            seen.setdefault(value, set()).add(e["user_id"])
    out = []
    for t in _spent_tokens(view):
        h = G2_to_signature(blind_bls._hash_message(t.message)).hex()
        hits = seen.get(t.signature.hex(), set()) | seen.get(h, set())
        out.append(hits or set(view["users"]))
    return out


def small_r_search(view, max_r=64):
    """For each token: users who sent some B == k*H(m) with 1 <= k <= max_r (catches weak randomness)."""
    owner = {}
    for e in view["issuer_log"]:
        for b in e["blinded"]:
            owner[b] = e["user_id"]
    out = []
    for t in _spent_tokens(view):
        h = blind_bls._hash_message(t.message)
        multiple, hits = h, set()
        for _ in range(max_r):
            enc = G2_to_signature(multiple).hex()
            if enc in owner:
                hits.add(owner[enc])
            multiple = add(multiple, h)
        out.append(hits or set(view["users"]))
    return out


def issuance_order(view):
    """Point guess: the k-th of M spends belongs to the user at the same relative position in refresh order."""
    order = [e["user_id"] for e in view["issuer_log"]]
    m = len(view["verifier_log"])
    return [{order[min(len(order) - 1, i * len(order) // m)]} for i in range(m)]


def timing(refresh_times, spend_times, users):
    """Point guess: the user whose refresh most recently precedes the spend."""
    out = []
    for s in spend_times:
        before = [(t, u) for u, ts in refresh_times.items() for t in ts if t <= s]
        out.append({max(before)[1]} if before else set(users))
    return out


def simulate_times(truth, users, rng, on_demand):
    """Simulated timestamps in seconds since Dec 1 00:00 (see module docstring)."""
    month = 31 * 86400
    if on_demand:
        spend_times = sorted(rng.uniform(86400, month) for _ in truth)
        refresh = {u: [] for u in users}
        for owner, s in zip(truth, spend_times):
            refresh[owner].append(s - rng.uniform(1, 30))  # refresh seconds before each visit
    else:
        refresh = {u: [rng.uniform(0, 86400)] for u in users}  # everyone refreshes on Dec 1
        spend_times = sorted(rng.uniform(86400, month) for _ in truth)
    return refresh, spend_times


def score(guesses, truth):
    probs = [(1 / len(g)) if t in g else 0.0 for g, t in zip(guesses, truth)]
    return sum(probs) / len(probs), probs


# ---------------------------------------------------------------- run


def run(users=10, spends=3, batch=5, seed=465, control=True):
    rng = random.Random(seed)
    report = Report("ATTACK 4: issuer + verifier collusion (linkability)")
    chance = 1 / users
    report.note("%d users, batch of %d, %d spends each = %d spent tokens; chance = 1/%d = %.1f%%"
                % (users, batch, spends, users * spends, users, 100 * chance))
    report.note("Adversary holds: full issuer log, full verifier log, and the issuer's secret key.")

    report.section("Real system (blinding on)")
    view, truth = run_scenario(users, spends, batch, rng)

    def judge(name, guesses, point_guess):
        acc, probs = score(guesses, truth)
        if point_guess:
            lo, hi = wilson_interval(sum(probs), len(probs))
            ok = lo <= chance <= hi
            observed = "%.1f%% (95%% CI %.1f%%–%.1f%%)" % (100 * acc, 100 * lo, 100 * hi)
        else:
            ok = abs(acc - chance) < 1e-9
            observed = "%.1f%%" % (100 * acc) + (" (exactly chance: no candidate was ever ruled out)" if ok else "")
        report.check(name, ok, "≈ chance (%.1f%%)" % (100 * chance), observed)
        return acc

    judge("exact match", exact_match(view), False)
    judge("small-r search (k ≤ 64)", small_r_search(view), False)
    judge("issuance order", issuance_order(view), True)
    refresh, spend_times = simulate_times(truth, view["users"], rng, on_demand=False)
    judge("timing, batched refresh (simulated times)", timing(refresh, spend_times, view["users"]), True)

    if control:
        c_users = min(users, 10)
        report.section("Controls: defenses turned off (these attacks SHOULD succeed)")
        report.note("Control: no blinding (wallet uses r = 1), %d users" % c_users)
        c_view, c_truth = run_scenario(c_users, spends, batch, rng, unblinded=True)
        for name, guesses in [("exact match", exact_match(c_view)), ("small-r search", small_r_search(c_view))]:
            acc, _ = score(guesses, c_truth)
            report.check("control, no blinding: " + name, acc == 1.0, "100% (linking detected)", "%.1f%%" % (100 * acc))

        report.note("Control: no batching (refresh seconds before each visit), using the main run's tokens")
        refresh, spend_times = simulate_times(truth, view["users"], rng, on_demand=True)
        acc, _ = score(timing(refresh, spend_times, view["users"]), truth)
        report.check("control, on-demand refresh: timing", acc > 0.9, "≈100% (linking detected)", "%.1f%%" % (100 * acc))

    report.conclude(
        "With blinding and batched refresh, every strategy scored at chance level, even with the",
        "issuer's secret key. The controls show the same strategies link tokens when blinding or",
        "batching is removed, so the experiment can detect linking when it exists.",
    )
    if not report.ok:
        report.note("(The order and timing strategies are judged by a 95% interval, so a correct system falls")
        report.note("outside it about 1 run in 20 by chance. Rerun with another --seed before concluding anything.)")
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--users", type=int, default=10, help="number of users (default 10; try 30)")
    ap.add_argument("--spends", type=int, default=3, help="tokens each user spends (default 3)")
    ap.add_argument("--batch", type=int, default=5, help="tokens per batch (default 5)")
    ap.add_argument("--seed", type=int, default=465, help="seed for the spend order and simulated times (default %(default)s, for reproducible output)")
    ap.add_argument("--no-control", action="store_true", help="skip the control runs")
    args = ap.parse_args(argv)
    if args.spends > args.batch:
        ap.error("--spends can't exceed --batch")
    report = run(args.users, args.spends, args.batch, args.seed, not args.no_control)
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
