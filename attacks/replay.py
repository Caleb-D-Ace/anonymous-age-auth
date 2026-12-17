"""Attack 1: replay. Spend the same token more than once at one site.

Claim: a token is accepted at most once by a verifier, even when many copies
arrive at the same moment.

Control: the same concurrent burst against a verifier whose spent set is a naive
Python set with check-then-add. A short sleep between the check and the add stands
in for a slow database. Several copies should get through: a race condition (TOCTOU).

Simulating parallel servers: in one Python process, the CPU-bound pairing check runs
one thread at a time (the GIL), so the copies reach the spent set spread over seconds
and rarely collide. A real deployment with several worker processes would verify them in
parallel. To model that fairly, BOTH the real and the naive spent set are wrapped in
`SimultaneousArrival`, which holds every request at a barrier just before the spent-set
step and releases them together.

    python -m attacks.replay
"""

import os
import threading
import time

from ageauth.verifier import SpentSet

from .common import World, Report

BURST = 20


class NaiveSpentSet:
    """Broken on purpose: the check and the add are separate steps, so concurrent requests can both pass."""

    def __init__(self):
        self.seen = set()

    def add(self, spend_id, epoch):
        if spend_id in self.seen:
            return False
        time.sleep(0.05)  # widen the race window, as a slow DB round-trip would
        self.seen.add(spend_id)
        return True


class SimultaneousArrival:
    """Wraps a spent set; the first n add() calls wait for each other, then proceed together."""

    def __init__(self, inner, n=BURST):
        self.inner = inner
        self.barrier = threading.Barrier(n)

    def add(self, spend_id, epoch):
        try:
            self.barrier.wait(timeout=120)
        except threading.BrokenBarrierError:
            pass
        return self.inner.add(spend_id, epoch)


def burst(verifier, token, n=BURST):
    """Send the same token n times at once. Returns the list of HTTP status codes."""
    start = threading.Barrier(n)
    statuses = []
    lock = threading.Lock()

    def send():
        client = verifier.app.test_client()  # one client per thread
        start.wait()
        status = client.post("/enter", json={"token": token}).status_code
        with lock:
            statuses.append(status)

    threads = [threading.Thread(target=send) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return statuses


def run():
    report = Report("ATTACK 1: replay (spend one token many times)")
    world = World(batch_size=5)
    try:
        wallet = world.wallet("alice")

        report.section("Sequential replay")
        verifier = world.verifier()
        token = wallet.take().encode()
        first = verifier.post("/enter", {"token": token})
        second = verifier.post("/enter", {"token": token})
        report.check(
            "same token twice",
            (first[0], second[0]) == (200, 409),
            "200 then 409",
            "%d then %d (%s)" % (first[0], second[0], second[1]["reason"]),
        )

        report.section("Concurrent replay: %d copies reaching the spent set at the same instant" % BURST)
        real = world.verifier(spent=SimultaneousArrival(SpentSet(os.path.join(world.dir, "burst.sqlite"))))
        token = wallet.take().encode()
        statuses = burst(real, token)
        accepted = statuses.count(200)
        report.check("real verifier (SQLite primary key)", accepted == 1, "exactly 1 accepted",
                     "%d accepted, %d rejected as already used" % (accepted, statuses.count(409)))

        report.section("Control: naive check-then-add spent set (SHOULD let copies through)")
        naive = world.verifier(spent=SimultaneousArrival(NaiveSpentSet()))
        token = wallet.take().encode()
        statuses = burst(naive, token)
        accepted = statuses.count(200)
        report.check("control, naive verifier", accepted > 1, "more than 1 accepted (race condition)",
                     "%d of %d accepted" % (accepted, BURST))

        report.conclude(
            "The real spent set accepts each token exactly once, even under a concurrent burst, because",
            "the database enforces uniqueness in one atomic INSERT. The naive version shows the race",
            "this prevents. (Spending at a *different* site is a separate limitation; see limitations.py.)",
        )
    finally:
        world.close()
    return report


if __name__ == "__main__":
    raise SystemExit(0 if run().ok else 1)
