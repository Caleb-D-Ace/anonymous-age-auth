"""Run every attack script, print a summary table, and save the full output to attacks/results/.

    python -m attacks.run_all                 # collusion with 10 users
    python -m attacks.run_all --users 30      # collusion with 30 users (tighter statistics, slower)
"""

import argparse
import contextlib
import io
import os
import sys
import time
from datetime import datetime

from . import collusion, forgery, limitations, replay, tagging

RESULTS = os.path.join(os.path.dirname(__file__), "results")


class Tee(io.TextIOBase):
    def __init__(self, *streams):
        self.streams = streams

    def write(self, text):
        for s in self.streams:
            s.write(text)
            s.flush()
        return len(text)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--users", type=int, default=10, help="users in the collusion experiment (default 10; 30 for tighter statistics)")
    ap.add_argument("--seed", type=int, default=465, help="seed for the collusion experiment")
    args = ap.parse_args(argv)

    os.makedirs(RESULTS, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(RESULTS, "run-%s-%dusers.txt" % (stamp, args.users))
    suites = [
        ("1 replay", replay.run),
        ("2 forgery", forgery.run),
        ("3 tagging", tagging.run),
        ("4 collusion", lambda: collusion.run(users=args.users, seed=args.seed)),
        ("5 limitations", limitations.run),
    ]
    summary = []
    with open(path, "w") as log, contextlib.redirect_stdout(Tee(sys.stdout, log)):
        print("Attack suite run %s (collusion: %d users, seed %d)" % (stamp, args.users, args.seed))
        for name, fn in suites:
            start = time.time()
            report = fn()
            summary.append((name, report, time.time() - start))

        print("\n" + "=" * 72 + "\nSUMMARY\n" + "=" * 72)
        print("%-16s %7s %7s %8s" % ("suite", "passed", "total", "time"))
        for name, report, secs in summary:
            passed = sum(1 for c in report.checks if c[1])
            print("%-16s %7d %7d %7.0fs" % (name, passed, len(report.checks), secs))
        all_ok = all(r.ok for _, r, _ in summary)
        print("\n%s" % ("ALL CHECKS PASSED" if all_ok else "SOME CHECKS FAILED: see above"))
        print("(A pass means the defense held, or, for controls and limitations, that the attack worked as expected.)")
    print("Saved to %s" % os.path.relpath(path))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
