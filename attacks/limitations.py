"""Known limitations, shown rather than just stated. These attacks SUCCEED by design.

1. Token lending: an adult hands a token to a minor. The token is a bearer credential
   with nothing about the holder in it, so the verifier can't tell. This is the
   open problem for every anonymous age-verification system. It can be reduced
   (device-bound keys, rate limits, short expiry), but cryptography alone can't stop it.

2. Cross-site reuse: each verifier keeps its own spent set, so one token can be used
   once at EACH site. An honest wallet never does this (it deletes before sending),
   but a copied or shared token works at every site once. Fixes trade privacy:
   a shared spent registry is a central party that sees visits; binding tokens to a site at
   issuance brings back issuance-time correlation.

    python -m attacks.limitations
"""

from .common import World, Report


def run():
    report = Report("LIMITATIONS: attacks the design does NOT stop (these SHOULD succeed)")
    world = World(batch_size=3)
    try:
        adult = world.wallet("parent", birthdate="1980-03-03")

        report.section("1. Token lending")
        kid = world.wallet("kid", birthdate="2012-06-01", refresh=False)
        refused = kid.refresh(world.issuer, "correct horse", include_next=False)
        report.note("The minor's own refresh: %s" % refused)
        lent = adult.take().encode()  # e.g. texted to the kid
        status, body = world.verifier().post("/enter", {"token": lent})
        report.check("limitation: a minor uses a lent token", status == 200,
                     "accepted (the verifier can't tell who holds it)", "%d %s" % (status, body["reason"]))

        report.section("2. Cross-site reuse of a copied token")
        token = adult.take().encode()
        sites = [world.verifier() for _ in range(3)]
        results = [site.post("/enter", {"token": token})[0] for site in sites]
        again = sites[0].post("/enter", {"token": token})[0]
        report.check("limitation: one token at 3 different sites", results == [200, 200, 200],
                     "accepted at each site once", "statuses %s" % results)
        report.check("...but still only once per site", again == 409, "409 on a second use at site 1", str(again))

        report.conclude(
            "Both work as expected: tokens are bearer credentials, and spent sets are per site.",
            "These are stated limitations in the report, with the mitigations and their privacy costs.",
        )
    finally:
        world.close()
    return report


if __name__ == "__main__":
    raise SystemExit(0 if run().ok else 1)
