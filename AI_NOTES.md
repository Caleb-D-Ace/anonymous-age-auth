# AI Implementation Notes

Kept by Claude (Claude Code, model Opus 5.5) as it works on this project. It records the design decisions and their reasons, the mistakes Claude made or caught, side discussions, and plans for later. The goal is an honest record of how the AI did, for part (d) of the report.

Entries are added in order. The human makes the decisions; these notes record what was proposed, what was chosen, and why.

---

## 2026-12-15: Planning and the core

**Two sessions.** Planning started in a Claude Code session opened in the home directory. That session seemed to vanish when the repo was cloned, because VS Code reopened in a different folder and Claude Code lists sessions per folder. It wasn't lost: Claude found it in another location (redacted for security reasons), read it, and continued here. *Lesson: session history in Claude Code is tied to the working folder.*

**Scheme choice: blind BLS (Boldyreva 2003) over BLS12-381.**
- Blind RSA (RFC 9474): rejected because the human has already implemented RSA.
- VOPRF / Privacy Pass tokens: rejected because only the issuer can verify them, so every site visit would contact the issuer.
- Blind Schnorr: rejected because the ROS attack (Benhamouda et al. 2021) breaks it when signing sessions run concurrently.
- BBS anonymous credentials: kept as a stretch goal.

**Library: `py_ecc` 8.0 (pure Python).** It's readable, easy to quote, and needs no compiler. It's slow (about 0.3 s per verify) and **not constant time** (see Limitations).

**Groups swapped from the first plan.** The first plan had signatures in G1. `py_ecc` only implements RFC 9380 hash-to-curve for G2, so the code puts public keys in G1 and signatures in G2, the same arrangement Ethereum uses. The security is the same; signatures are 96 bytes instead of 48.

**Mistakes and checks during the core:**
- ❌ **Claude wrote a garbled last line in `verify()`**: a nonsensical chained conditional comparing against the wrong field type. Claude noticed it right after writing it and fixed it before running anything. It would have failed or behaved unpredictably. *An example of AI code that looks plausible and needs reading.*
- ✅ **Subgroup check confirmed to be real.** The check `multiply(P, curve_order) == identity` is only meaningful if the library *doesn't* reduce the scalar mod the order internally. If it did, `multiply(P, q)` would become `multiply(P, 0)`, the check would pass for every point, and small-subgroup attacks would be possible. Claude read `py_ecc`'s `multiply` source and confirmed it doesn't reduce. *Worth checking in any library.*

## 2026-12-16: Token format

**Format:** `version(1) || epoch(7, "YYYY-MM") || nonce(32) || sig(96)`, 136 bytes, base64url without padding. Decisions:
- **Fixed-length fields, no separators,** so there's exactly one way to read the bytes.
- **The epoch is signed.** A token can't be moved to another month, even if the issuer reused a key.
- **The meaning comes from the key.** One issuer key per (attribute, epoch). Nothing in the token says "18+" or anything about the holder.
- **The spent set is keyed on the signed message (epoch + nonce), not the full token bytes.** Otherwise a signature re-encoded into different bytes could be spent twice.
- **Strict base64 parsing.** ⚠️ Python's `base64.urlsafe_b64decode` silently *drops* invalid characters by default. Claude turned on `validate=True` and added an alphabet check. A lenient parser accepting junk is a classic bug source.

**Monthly epochs and refresh** (question raised by the human): does the user have to prove their age again each month? **No.** Age only goes up, so the user enrolls once. The wallet then fetches a fixed-size batch every month through an account login. The issuer knowing who is refreshing is acceptable: unlinkability is between *issuance* and *spending*, not about hiding identity from the issuer. The leaks that remain, and their fixes:
- Batch size shows usage → **fixed batch size** for everyone.
- Refresh timing shows activity → the **wallet refreshes automatically on the 1st**, even if no tokens were used.
- Issuance time vs. spend time → batches are fetched in advance, long before spending.

Claude also corrected a claim in the README draft: monthly epochs alone don't defeat timing correlation. They make the anonymity set larger; **fetching batches in advance** is what separates issuance time from spending time.

## 2026-12-16: Issuer and verifier services

**Issuer** (`ageauth/issuer.py`, Flask, port 5001): `/keys`, `/enroll`, `/issue`. Decisions:
- **Enroll once, refresh monthly** through an account login (see above). The "ID check" is a typed birthdate; no real IDs.
- ~~**Adult check on the first day of the epoch.**~~ *Replaced; see the age rule fix below.*
- **Current and next epoch only.** Next month's key is published early so wallets can refresh before the month changes.
- **Exactly N blinded points per batch, one batch per epoch.** A batch with any invalid point is rejected whole, and the account *doesn't* use up its epoch, so an honest client with a bug isn't locked out for the month.
- **Equal work for unknown users:** login runs the same PBKDF2 hash even when the account doesn't exist, so response time doesn't reveal which accounts exist.
- **The issuer logs everything it sees on purpose** (`issuance_log.jsonl`). The threat model assumes the issuer is curious; the collusion script will give this log to an adversary.

**Verifier** (`ageauth/verifier.py`, Flask, port 5002): an age-gated page and `/enter`. Decisions:
- **Checks run from cheapest to most expensive:** format → expiry → key lookup → pairing (~0.3 s) → spent set. Garbage is rejected before any expensive work. (A DoS concern remains: valid-looking tokens with bad signatures still cost a pairing each. In production: rate limits.)
- **Spent set = SQLite primary key.** The INSERT is atomic, so two simultaneous requests with the same token can't both succeed. A check-then-insert using a Python `set` would have a race condition.
- **The verifier only records spends *after* the signature checks.** Otherwise an attacker who learned someone's nonce could "use up" their token with a junk signature.
- **The key directory is append-only from the verifier's side:** if the issuer ever serves a different key for an epoch already seen, the verifier refuses. This is a small step toward key transparency against tagging.
- The HTML error message is escaped (tested with `<script>`), since the reason string can include parts of user input.

**Checked:** Claude confirmed that `py_ecc` raises `ValueError` for every invalid point encoding tried (random bytes, invalid flags, x not on curve, wrong length). The issuer catches that, so malformed input gets a 400, not a server crash.

**Tests:** 43 passing (core 8, token 17, services 18).

## 2026-12-16: Test setup

- ❌ **Claude's test runs hid a configuration problem.** Claude always ran `python -m pytest`, which adds the current folder to Python's import path. Plain `pytest`, which is what VS Code runs, couldn't `import ageauth`, and VS Code was also using the system Python without `py_ecc`. The human found it while trying to run tests in the editor. Fixed with `pytest.ini` (`pythonpath = .`) and a workspace `.vscode/settings.json` that points at the venv. *Lesson: "the tests pass" depends on how they're run. AI checks in its own environment can miss what a human sees.*

## 2026-12-16: Holder wallet

**Wallet** (`ageauth/wallet.py`, command line: `enroll`, `refresh`, `list`, `spend`, `token`). Decisions:
- **Nonces and blinding factors never leave the wallet;** the issuer only sees blinded points.
- **Each token is deleted *before* it's sent.** If the send fails, the token is lost, but it's never reused. A reused token would let two sites link the visits. Privacy is chosen over convenience here.
- **Key pinning:** the first key seen for an epoch is pinned, and any later change aborts the refresh.
- **Cross-checking keys** (`--mirror URL`): the wallet compares the issuer's `/keys` with what a verifier says it trusts (new verifier endpoint `GET /issuer-keys`). This is how a user detects a *tagging attack*, where the issuer shows them a special key. The verifier has to be on the honest side for this to work, so it's a simple stand-in for a public transparency log.
- **Every issued signature is checked during unblinding.** An issuer that signs with a key other than the published one is caught at refresh, before any token is stored (tested with a fake "tagging issuer").
- **Refresh fetches the current and next month in one run.** On the 1st of the month the wallet already holds that month's tokens, which separates issuance time from spending time.
- The wallet file is written `0600`, because tokens are bearer credentials.

**Live run** (real servers, command-line wallet): enroll → refresh (30 + 30 tokens) → spend accepted → the same token replayed with curl gets `409 token already used` → a minor is refused for both months. All 56 tests pass.

⚠️ **Performance:** a refresh of 60 tokens took about 50 s, roughly 0.8 s per token in pure-Python `py_ecc`. Most of that is G2 subgroup checks (scalar multiplication by the 255-bit group order) and one pairing check per token during unblinding. Options: a smaller batch size; *batch verification* (check a random linear combination of all signatures with one pairing equation); or a C library like `blst`, which does pairings in about 1 ms. It's acceptable for a demo.

## 2026-12-16: Age rule fix (flaw caught by the human)

- ❌ **Claude's original rule, "18+ on the first day of the epoch," locked out new adults.** Someone turning 18 on Dec 2 couldn't get December tokens at all. Claude had framed this as a deliberate, "simple, clear" rule; the human pointed out it's a real usability problem. *An example of AI presenting a flaw as a design choice.*
- **Fix: the holder must be 18+ on `max(today, first day of the epoch)`.** A token can only be spent after it's issued and inside its epoch, so this is the earliest moment it could be used. Current month: check today. Next month (fetched early): check the 1st. It uses the birthdate stored at enrollment, so no new ID check is needed. The wallet already retries refused months on its next refresh.
- **Small privacy cost:** someone who turns 18 mid-month refreshes at an unusual time, so their first refresh happens in a small anonymity set. It happens once, and the issuer already knows the birthday.
- The human first proposed "issue only if today is the birth date." Claude read that as "on or after the 18th birthday" and generalized it to cover tokens fetched early.

## 2026-12-16: Attack scripts (`attacks/`)

**What they show:** not proofs (those come from the literature) but evidence that (1) the *implementation* enforces each claim, and (2) each attack is real: every defense is also tested with a **control** where the defense is turned off and the attack must succeed. A "defense held" result without a control could just mean the attack was broken. Agreed with the human before any code was written.

| Script | Claim | Control / limitation |
|---|---|---|
| `replay.py` | a token is accepted once, even with 20 simultaneous copies | naive check-then-add set lets 20/20 through |
| `forgery.py` | no making, altering, combining, relabeling or moving tokens; issuer rejects small-subgroup points | issuer without the subgroup check leaks 34 bits of its secret key, recovered for real |
| `tagging.py` | mirror check, key pinning and unblind checks stop a special per-user key | no mirror: target identified 3/3; a lying "mirror" also fails |
| `collusion.py` | with both logs and the issuer's secret key, linking is no better than chance (1/N) | no blinding → 100%; on-demand refresh → timing links 100% |
| `limitations.py` | — | token lending and cross-site reuse succeed (stated limitations) |

`python -m attacks.run_all [--users 30]` runs everything and saves the output to `attacks/results/`.

**Mistakes and catches:**
- ❌ **The replay control failed the first time** (the naive set let only 1/20 through). Claude had predicted the race would show up. It measured *why* before changing anything: in one Python process, the CPU-bound pairing check runs one thread at a time (the GIL), so requests reached the spent set spread over ~3 s, and only arrivals within the 50 ms window could race (a 1–2/20 coin flip). Fix: a barrier that releases requests together right before the spent-set step, applied to **both** the real and the naive set so the comparison is fair. It models parallel worker processes. Result: real 1/20, naive 20/20, deterministic. *Lesson: when a control fails, find out why; don't just turn up the sleep until it passes.*
- ❌ **Infinite loop in the small-subgroup attack:** Claude's first `point_of_order(p)` multiplied a random point by `n/p`. For p = 13 and 23, p² divides the group order and that part of the group isn't cyclic, so `n/p` sends *every* point to the identity and the retry loop never ends. The first run hung for 10+ minutes (made worse because Python buffered the output, so there was nothing to look at). Fix: remove all factors of p from n, then multiply by p until one more step would reach the identity.
- ⚠️ **Overclaim corrected:** the first wording implied the 34-bit leak seriously endangered the key. With about 200 bits still unknown it doesn't. The honest statement: any leak of secret-key bits is a critical bug, and on curves with smoother cofactors the same attack recovers the whole key.
- ⚠️ **Statistics:** order and timing are point guesses judged by a 95% interval, so a correct system fails that check about 1 run in 20. The default seed is fixed (465) for reproducible output, and the script says to rerun with another seed on a failure. Exact-match and small-r strategies return candidate *sets*, scored as P(true user), and come out at *exactly* 1/N: no candidate was ever ruled out.
- **Timestamps in the timing strategy are simulated** (the in-process run issues first and spends later, so real log times mean nothing). The output says so.

## Side discussions (for the report's background section)

- **EC vs. RSA:** elliptic curves aren't "more secure" than RSA. They reach the same security with much smaller keys (256 vs. 3072 bits at ~128-bit security), because the best known attacks on good curves are generic, while RSA faces faster-than-brute-force factoring algorithms.
- **What makes BLS special:** pairings, `e(aP, bQ) = e(P, Q)^(ab)`. They let anyone check `S = x·H(m)` using only `pk = x·G`. Since a signature is just one scalar multiplication, blinding is `r` before and `r⁻¹` after.
- **Quantum:** the unlinkability here is *information-theoretic* (`r·H` is uniformly random no matter what the message is), so even a quantum adversary can't link tokens, including tokens recorded today. Quantum computers would break *unforgeability*: they could recover `x` from `pk` and mint tokens. Monthly key rotation means switching to a post-quantum scheme is a forward-only change. There's no standard post-quantum blind signature yet (lattice-based schemes are tens of KB).

## Known limitations (running list)

- `py_ecc` scalar multiplication isn't constant time, so a real issuer could leak its key through timing. Use `blst` or another constant-time library in production.
- Tokens can be transferred or lent (an adult can give tokens to a minor). This isn't solved by cryptography; it can be reduced with device binding or rate limits.
- IP addresses and timing at the network layer are outside the protocol (mitigations: Tor, relays).
- The issuer sees the user's ID at enrollment.
- Revocation conflicts with unlinkability; short epochs are the only revocation.
- Issuer account compromise lets an attacker get that account's monthly batch.
- Each verification costs a pairing, so the verifier can be overloaded with tokens that look valid but carry bad signatures. Needs rate limiting.
- Issuer secret keys are stored as plain JSON in `state/issuer/`. Real deployments would use an HSM.
- Refreshing is slow in pure Python (~0.8 s per token); fine for the demo, not for production.
- An account gets exactly one batch per epoch. If the wallet loses its tokens mid-month, the user waits until next month.

## Future work / ideas

- An anonymous refresh using BBS or ARC (IETF Privacy Pass ARC draft), so the issuer doesn't learn *who* refreshed.
- Multiple attributes (18+, 21+) as separate keys per epoch, with the version byte reserved for format changes.
- Key transparency: publish the per-epoch key directory to an append-only log so holders and verifiers can confirm they see the same key.
- Threshold issuance across several authorities, so no single compromised issuer can mint tokens.
