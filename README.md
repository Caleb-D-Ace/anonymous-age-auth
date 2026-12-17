# anonymous-age-auth

Uses blind BLS to create anonymized authentication tokens. This is intended to showcase a proper path for privacy-focused age verification. An experiment in Claude-assisted development. This Readme is entirely written by my hand according to my understanding, and additionally serves to explain from my perspective how Claude has been doing and any notable interactions I've had.

## What is BLS

BLS (Boneh-Lynn-Shacham) is a signature scheme (not, in itself, an encryption algorithm) that can hold several digital signatures inside a single small signature. This gets attached to a message to prove who wrote it and that it wasn't tampered with. It is built on pairing-friendly elliptic curves, which support bilinear map operations to create pairings, allowing us to check that a secret multiplication was done correctly without needing to know the secret.

This means that we don't need to send sensitive information to any source in order for them to verify that we are authorized to use their service once our secret is created.

## Implementation notes

- **Token duration for verification:** The epoch is a month, not a day (the time period after which the wallet refreshes the tokens). That means that tokens must be kept current, but having it as a monthly reissue helps obscure the issuer from tracking individuals through timing correlation by keeping the group size large.
- **Broad strokes of implementation:**
    1. User owns their own wallet (software that holds user secrets and does their cryptography)
    2. Issuer is a separate server that, every month, creates a public/private key pair. User wallets send blinded points (a token's `[version || epoch || nonce]` message but obfuscated by hashing it to a point, then disguised with a random multiplier), the issuer multiplies that by its secret key, and returns the product back to the wallet, which can then reverse the calculation with the random multiplier to get a unique signature that the issuer is blind to.
    3. Verifier takes the unblinded token (which means the issuer can't recognize it if they're colluding with the verifier), then checks it against the issuer's monthly public key. A valid match proves the issuer signed it. The token is then recorded as "spent" and can't be reused (the wallet removes that token and the verifier tracks the used token).
- **Issues with this application:**
    - Because tokens are marked as "spent" by the verifier and not in a public registry, that does mean that a single token can be spent at multiple websites. Our wallet doesn't do that, but it's possible to have a wallet that does. It likely doesn't change much, but should be noted.

## Interesting AI interactions (in order)

- AI assisted me in figuring out which type of verification to use, then provided a litany of sources for me to read to help understand the concepts correctly.
- Upon settling on BLS (using elliptic curves) I asked about how we could make this project quantum-safe, since Shor's algorithm breaks elliptic curve encryption. AI provided additional analysis; there is no current post-quantum blind signature. Fortunately, since we're predicating this system on the principle of unlinkability, a quantum computer still couldn't link tokens to people. Where a quantum computer could cause issues would be in their ability to mint fake tokens, meaning the issuer's integrity is threatened, but not their privacy.
- I decided, around hour 7, to have AI create its own AI_NOTES.md file to explain its thought processes.

    > "I also give you permission to make a "Claude Notes" or "AI Implementation Notes" .md file to track things... make particular notes on important asides you have or future implementation plans. Part of this project, after all, is to see how AI does these things as well."

- It appears that Claude itself has caught garbled code before instantiating it in the project. This is useful. It is difficult for human eyes to catch things like that when reading through 200+ lines of code at once.
- I instructed the AI to simply "make a wallet", since I didn't have a design in mind. The result was very insightful, and taught me how they work far better than reading articles did.
- The AI had tokens refresh at the start of a month, but made it so that users had to be 18 before the month started before generating tokens for them. I had it change that to a birthday check. If a user turns 18 partway through the month, the tokens can now be generated at that time. This causes a slight leak, since timing can hint to the issuer a connection to the individual, but this leak only persists for the rest of that month and is relatively minor.
- Keeping an AI log automatically updated by the agent has proved to be useful in finding logical flaws; it tends to be very good at writing usable code that passes tests, but doesn't always get structural design correct on implementation. This feature gives me more information and allows me to debug the structure better.
- Before creating the attack scripts for showing the implementation's robustness, I asked Claude to explain how it intends to implement the attack scripts. This allowed me to review the plan before we proceed and make changes.
