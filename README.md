# anonymous-age-auth
Uses blind BLS to create anonymized authentication tokens. This is intended to showcase a proper path for privacy-focused age verification. An experiment in Claude-assisted development. This Readme is entirely written by my hand according to my understanding, and additionally serves to explain from my perspective how Claude has been doing and any notable interactions I've had.

What is BLS:
BLS (Boneh-Lynn-Sacham) is a signature scheme (not, in itself, an encryption algorithm) that can hold several digital signatures inside a single small signature. This gets attached to a message to prove who wrote it and that it wasn't tampered with. It is built on pairing-friendly elliptic curves, which support bilinear map operations to create pairings, allowing us to check that a secret multiplication was done correctly without needing to know the secret.

This means that we don't need to send sensitive information to any source in order for them to verify that we are authorized to use their service once our secret is created.

Implementation notes:
- Token duration for verification: The epoch is a month, not a day (the time period after which the wallet refreshes the tokens). That means that tokens must be kept current, but having it as a monthly reissue helps obscure the issuer from tracking individuals through timing correlation by keeping the group size large.

Interesting AI interactions (in order):
- AI assisted me in figuring out which type of verification to use, then provided a littany of sources for me to read to help understand the concepts correctly.
- Upon settling on BLS (using elliptic curves) I asked about how we could make this project quantum-safe, since Shor's algorithm breaks elliptic curve encryption. AI provided additional analysis; there is no current post-quantum blind signature. Fortunately, since we're predicating this system on the principle of unlinkability, a quantum computer still couldn't link tokens to people. Where a quantum computer could cause issues would be in their ability to mint fake tokens, meaning the issuer's integrity is threatened, but not their privacy.
- I decided, around hour 7, to have AI create its own AI_NOTES.md file to explain its thought processes.
"I also give you permission to make a "Claude Notes" or "AI Implementation Notes" .md file to track things... make particular notes on important asides you have or future implementation plans. Part of this project, after all, is to see how AI does these things as well."
- It appears that Claude itself has caught garbled code before instantiating it in the project.