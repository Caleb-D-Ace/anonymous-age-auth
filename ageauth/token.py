"""Age token wire format.

A token is 136 bytes, sent as unpadded base64url (182 characters):

    offset  size  field
    0       1     version     = 0x01
    1       7     epoch       ASCII "YYYY-MM"; selects the issuer key and sets the expiry
    8       32    nonce       random, chosen by the holder
    40      96    signature   blind BLS signature (compressed G2 point) over bytes 0..39

What a token says: "the issuer's key for this epoch signed this, so the
holder passed the age check." Nothing in it identifies the holder. The
version and epoch are signed along with the nonce, so changing either
one invalidates the signature.

The meaning of a token comes from the key that signed it: one issuer key
per (attribute, epoch). This project has a single attribute (18+), so
the epoch alone names the key.

Privacy note: everyone holding a token for the same epoch is
indistinguishable from everyone else in that epoch (the "anonymity set").
Finer epochs (daily, hourly) shrink that set and help timing correlation,
which is why the epoch is a month.
"""

import base64
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from . import blind_bls

VERSION = 1
EPOCH_LEN = 7
NONCE_LEN = 32
SIG_LEN = 96
MESSAGE_LEN = 1 + EPOCH_LEN + NONCE_LEN
TOKEN_LEN = MESSAGE_LEN + SIG_LEN

_EPOCH_RE = re.compile(r"\d{4}-(0[1-9]|1[0-2])\Z")


class TokenFormatError(ValueError):
    pass


def check_epoch(epoch: str) -> str:
    if not isinstance(epoch, str) or not _EPOCH_RE.match(epoch):
        raise TokenFormatError("epoch must look like YYYY-MM, got %r" % (epoch,))
    return epoch


def current_epoch(now: datetime = None) -> str:
    now = now or datetime.now(timezone.utc)
    return now.strftime("%Y-%m")


def next_epoch(epoch: str) -> str:
    year, month = map(int, check_epoch(epoch).split("-"))
    return "%04d-%02d" % (year + month // 12, month % 12 + 1)


def token_message(epoch: str, nonce: bytes) -> bytes:
    """The exact bytes that get blind-signed: version || epoch || nonce (fixed lengths, so no ambiguity)."""
    check_epoch(epoch)
    if len(nonce) != NONCE_LEN:
        raise TokenFormatError("nonce must be %d bytes" % NONCE_LEN)
    return bytes([VERSION]) + epoch.encode("ascii") + nonce


@dataclass(frozen=True)
class Token:
    epoch: str
    nonce: bytes
    signature: bytes

    @property
    def message(self) -> bytes:
        return token_message(self.epoch, self.nonce)

    @property
    def spend_id(self) -> bytes:
        """What a verifier puts in its spent set.

        This is the signed message, not the full token bytes. Keying on the
        token bytes would let someone re-encode the signature differently and
        replay the same token under a "new" identity. The message can't be
        changed without breaking the signature.
        """
        return self.message

    def to_bytes(self) -> bytes:
        return self.message + self.signature

    def encode(self) -> str:
        return base64.urlsafe_b64encode(self.to_bytes()).rstrip(b"=").decode("ascii")

    @staticmethod
    def from_bytes(data: bytes) -> "Token":
        if len(data) != TOKEN_LEN:
            raise TokenFormatError("token must be %d bytes, got %d" % (TOKEN_LEN, len(data)))
        if data[0] != VERSION:
            raise TokenFormatError("unsupported token version %d" % data[0])
        try:
            epoch = data[1 : 1 + EPOCH_LEN].decode("ascii")
        except UnicodeDecodeError:
            raise TokenFormatError("epoch is not ASCII")
        check_epoch(epoch)
        return Token(epoch, data[1 + EPOCH_LEN : MESSAGE_LEN], data[MESSAGE_LEN:])

    @staticmethod
    def decode(text: str) -> "Token":
        if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
            raise TokenFormatError("token is not base64url")
        padded = text + "=" * (-len(text) % 4)
        try:
            data = base64.b64decode(padded, altchars=b"-_", validate=True)
        except ValueError:
            raise TokenFormatError("token is not base64url")
        return Token.from_bytes(data)

    def verify(self, issuer_pk: bytes) -> bool:
        """Cryptographic check only. Expiry and double-spend checks are the verifier's job."""
        return blind_bls.verify(issuer_pk, self.message, self.signature)


# ---------------------------------------------------------------- holder side


@dataclass(frozen=True)
class PendingToken:
    """Holder-side secret state between requesting and finishing a token. Never leaves the wallet."""

    epoch: str
    nonce: bytes
    state: blind_bls.BlindingState


def request(epoch: str):
    """Make a fresh nonce and blind it. Returns (pending token to keep, blinded point to send to the issuer)."""
    nonce = secrets.token_bytes(NONCE_LEN)
    state, blinded = blind_bls.blind(token_message(epoch, nonce))
    return PendingToken(epoch, nonce, state), blinded


def finish(pending: PendingToken, blind_sig: bytes, issuer_pk: bytes) -> Token:
    """Unblind the issuer's reply. Raises ValueError if the issuer cheated."""
    sig = blind_bls.unblind(pending.state, blind_sig, issuer_pk)
    return Token(pending.epoch, pending.nonce, sig)
