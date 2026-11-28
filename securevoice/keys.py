import hashlib
import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .crypto_layers import AESLayer

NONCE_LEN = 16
# Key-stretching rounds for PBKDF2. Real systems use >=200,000 to slow down
# offline guessing. We use a small value so the brute-force MITM demo finishes in
# a second or two; the lesson (a strong passphrase is still safe, a short PIN is
# not) does not depend on this number -- it is the size of the passphrase space.
PBKDF2_ITERATIONS = 1_000
MIN_PASSPHRASE_LEN = 12


def session_master(passphrase: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    if not passphrase:
        raise ValueError("passphrase must not be empty")
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=32)


def _hkdf(master: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(master)


def auth_key(master: bytes) -> bytes:
    return _hkdf(master, b"securevoice-v2|auth", 32)


def proof(key: bytes, role: bytes, transcript: bytes) -> bytes:
    """HMAC-SHA256 that shows the sender knows the passphrase (role = b"I" or b"R")."""
    return hmac.new(key, role + transcript, hashlib.sha256).digest()


def check_proof(key: bytes, role: bytes, transcript: bytes, received: bytes) -> bool:
    return hmac.compare_digest(proof(key, role, transcript), received)


def passphrase_warning(passphrase: str) -> str:
    """Empty string if the passphrase looks reasonable, otherwise a warning."""
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        return (f"Passphrase is short ({len(passphrase)} characters). Someone who captures the "
                f"handshake can guess it offline by brute force - use {MIN_PASSPHRASE_LEN}+ "
                "characters, e.g. three random words.")
    return ""


@dataclass
class LayerKeys:
    """The session's AES-256 key."""
    aes: bytes


def derive_layer_keys(secret: bytes, context: bytes) -> LayerKeys:
    """Expand one session secret into the AES-256 key."""
    return LayerKeys(_hkdf(secret, b"securevoice-v1|" + context, 32))


def build_cipher(keys: LayerKeys) -> AESLayer:
    """The live cipher is AES-256-GCM only."""
    return AESLayer(keys.aes)
