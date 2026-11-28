"""AES-256-GCM, the one authenticated cipher the live system uses.

encrypt = AES-256-GCM(plaintext, nonce, aad)
decrypt = AES-256-GCM verify tag + decrypt
"""
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AESLayer:
    NONCE = 12

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("AES-256 key must be 32 bytes")
        self._aes = AESGCM(key)

    def encrypt(self, data: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
        return self._aes.encrypt(nonce, data, aad)

    def decrypt(self, data: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
        # raises cryptography.exceptions.InvalidTag on any tampering
        return self._aes.decrypt(nonce, data, aad)
