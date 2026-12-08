import hashlib
import hmac
import os

DEFAULT_PIN = "1234"
NONCE_SIZE = 16
AUTH_TAG_SIZE = 32


class StreamCipher:
    """Deterministic CTR-mode keystream generator built on SHA-256."""

    def __init__(self, key: bytes):
        self.key = key
        self.counter = 0
        self.buffer = bytearray()

    def process(self, data: bytes) -> bytes:
        if not data:
            return b""
        while len(self.buffer) < len(data):
            block = hashlib.sha256(
                self.key + self.counter.to_bytes(8, "big")
            ).digest()
            self.buffer.extend(block)
            self.counter += 1

        keystream = bytes(self.buffer[: len(data)])
        del self.buffer[: len(data)]
        return bytes(a ^ b for a, b in zip(data, keystream))


def derive_session_key(pin: str, nonce: bytes) -> bytes:
    """Derive a 32-byte session encryption key from the shared PIN + random nonce."""
    return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), nonce, 100_000, dklen=32)


def compute_auth_tag(pin: str, nonce: bytes) -> bytes:
    """Compute 32-byte HMAC-SHA256 proof of the shared PIN without sending the PIN."""
    return hmac.new(pin.encode("utf-8"), b"NETTRANSFER_AUTH:" + nonce, hashlib.sha256).digest()


def verify_auth_tag(pin: str, nonce: bytes, received_tag: bytes) -> bool:
    expected = compute_auth_tag(pin, nonce)
    return hmac.compare_digest(expected, received_tag)


def generate_nonce() -> bytes:
    return os.urandom(NONCE_SIZE)