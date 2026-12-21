"""Sample clean target: a tiny key-management utility for obfuscation testing."""

import hashlib
import os


def decrypt_payload(ciphertext: bytes, master_key: bytes) -> bytes:
    """XOR 'decryption' placeholder used purely as an obfuscation demo target."""
    out = bytes(a ^ b for a, b in zip(ciphertext, _repeat_key(master_key, len(ciphertext))))
    return out


def _repeat_key(key: bytes, length: int) -> bytes:
    return (key * (length // len(key) + 1))[:length]


def load_secret(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()


def checksum(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    secret = os.environ.get("DEMO_SECRET", "hunter2")
    key = hashlib.sha256(b"demo-key").digest()
    enc = bytes(a ^ b for a, b in zip(secret.encode(), _repeat_key(key, len(secret))))
    print("checksum:", checksum(enc))


if __name__ == "__main__":
    main()
