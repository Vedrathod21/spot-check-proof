"""
Deterministic PRNG based on ChaCha20
====================================
Produces a reproducible byte stream from a 32-byte key and 12-byte nonce.
"""

from __future__ import annotations

import struct
from typing import Iterator

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


class DeterministicPRNG:
    """
    ChaCha20-based deterministic pseudorandom number generator.

    - Key: 32 bytes (task seed)
    - Nonce: 12 bytes (workload-specific)
    - Counter starts at 0 and increments per 64-byte block
    """

    BLOCK_SIZE = 64

    def __init__(self, key: bytes, nonce: bytes):
        if len(key) != 32:
            raise ValueError("key must be exactly 32 bytes")
        if len(nonce) != 12:
            raise ValueError("nonce must be exactly 12 bytes")
        self._key = bytes(key)
        self._nonce = bytes(nonce)
        self._counter = 0
        self._buffer = b""
        self._buffer_pos = 0

    def _generate_block(self) -> bytes:
        # ChaCha20: 12-byte nonce + 4-byte counter (big-endian for determinism)
        # cryptography uses little-endian counter in some versions; we control it explicitly.
        full_nonce = self._nonce + struct.pack(">I", self._counter)
        # cryptography ChaCha20 expects 16-byte nonce (nonce || counter)
        algorithm = algorithms.ChaCha20(self._key, full_nonce)
        cipher = Cipher(algorithm, mode=None, backend=default_backend())
        encryptor = cipher.encryptor()
        # Encrypt 64 zero bytes to get keystream
        block = encryptor.update(b"\x00" * self.BLOCK_SIZE) + encryptor.finalize()
        self._counter += 1
        return block

    def get_bytes(self, n: int) -> bytes:
        """Return the next n deterministic random bytes."""
        if n < 0:
            raise ValueError("n must be non-negative")
        result = bytearray()
        while len(result) < n:
            if self._buffer_pos >= len(self._buffer):
                self._buffer = self._generate_block()
                self._buffer_pos = 0
            take = min(n - len(result), len(self._buffer) - self._buffer_pos)
            result.extend(self._buffer[self._buffer_pos : self._buffer_pos + take])
            self._buffer_pos += take
        return bytes(result)

    def get_uint32(self) -> int:
        return struct.unpack(">I", self.get_bytes(4))[0]

    def get_uint64(self) -> int:
        return struct.unpack(">Q", self.get_bytes(8))[0]

    def get_float(self) -> float:
        """Uniform float in [0, 1)."""
        return self.get_uint32() / 2**32

    def fork(self, domain: bytes) -> "DeterministicPRNG":
        """Derive a child PRNG with domain separation (new key = SHA256(key || domain))."""
        import hashlib
        child_key = hashlib.sha256(self._key + domain).digest()
        # Use a fixed child nonce derived from domain for determinism
        child_nonce = hashlib.sha256(b"nonce" + domain).digest()[:12]
        return DeterministicPRNG(child_key, child_nonce)

    def reset(self) -> None:
        self._counter = 0
        self._buffer = b""
        self._buffer_pos = 0
