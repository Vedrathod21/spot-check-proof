"""
Deterministic Seed Derivation Engine
====================================
Uses HMAC-SHA-256 for task-specific seed derivation with domain separation.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional


DOMAIN_SEED = b"SpotCheckProof/v1/seed"
DOMAIN_COMMIT = b"SpotCheckProof/v1/seed_commit"


def derive_task_seed(
    server_secret: bytes,
    task_id: str,
    task_nonce: bytes,
    *,
    domain: bytes = DOMAIN_SEED,
) -> bytes:
    """
    Derive a 32-byte deterministic task seed.

    task_seed = HMAC-SHA256(server_secret, domain || task_id || task_nonce)
    """
    if not isinstance(server_secret, (bytes, bytearray)) or len(server_secret) < 16:
        raise ValueError("server_secret must be at least 16 bytes")
    if not task_id or not isinstance(task_id, str):
        raise ValueError("task_id must be a non-empty string")
    if not isinstance(task_nonce, (bytes, bytearray)) or len(task_nonce) < 8:
        raise ValueError("task_nonce must be at least 8 bytes")

    msg = domain + task_id.encode("utf-8") + b"\x00" + bytes(task_nonce)
    return hmac.new(server_secret, msg, hashlib.sha256).digest()


@dataclass(frozen=True)
class SeedCommitment:
    """Cryptographic commitment to a task seed (hash only, seed remains secret until needed)."""

    task_id: str
    task_nonce: bytes
    commitment: bytes  # SHA-256 of (DOMAIN_COMMIT || task_seed)
    version: str = "v1"

    @staticmethod
    def from_seed(task_id: str, task_nonce: bytes, task_seed: bytes) -> "SeedCommitment":
        payload = DOMAIN_COMMIT + task_seed
        commitment = hashlib.sha256(payload).digest()
        return SeedCommitment(
            task_id=task_id,
            task_nonce=bytes(task_nonce),
            commitment=commitment,
        )

    def verify(self, task_seed: bytes) -> bool:
        expected = hashlib.sha256(DOMAIN_COMMIT + task_seed).digest()
        return hmac.compare_digest(expected, self.commitment)
