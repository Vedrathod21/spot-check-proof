"""
Unpredictable audit challenge generation.
Challenge is generated AFTER volunteer commits result.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from typing import Optional

from seed_engine.prng import DeterministicPRNG


DOMAIN_CHALLENGE = b"SpotCheckProof/v1/challenge"


@dataclass(frozen=True)
class Challenge:
    task_id: str
    challenge_secret: bytes
    commitment: bytes  # published before reveal
    k: int  # number of checkpoints to sample

    @staticmethod
    def create(task_id: str, k: int, secret: Optional[bytes] = None) -> "Challenge":
        if secret is None:
            secret = secrets.token_bytes(32)
        commitment = hashlib.sha256(DOMAIN_CHALLENGE + secret + task_id.encode()).digest()
        return Challenge(
            task_id=task_id,
            challenge_secret=secret,
            commitment=commitment,
            k=k,
        )

    def verify_commitment(self) -> bool:
        expected = hashlib.sha256(
            DOMAIN_CHALLENGE + self.challenge_secret + self.task_id.encode()
        ).digest()
        return expected == self.commitment

    def derive_rng(self) -> DeterministicPRNG:
        # Deterministic PRNG from challenge secret
        key = hashlib.sha256(DOMAIN_CHALLENGE + self.challenge_secret).digest()
        nonce = hashlib.sha256(b"nonce" + self.task_id.encode()).digest()[:12]
        return DeterministicPRNG(key, nonce)


def generate_challenge(task_id: str, k: int) -> Challenge:
    return Challenge.create(task_id, k)
