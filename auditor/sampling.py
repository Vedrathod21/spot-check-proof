"""
Unbiased random checkpoint selection without replacement.
"""

from __future__ import annotations

from typing import List

from seed_engine.prng import DeterministicPRNG


def select_checkpoints(
    total: int,
    k: int,
    challenge_rng: DeterministicPRNG,
) -> List[int]:
    """
    Select k distinct indices from 0..total-1 using Fisher-Yates partial shuffle
    driven by the challenge PRNG. Avoids modulo bias.
    """
    if k < 0 or k > total:
        raise ValueError("k must be in [0, total]")
    if total == 0:
        return []

    indices = list(range(total))
    for i in range(k):
        # Choose j uniformly from i..total-1
        remaining = total - i
        r = challenge_rng.get_uint32()
        # Rejection sampling to avoid bias
        limit = (2**32 // remaining) * remaining
        while r >= limit:
            r = challenge_rng.get_uint32()
        j = i + (r % remaining)
        indices[i], indices[j] = indices[j], indices[i]
    return sorted(indices[:k])
