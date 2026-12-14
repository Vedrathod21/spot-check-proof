"""
Simple binary Merkle tree for checkpoint commitments.
Leaves are SHA-256 hashes. Parent = SHA-256(left || right).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Optional, Sequence


def _hash(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


@dataclass(frozen=True)
class MerkleProof:
    leaf_index: int
    leaf_hash: bytes
    siblings: List[bytes]  # from leaf toward root
    root: bytes

    def verify(self) -> bool:
        current = self.leaf_hash
        idx = self.leaf_index
        for sibling in self.siblings:
            if idx % 2 == 0:
                current = _hash(current + sibling)
            else:
                current = _hash(sibling + current)
            idx //= 2
        return current == self.root


class MerkleTree:
    def __init__(self, leaves: Sequence[bytes]):
        if not leaves:
            raise ValueError("MerkleTree requires at least one leaf")
        # Ensure even number by duplicating last if needed (standard practice)
        self.leaves = list(leaves)
        self.layers: List[List[bytes]] = []
        self._build()

    def _build(self) -> None:
        layer = [ _hash(leaf) if len(leaf) != 32 else leaf for leaf in self.leaves ]
        # Normalize: if caller already passed hashes, keep; else hash raw data
        # For our use we always pass pre-hashed checkpoint hashes
        self.layers = [layer]
        while len(layer) > 1:
            next_layer = []
            for i in range(0, len(layer), 2):
                left = layer[i]
                right = layer[i + 1] if i + 1 < len(layer) else layer[i]
                next_layer.append(_hash(left + right))
            layer = next_layer
            self.layers.append(layer)

    @property
    def root(self) -> bytes:
        return self.layers[-1][0]

    def get_proof(self, index: int) -> MerkleProof:
        if index < 0 or index >= len(self.leaves):
            raise IndexError("leaf index out of range")
        siblings = []
        idx = index
        for layer in self.layers[:-1]:
            if idx % 2 == 0:
                sibling_idx = idx + 1 if idx + 1 < len(layer) else idx
            else:
                sibling_idx = idx - 1
            siblings.append(layer[sibling_idx])
            idx //= 2
        leaf_hash = self.layers[0][index]
        return MerkleProof(
            leaf_index=index,
            leaf_hash=leaf_hash,
            siblings=siblings,
            root=self.root,
        )
