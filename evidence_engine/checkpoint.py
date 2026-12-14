"""
Checkpoint records for intermediate computation state.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, asdict
from typing import Any, Dict, Optional


@dataclass(frozen=True)
class Checkpoint:
    task_id: str
    checkpoint_id: int
    workload_version: str
    tile_index: int
    input_commitment: bytes
    output_commitment: bytes
    metadata: Optional[Dict[str, Any]] = None

    def canonical_bytes(self) -> bytes:
        """Deterministic serialization for hashing."""
        obj = {
            "task_id": self.task_id,
            "checkpoint_id": self.checkpoint_id,
            "workload_version": self.workload_version,
            "tile_index": self.tile_index,
            "input_commitment": self.input_commitment.hex(),
            "output_commitment": self.output_commitment.hex(),
            "metadata": self.metadata or {},
        }
        # Sort keys for canonical JSON
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def hash(self) -> bytes:
        return hashlib.sha256(self.canonical_bytes()).digest()


@dataclass
class CheckpointRecord:
    """Collection of checkpoints + Merkle root."""
    task_id: str
    checkpoints: list  # list of Checkpoint
    merkle_root: bytes
    final_output_hash: bytes

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "merkle_root": self.merkle_root.hex(),
            "final_output_hash": self.final_output_hash.hex(),
            "checkpoint_count": len(self.checkpoints),
            "checkpoints": [
                {
                    "checkpoint_id": c.checkpoint_id,
                    "tile_index": c.tile_index,
                    "output_commitment": c.output_commitment.hex(),
                    "hash": c.hash().hex(),
                }
                for c in self.checkpoints
            ],
        }
