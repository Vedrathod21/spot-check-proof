"""
Tile-based deterministic computation workload.

Each tile is independently computable from (task_seed, tile_index).
Simulates mixed CPU work: deterministic PRNG draws + integer arithmetic loops.
Designed for easy independent spot-checking.
"""

from __future__ import annotations

import hashlib
import struct
from typing import List

from seed_engine.prng import DeterministicPRNG
from evidence_engine.checkpoint import Checkpoint
from .base import WorkloadAdapter, WorkloadManifest


class TileComputeAdapter(WorkloadAdapter):
    """
    Workload: for each tile_index in 0..num_tiles-1
      - Derive tile-specific randomness
      - Perform work_per_tile iterations of deterministic arithmetic
      - Produce a 32-byte output commitment
    """

    WORKLOAD_TYPE = "tile_compute"
    WORKLOAD_VERSION = "1.0.0"

    def validate_manifest(self, manifest: WorkloadManifest) -> None:
        if manifest.workload_type != self.WORKLOAD_TYPE:
            raise ValueError(f"Expected workload_type={self.WORKLOAD_TYPE}")
        if manifest.num_tiles < 1:
            raise ValueError("num_tiles must be >= 1")
        if manifest.work_per_tile < 1:
            raise ValueError("work_per_tile must be >= 1")

    def _compute_tile(
        self,
        task_id: str,
        tile_index: int,
        work_per_tile: int,
        base_rng: DeterministicPRNG,
    ) -> bytes:
        # Domain-separate per tile
        tile_domain = b"tile/" + struct.pack(">Q", tile_index)
        tile_rng = base_rng.fork(tile_domain)

        # Initial state from RNG
        state = tile_rng.get_uint64()
        acc = 0

        for i in range(work_per_tile):
            r = tile_rng.get_uint32()
            # Mix: simple but non-trivial deterministic work
            state = (state * 6364136223846793005 + r + i) & 0xFFFFFFFFFFFFFFFF
            acc = (acc + (state ^ (state >> 33))) & 0xFFFFFFFFFFFFFFFF
            # Extra arithmetic to burn cycles
            state = (state + (acc * 0x9E3779B97F4A7C15)) & 0xFFFFFFFFFFFFFFFF

        # Final commitment: SHA-256 of (task_id || tile_index || final_state || acc)
        payload = (
            task_id.encode("utf-8")
            + struct.pack(">Q", tile_index)
            + struct.pack(">QQ", state, acc)
        )
        return hashlib.sha256(payload).digest()

    def execute(
        self,
        manifest: WorkloadManifest,
        rng: DeterministicPRNG,
    ) -> tuple[bytes, List[Checkpoint]]:
        self.validate_manifest(manifest)
        checkpoints: List[Checkpoint] = []
        tile_hashes: List[bytes] = []

        for tile_index in range(manifest.num_tiles):
            out_hash = self._compute_tile(
                manifest.task_id,
                tile_index,
                manifest.work_per_tile,
                rng,
            )
            tile_hashes.append(out_hash)

            # Input commitment is deterministic from tile index + task
            input_c = hashlib.sha256(
                manifest.task_id.encode() + struct.pack(">Q", tile_index)
            ).digest()

            cp = Checkpoint(
                task_id=manifest.task_id,
                checkpoint_id=tile_index,
                workload_version=manifest.workload_version,
                tile_index=tile_index,
                input_commitment=input_c,
                output_commitment=out_hash,
            )
            checkpoints.append(cp)

        # Final output hash = SHA-256 of concatenation of all tile hashes
        final = hashlib.sha256(b"".join(tile_hashes)).digest()
        return final, checkpoints

    def replay_tile(
        self,
        manifest: WorkloadManifest,
        tile_index: int,
        rng: DeterministicPRNG,
    ) -> bytes:
        self.validate_manifest(manifest)
        if tile_index < 0 or tile_index >= manifest.num_tiles:
            raise IndexError("tile_index out of range")
        return self._compute_tile(
            manifest.task_id,
            tile_index,
            manifest.work_per_tile,
            rng,
        )

    def compare_results(self, expected: bytes, actual: bytes) -> bool:
        # Bitwise deterministic
        return expected == actual
