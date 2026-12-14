"""
Independent Auditor Engine
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence

import hashlib

from seed_engine.seed_derivation import derive_task_seed
from seed_engine.prng import DeterministicPRNG
from evidence_engine.merkle import MerkleTree, MerkleProof
from evidence_engine.checkpoint import Checkpoint
from workload_engine.base import WorkloadAdapter, WorkloadManifest
from .sampling import select_checkpoints
from .challenge import Challenge


def _nonce12(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()[:12]


@dataclass
class SpotCheckResult:
    task_id: str
    selected_indices: List[int]
    matched: List[bool]
    all_matched: bool
    proofs_valid: List[bool]
    details: str


class IndependentAuditor:
    def __init__(
        self,
        adapter: WorkloadAdapter,
        server_secret: bytes,
    ):
        self.adapter = adapter
        self.server_secret = server_secret

    def perform_spot_check(
        self,
        manifest: WorkloadManifest,
        task_nonce: bytes,
        challenge: Challenge,
        submitted_checkpoints: Sequence[Checkpoint],
        merkle_root: bytes,
        proofs: Optional[Sequence[MerkleProof]] = None,
    ) -> SpotCheckResult:
        """
        1. Regenerate task seed & PRNG
        2. Derive challenge RNG and select indices
        3. Recompute selected tiles
        4. Compare against submitted checkpoint output commitments
        5. Optionally verify Merkle proofs
        """
        if not challenge.verify_commitment():
            return SpotCheckResult(
                task_id=manifest.task_id,
                selected_indices=[],
                matched=[],
                all_matched=False,
                proofs_valid=[],
                details="Challenge commitment verification failed",
            )

        task_seed = derive_task_seed(
            self.server_secret,
            manifest.task_id,
            task_nonce,
        )
        # Workload nonce: fixed domain for main execution stream
        workload_nonce = _nonce12(b"workload/" + manifest.task_id.encode())
        base_rng = DeterministicPRNG(task_seed, workload_nonce)

        challenge_rng = challenge.derive_rng()
        selected = select_checkpoints(
            manifest.num_tiles,
            min(challenge.k, manifest.num_tiles),
            challenge_rng,
        )

        matched = []
        proofs_valid = []
        for idx in selected:
            expected = self.adapter.replay_tile(manifest, idx, base_rng)
            submitted = submitted_checkpoints[idx].output_commitment
            ok = self.adapter.compare_results(expected, submitted)
            matched.append(ok)

            if proofs is not None:
                # Find corresponding proof
                proof = next((p for p in proofs if p.leaf_index == idx), None)
                if proof is None:
                    proofs_valid.append(False)
                else:
                    proofs_valid.append(proof.verify() and proof.root == merkle_root)
            else:
                proofs_valid.append(True)  # not requested

        all_ok = all(matched) and all(proofs_valid)
        details = (
            f"Checked {len(selected)} tiles; "
            f"matches={sum(matched)}/{len(matched)}; "
            f"proofs_ok={sum(proofs_valid)}/{len(proofs_valid)}"
        )
        return SpotCheckResult(
            task_id=manifest.task_id,
            selected_indices=selected,
            matched=matched,
            all_matched=all_ok,
            proofs_valid=proofs_valid,
            details=details,
        )
