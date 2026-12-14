"""
Hybrid Verification Engine
Layers: Static Validation → Random Spot-Check → Optional Full Replay
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Sequence

from evidence_engine.checkpoint import Checkpoint
from evidence_engine.merkle import MerkleTree, MerkleProof
from evidence_engine.signatures import verify_signature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from workload_engine.base import WorkloadManifest, WorkloadAdapter
from auditor.challenge import Challenge
from auditor.replay import IndependentAuditor, SpotCheckResult
from seed_engine.seed_derivation import SeedCommitment


class AuditStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass
class VerificationDecision:
    task_id: str
    status: AuditStatus
    static_ok: bool
    spot_check: Optional[SpotCheckResult] = None
    full_replay_ok: Optional[bool] = None
    reasons: List[str] = field(default_factory=list)
    confidence_note: str = ""


class HybridVerifier:
    def __init__(
        self,
        adapter: WorkloadAdapter,
        server_secret: bytes,
        auditor_public_keys: Optional[Sequence[Ed25519PublicKey]] = None,
    ):
        self.adapter = adapter
        self.server_secret = server_secret
        self.auditor = IndependentAuditor(adapter, server_secret)
        self.auditor_public_keys = list(auditor_public_keys or [])

    def static_validate(
        self,
        manifest: WorkloadManifest,
        seed_commitment: SeedCommitment,
        merkle_root: bytes,
        final_output_hash: bytes,
        checkpoints: Sequence[Checkpoint],
        signature: Optional[bytes] = None,
        public_key: Optional[Ed25519PublicKey] = None,
        signed_message: Optional[bytes] = None,
    ) -> tuple[bool, List[str]]:
        reasons = []
        if seed_commitment.task_id != manifest.task_id:
            reasons.append("Seed commitment task_id mismatch")
        if len(checkpoints) != manifest.num_tiles:
            reasons.append(
                f"Checkpoint count {len(checkpoints)} != num_tiles {manifest.num_tiles}"
            )
        # Rebuild Merkle and compare root
        leaf_hashes = [c.hash() for c in checkpoints]
        try:
            tree = MerkleTree(leaf_hashes)
            if tree.root != merkle_root:
                reasons.append("Merkle root does not match checkpoints")
        except Exception as e:
            reasons.append(f"Merkle construction failed: {e}")

        if signature is not None and public_key is not None and signed_message is not None:
            if not verify_signature(public_key, signed_message, signature):
                reasons.append("Digital signature verification failed")

        return len(reasons) == 0, reasons

    def verify(
        self,
        manifest: WorkloadManifest,
        task_nonce: bytes,
        seed_commitment: SeedCommitment,
        challenge: Challenge,
        checkpoints: Sequence[Checkpoint],
        merkle_root: bytes,
        final_output_hash: bytes,
        proofs: Optional[Sequence[MerkleProof]] = None,
        do_full_replay: bool = False,
        signature: Optional[bytes] = None,
        public_key: Optional[Ed25519PublicKey] = None,
        signed_message: Optional[bytes] = None,
    ) -> VerificationDecision:
        reasons: List[str] = []

        static_ok, static_reasons = self.static_validate(
            manifest,
            seed_commitment,
            merkle_root,
            final_output_hash,
            checkpoints,
            signature,
            public_key,
            signed_message,
        )
        reasons.extend(static_reasons)

        if not static_ok:
            return VerificationDecision(
                task_id=manifest.task_id,
                status=AuditStatus.FAIL,
                static_ok=False,
                reasons=reasons,
                confidence_note="Static validation failed",
            )

        # Spot-check
        spot = self.auditor.perform_spot_check(
            manifest,
            task_nonce,
            challenge,
            checkpoints,
            merkle_root,
            proofs,
        )
        if not spot.all_matched:
            reasons.append(f"Spot-check failed: {spot.details}")
            return VerificationDecision(
                task_id=manifest.task_id,
                status=AuditStatus.FAIL,
                static_ok=True,
                spot_check=spot,
                reasons=reasons,
                confidence_note="One or more audited tiles did not match",
            )

        full_ok = None
        if do_full_replay:
            # Full independent execution
            from seed_engine.seed_derivation import derive_task_seed
            from seed_engine.prng import DeterministicPRNG
            import hashlib

            task_seed = derive_task_seed(self.server_secret, manifest.task_id, task_nonce)
            workload_nonce = hashlib.sha256(b"workload/" + manifest.task_id.encode()).digest()[:12]
            rng = DeterministicPRNG(task_seed, workload_nonce)
            recomputed_final, _ = self.adapter.execute(manifest, rng)
            full_ok = recomputed_final == final_output_hash
            if not full_ok:
                reasons.append("Full replay final output hash mismatch")
                return VerificationDecision(
                    task_id=manifest.task_id,
                    status=AuditStatus.FAIL,
                    static_ok=True,
                    spot_check=spot,
                    full_replay_ok=False,
                    reasons=reasons,
                    confidence_note="Full replay failed",
                )

        status = AuditStatus.PASS
        note = (
            f"Static OK + spot-check of {len(spot.selected_indices)} tiles passed"
            + (" + full replay OK" if full_ok else "")
        )
        return VerificationDecision(
            task_id=manifest.task_id,
            status=status,
            static_ok=True,
            spot_check=spot,
            full_replay_ok=full_ok,
            reasons=reasons,
            confidence_note=note,
        )
