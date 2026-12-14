#!/usr/bin/env python3
"""
Spot-Check Proof — End-to-End Demo
==================================
Demonstrates:
1. Task creation + deterministic seed
2. Volunteer genuine computation + evidence
3. Unpredictable challenge
4. Independent auditor spot-check → PASS
5. Adversarial (fabricated) submission → FAIL
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sys
from pathlib import Path

# Allow running from project root
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from seed_engine import derive_task_seed, SeedCommitment, DeterministicPRNG
from evidence_engine import MerkleTree, KeyPair, sign_bytes
from workload_engine import WorkloadManifest, TileComputeAdapter
from auditor import generate_challenge
from verification_engine import HybridVerifier, AuditStatus


def print_header(title: str) -> None:
    print("\n" + "=" * 60)
    print(f"  {title}")
    print("=" * 60)


def run_genuine_case() -> bool:
    print_header("CASE 1: GENUINE VOLUNTEER COMPUTATION")

    server_secret = secrets.token_bytes(32)
    task_id = "demo-task-001"
    task_nonce = secrets.token_bytes(16)
    num_tiles = 64
    work_per_tile = 500
    k_sample = 8  # sample 8 tiles (~12.5%)

    manifest = WorkloadManifest(
        task_id=task_id,
        workload_type="tile_compute",
        workload_version="1.0.0",
        num_tiles=num_tiles,
        work_per_tile=work_per_tile,
    )

    # Seed
    task_seed = derive_task_seed(server_secret, task_id, task_nonce)
    seed_commit = SeedCommitment.from_seed(task_id, task_nonce, task_seed)
    print(f"Task ID          : {task_id}")
    print(f"Seed commitment  : {seed_commit.commitment.hex()[:32]}...")
    print(f"Num tiles        : {num_tiles}")
    print(f"Work per tile    : {work_per_tile}")
    print(f"Sample size k    : {k_sample}")

    # Volunteer executes
    workload_nonce = hashlib.sha256(b"workload/" + task_id.encode()).digest()[:12]
    rng = DeterministicPRNG(task_seed, workload_nonce)
    adapter = TileComputeAdapter()
    final_hash, checkpoints = adapter.execute(manifest, rng)

    leaf_hashes = [c.hash() for c in checkpoints]
    tree = MerkleTree(leaf_hashes)
    print(f"Merkle root      : {tree.root.hex()[:32]}...")
    print(f"Final output hash: {final_hash.hex()[:32]}...")

    # Sign evidence (volunteer key)
    kp = KeyPair.generate()
    message = tree.root + final_hash
    sig = sign_bytes(kp.private_key, message)

    # Challenge (after commitment)
    challenge = generate_challenge(task_id, k_sample)
    print(f"Challenge commit : {challenge.commitment.hex()[:32]}...")

    # Auditor / Verifier
    verifier = HybridVerifier(adapter, server_secret)
    # Generate proofs for selected tiles (in real system volunteer supplies on request)
    decision = verifier.verify(
        manifest=manifest,
        task_nonce=task_nonce,
        seed_commitment=seed_commit,
        challenge=challenge,
        checkpoints=checkpoints,
        merkle_root=tree.root,
        final_output_hash=final_hash,
        proofs=None,  # optional
        do_full_replay=False,
        signature=sig,
        public_key=kp.public_key,
        signed_message=message,
    )

    print(f"\nVERIFICATION STATUS: {decision.status.value}")
    print(f"Confidence note   : {decision.confidence_note}")
    if decision.spot_check:
        print(f"Selected indices  : {decision.spot_check.selected_indices}")
        print(f"All matched       : {decision.spot_check.all_matched}")
    return decision.status == AuditStatus.PASS


def run_adversarial_case() -> bool:
    print_header("CASE 2: ADVERSARIAL (FABRICATED) SUBMISSION")

    server_secret = secrets.token_bytes(32)
    task_id = "demo-task-002"
    task_nonce = secrets.token_bytes(16)
    num_tiles = 64
    work_per_tile = 500
    k_sample = 8

    manifest = WorkloadManifest(
        task_id=task_id,
        workload_type="tile_compute",
        workload_version="1.0.0",
        num_tiles=num_tiles,
        work_per_tile=work_per_tile,
    )

    task_seed = derive_task_seed(server_secret, task_id, task_nonce)
    seed_commit = SeedCommitment.from_seed(task_id, task_nonce, task_seed)

    adapter = TileComputeAdapter()
    workload_nonce = hashlib.sha256(b"workload/" + task_id.encode()).digest()[:12]
    rng = DeterministicPRNG(task_seed, workload_nonce)

    # Honest computation first
    final_hash, checkpoints = adapter.execute(manifest, rng)

    # FABRICATE: corrupt 20% of tile outputs
    corrupt_count = 0
    for i, cp in enumerate(checkpoints):
        if i % 5 == 0:  # every 5th tile
            # Replace output commitment with garbage
            from evidence_engine.checkpoint import Checkpoint
            fake_out = secrets.token_bytes(32)
            checkpoints[i] = Checkpoint(
                task_id=cp.task_id,
                checkpoint_id=cp.checkpoint_id,
                workload_version=cp.workload_version,
                tile_index=cp.tile_index,
                input_commitment=cp.input_commitment,
                output_commitment=fake_out,
            )
            corrupt_count += 1

    leaf_hashes = [c.hash() for c in checkpoints]
    tree = MerkleTree(leaf_hashes)
    # Also fake the final hash
    final_hash = secrets.token_bytes(32)

    print(f"Corrupted tiles  : {corrupt_count} / {num_tiles} ({100*corrupt_count/num_tiles:.0f}%)")
    print(f"Merkle root (fake): {tree.root.hex()[:32]}...")

    challenge = generate_challenge(task_id, k_sample)
    verifier = HybridVerifier(adapter, server_secret)
    decision = verifier.verify(
        manifest=manifest,
        task_nonce=task_nonce,
        seed_commitment=seed_commit,
        challenge=challenge,
        checkpoints=checkpoints,
        merkle_root=tree.root,
        final_output_hash=final_hash,
        do_full_replay=False,
    )

    print(f"\nVERIFICATION STATUS: {decision.status.value}")
    print(f"Confidence note   : {decision.confidence_note}")
    if decision.spot_check:
        print(f"Selected indices  : {decision.spot_check.selected_indices}")
        print(f"Matched           : {decision.spot_check.matched}")
        print(f"Details           : {decision.spot_check.details}")

    # We expect FAIL
    return decision.status == AuditStatus.FAIL


def main() -> int:
    print("CLOUD DYNASTY  ·  SPOT-CHECK PROOF  ·  RESEARCH PROTOTYPE v0.1")
    print("Deterministic seeds · Unpredictable challenges · Independent audit")
    print("Blockchain-free computational integrity\n")

    ok1 = run_genuine_case()
    ok2 = run_adversarial_case()

    print_header("DEMO SUMMARY")
    print(f"Genuine case detected as PASS : {ok1}")
    print(f"Adversarial case detected as FAIL : {ok2}")
    success = ok1 and ok2
    print(f"\nOverall demo result: {'SUCCESS' if success else 'FAILURE'}")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
