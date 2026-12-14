"""Adversarial detection probability smoke tests."""

import hashlib
import secrets

import pytest

from seed_engine import derive_task_seed, SeedCommitment, DeterministicPRNG
from evidence_engine import MerkleTree
from evidence_engine.checkpoint import Checkpoint
from workload_engine import WorkloadManifest, TileComputeAdapter
from auditor import generate_challenge, select_checkpoints
from verification_engine import HybridVerifier, AuditStatus


def test_sampling_unbiased_range():
    from seed_engine.prng import DeterministicPRNG
    rng = DeterministicPRNG(secrets.token_bytes(32), secrets.token_bytes(12))
    selected = select_checkpoints(100, 10, rng)
    assert len(selected) == 10
    assert len(set(selected)) == 10
    assert all(0 <= i < 100 for i in selected)


def test_high_corruption_always_detected():
    """With 50% corruption and k=16 samples on 64 tiles, detection should be near certain."""
    server_secret = secrets.token_bytes(32)
    task_id = "detect-high"
    task_nonce = secrets.token_bytes(16)
    n = 64
    k = 16
    manifest = WorkloadManifest(
        task_id=task_id,
        workload_type="tile_compute",
        workload_version="1.0.0",
        num_tiles=n,
        work_per_tile=50,
    )
    adapter = TileComputeAdapter()
    task_seed = derive_task_seed(server_secret, task_id, task_nonce)
    seed_commit = SeedCommitment.from_seed(task_id, task_nonce, task_seed)
    wn = hashlib.sha256(b"workload/" + task_id.encode()).digest()[:12]
    rng = DeterministicPRNG(task_seed, wn)
    final, cps = adapter.execute(manifest, rng)

    # Corrupt 50%
    for i in range(0, n, 2):
        cps[i] = Checkpoint(
            task_id=cps[i].task_id,
            checkpoint_id=cps[i].checkpoint_id,
            workload_version=cps[i].workload_version,
            tile_index=cps[i].tile_index,
            input_commitment=cps[i].input_commitment,
            output_commitment=secrets.token_bytes(32),
        )
    tree = MerkleTree([c.hash() for c in cps])
    # Run several challenges; all should FAIL
    fails = 0
    trials = 5
    for _ in range(trials):
        challenge = generate_challenge(task_id, k)
        verifier = HybridVerifier(adapter, server_secret)
        decision = verifier.verify(
            manifest=manifest,
            task_nonce=task_nonce,
            seed_commitment=seed_commit,
            challenge=challenge,
            checkpoints=cps,
            merkle_root=tree.root,
            final_output_hash=secrets.token_bytes(32),
        )
        if decision.status == AuditStatus.FAIL:
            fails += 1
    assert fails == trials
