"""End-to-end integration: genuine PASS, adversarial FAIL."""

import hashlib
import secrets

import pytest

from seed_engine import derive_task_seed, SeedCommitment, DeterministicPRNG
from evidence_engine import MerkleTree
from workload_engine import WorkloadManifest, TileComputeAdapter
from auditor import generate_challenge
from verification_engine import HybridVerifier, AuditStatus


def test_genuine_pass():
    server_secret = secrets.token_bytes(32)
    task_id = "e2e-genuine"
    task_nonce = secrets.token_bytes(16)
    manifest = WorkloadManifest(
        task_id=task_id,
        workload_type="tile_compute",
        workload_version="1.0.0",
        num_tiles=32,
        work_per_tile=200,
    )
    adapter = TileComputeAdapter()
    task_seed = derive_task_seed(server_secret, task_id, task_nonce)
    seed_commit = SeedCommitment.from_seed(task_id, task_nonce, task_seed)
    wn = hashlib.sha256(b"workload/" + task_id.encode()).digest()[:12]
    rng = DeterministicPRNG(task_seed, wn)
    final, cps = adapter.execute(manifest, rng)
    tree = MerkleTree([c.hash() for c in cps])
    challenge = generate_challenge(task_id, k=6)
    verifier = HybridVerifier(adapter, server_secret)
    decision = verifier.verify(
        manifest=manifest,
        task_nonce=task_nonce,
        seed_commitment=seed_commit,
        challenge=challenge,
        checkpoints=cps,
        merkle_root=tree.root,
        final_output_hash=final,
        do_full_replay=True,
    )
    assert decision.status == AuditStatus.PASS
    assert decision.static_ok
    assert decision.spot_check is not None
    assert decision.spot_check.all_matched
    assert decision.full_replay_ok is True


def test_adversarial_fail():
    server_secret = secrets.token_bytes(32)
    task_id = "e2e-adversarial"
    task_nonce = secrets.token_bytes(16)
    manifest = WorkloadManifest(
        task_id=task_id,
        workload_type="tile_compute",
        workload_version="1.0.0",
        num_tiles=32,
        work_per_tile=200,
    )
    adapter = TileComputeAdapter()
    task_seed = derive_task_seed(server_secret, task_id, task_nonce)
    seed_commit = SeedCommitment.from_seed(task_id, task_nonce, task_seed)
    wn = hashlib.sha256(b"workload/" + task_id.encode()).digest()[:12]
    rng = DeterministicPRNG(task_seed, wn)
    final, cps = adapter.execute(manifest, rng)

    # Corrupt half the tiles
    from evidence_engine.checkpoint import Checkpoint
    for i in range(0, 32, 2):
        cps[i] = Checkpoint(
            task_id=cps[i].task_id,
            checkpoint_id=cps[i].checkpoint_id,
            workload_version=cps[i].workload_version,
            tile_index=cps[i].tile_index,
            input_commitment=cps[i].input_commitment,
            output_commitment=secrets.token_bytes(32),
        )
    tree = MerkleTree([c.hash() for c in cps])
    challenge = generate_challenge(task_id, k=8)
    verifier = HybridVerifier(adapter, server_secret)
    decision = verifier.verify(
        manifest=manifest,
        task_nonce=task_nonce,
        seed_commitment=seed_commit,
        challenge=challenge,
        checkpoints=cps,
        merkle_root=tree.root,
        final_output_hash=secrets.token_bytes(32),
        do_full_replay=False,
    )
    assert decision.status == AuditStatus.FAIL
    assert decision.spot_check is not None
    assert not decision.spot_check.all_matched
