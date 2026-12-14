"""Workload adapter tests."""

import hashlib
import secrets

import pytest

from seed_engine.seed_derivation import derive_task_seed
from seed_engine.prng import DeterministicPRNG
from workload_engine import WorkloadManifest, TileComputeAdapter


def _make_rng(task_id: str, secret: bytes, nonce: bytes) -> DeterministicPRNG:
    seed = derive_task_seed(secret, task_id, nonce)
    wn = hashlib.sha256(b"workload/" + task_id.encode()).digest()[:12]
    return DeterministicPRNG(seed, wn)


def test_tile_compute_deterministic():
    secret = secrets.token_bytes(32)
    tid = "wl-test"
    nonce = secrets.token_bytes(16)
    manifest = WorkloadManifest(
        task_id=tid,
        workload_type="tile_compute",
        workload_version="1.0.0",
        num_tiles=16,
        work_per_tile=100,
    )
    adapter = TileComputeAdapter()
    rng1 = _make_rng(tid, secret, nonce)
    rng2 = _make_rng(tid, secret, nonce)
    final1, cps1 = adapter.execute(manifest, rng1)
    final2, cps2 = adapter.execute(manifest, rng2)
    assert final1 == final2
    assert len(cps1) == 16
    for a, b in zip(cps1, cps2):
        assert a.output_commitment == b.output_commitment


def test_replay_matches_execute():
    secret = secrets.token_bytes(32)
    tid = "replay-test"
    nonce = secrets.token_bytes(16)
    manifest = WorkloadManifest(
        task_id=tid,
        workload_type="tile_compute",
        workload_version="1.0.0",
        num_tiles=10,
        work_per_tile=50,
    )
    adapter = TileComputeAdapter()
    rng = _make_rng(tid, secret, nonce)
    final, cps = adapter.execute(manifest, rng)

    # Fresh RNG for replay (same seed)
    for i, cp in enumerate(cps):
        rng_r = _make_rng(tid, secret, nonce)
        recomputed = adapter.replay_tile(manifest, i, rng_r)
        assert recomputed == cp.output_commitment
