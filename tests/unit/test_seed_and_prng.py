"""Unit tests for seed derivation and deterministic PRNG."""

import hashlib
import secrets

import pytest

from seed_engine.seed_derivation import derive_task_seed, SeedCommitment
from seed_engine.prng import DeterministicPRNG


def test_seed_derivation_deterministic():
    secret = b"x" * 32
    tid = "task-abc"
    nonce = b"n" * 16
    s1 = derive_task_seed(secret, tid, nonce)
    s2 = derive_task_seed(secret, tid, nonce)
    assert s1 == s2
    assert len(s1) == 32


def test_seed_derivation_changes_with_inputs():
    secret = b"x" * 32
    s1 = derive_task_seed(secret, "t1", b"n" * 16)
    s2 = derive_task_seed(secret, "t2", b"n" * 16)
    s3 = derive_task_seed(secret, "t1", b"m" * 16)
    assert s1 != s2
    assert s1 != s3


def test_seed_commitment_roundtrip():
    secret = secrets.token_bytes(32)
    tid = "commit-test"
    nonce = secrets.token_bytes(16)
    seed = derive_task_seed(secret, tid, nonce)
    commit = SeedCommitment.from_seed(tid, nonce, seed)
    assert commit.verify(seed)
    assert not commit.verify(secrets.token_bytes(32))


def test_prng_reproducible():
    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    r1 = DeterministicPRNG(key, nonce)
    r2 = DeterministicPRNG(key, nonce)
    assert r1.get_bytes(100) == r2.get_bytes(100)
    assert r1.get_uint64() == r2.get_uint64()


def test_prng_different_keys_diverge():
    nonce = b"\x00" * 12
    r1 = DeterministicPRNG(b"\x01" * 32, nonce)
    r2 = DeterministicPRNG(b"\x02" * 32, nonce)
    assert r1.get_bytes(32) != r2.get_bytes(32)


def test_prng_fork_domain_separation():
    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    parent = DeterministicPRNG(key, nonce)
    c1 = parent.fork(b"domain-A")
    c2 = parent.fork(b"domain-B")
    c1b = parent.fork(b"domain-A")
    assert c1.get_bytes(16) == c1b.get_bytes(16)
    assert c1.get_bytes(16) != c2.get_bytes(16)
