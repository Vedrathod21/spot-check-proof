"""Merkle tree unit tests."""

import hashlib

import pytest

from evidence_engine.merkle import MerkleTree, MerkleProof


def test_single_leaf():
    leaf = hashlib.sha256(b"only").digest()
    tree = MerkleTree([leaf])
    assert tree.root == leaf  # single leaf is the root after internal hash? 
    # Our implementation hashes leaves if not 32? Wait, we pass already hashed.
    # Actually in code: layer = [_hash(leaf) if len !=32 else leaf]
    # Since we pass 32-byte, root == leaf for n=1
    assert len(tree.layers) == 1


def test_proof_verifies():
    leaves = [hashlib.sha256(str(i).encode()).digest() for i in range(8)]
    tree = MerkleTree(leaves)
    for i in range(8):
        proof = tree.get_proof(i)
        assert proof.verify()
        assert proof.root == tree.root
        assert proof.leaf_index == i


def test_tampered_proof_fails():
    leaves = [hashlib.sha256(str(i).encode()).digest() for i in range(4)]
    tree = MerkleTree(leaves)
    proof = tree.get_proof(1)
    # Tamper sibling
    bad_siblings = list(proof.siblings)
    bad_siblings[0] = hashlib.sha256(b"tamper").digest()
    bad = MerkleProof(
        leaf_index=proof.leaf_index,
        leaf_hash=proof.leaf_hash,
        siblings=bad_siblings,
        root=proof.root,
    )
    assert not bad.verify()
