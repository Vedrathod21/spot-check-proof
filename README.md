# Spot-Check Proof

**Cloud Dynasty Research Prototype v0.1**

Blockchain-free computational verification system.

> Volunteer ne sach mein compute kiya ya kachra bheja?  
> Deterministic seed + unpredictable random-step audit by an independent node.

## Core Idea

1. Every task receives a **deterministic seed** derived via HMAC-SHA-256.
2. Volunteer executes CPU workload and commits **Merkle root** of tile/checkpoint hashes + final output hash.
3. After commitment, an **unpredictable challenge** is revealed.
4. Independent auditor selects random tiles, recomputes them, and verifies Merkle inclusion.
5. Decision: **PASS / FAIL / INCONCLUSIVE**.

No blockchain required. Cryptographic evidence + independent recomputation.

## Quick Start

```bash
cd spot-check-proof
pip install -r requirements.txt
python -m demo.run_demo
pytest tests/ -v
```

## Architecture (Modules)

| Module | Responsibility |
|--------|----------------|
| `seed_engine` | HMAC seed derivation, ChaCha20 PRNG |
| `evidence_engine` | Checkpoints, Merkle tree, Ed25519 signatures |
| `workload_engine` | Pluggable adapters (tile_compute included) |
| `auditor` | Challenge generation, unbiased sampling, replay |
| `verification_engine` | Hybrid static + spot-check + full-replay |

## Workload

Current prototype ships with `TileComputeAdapter`:

- N independent tiles
- Each tile: domain-separated PRNG + deterministic arithmetic loops
- Bitwise reproducible across identical environments

New workloads implement the `WorkloadAdapter` interface.

## Security Notes

- Challenge is generated **after** result commitment.
- Sampling uses rejection sampling (no modulo bias).
- Detection probability for fraction `f` corruption with `k` samples (with replacement approx): `1-(1-f)^k`.
- Software-only verification cannot prove physical CPU identity; it proves computational correctness under the defined model.

## License

Research prototype — Cloud Dynasty 2026.
