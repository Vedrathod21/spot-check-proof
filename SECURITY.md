# Security Architecture & Audit Log (`scp/v2`)

## Cryptographic Primitives & Domain Separation

All cryptographic operations use protocol version `scp/v2` with explicit domain separation prefixes:
- **Seed derivation:** `HMAC-SHA256(keyRing[keyId], "SpotCheckProof/v2/seed" || keyId || 0x00 || taskId || 0x00 || taskNonce)`
- **Seed commitment:** `SHA256("SpotCheckProof/v2/seed_commit" || taskSeed)`
- **Checkpoint hashing:** `SHA256("SpotCheckProof/v2/checkpoint" || taskId || 0x00 || workloadVersion || uint32BE(checkpointId) || uint32BE(tileIndex) || inputCommitment || outputCommitment || stateCommitment)`
- **Volunteer signature:** `Ed25519("scp/v2" || taskId || merkleRoot || finalOutputHash)`
- **Challenge derivation:** `SHA256("SpotCheckProof/v2/challenge" || challengeSecret || merkleRoot || taskId)` with `expiresAt` TTL enforcement.

## Remediated Audit Findings

| ID | Severity | Finding & Fix |
|----|----------|---------------|
| `AUD-01` | CRITICAL | Challenge RNG and commitment were not bound to the volunteer's committed `merkleRoot` and lacked TTL expiry. Fixed in `generateChallenge()` / `deriveChallengeRng()` and stateful `COMMITTED -> CHALLENGED` enforcement. |
| `AUD-02` | HIGH | `modified_final_hash` could pass if `doFullReplay=false`. Fixed via mandatory aggregate hash consistency verification against committed tile `outputCommitment` values. |
| `AUD-03` | HIGH | Volatile array-length `seq` calculation collided after log pruning. Fixed via monotonic `ledgerSeqCounter` and append-only JSONL persistence verified on startup. |
| `AUD-04` | MEDIUM | Lacked protocol versioning, key rotation, adaptive sampling, and multi-auditor quorum disagreement (`INCONCLUSIVE`). Implemented across `spotCheckProof.ts`. |
| `AUD-05` | HIGH | Empty checkpoint arrays could throw during Merkle tree construction, and swapped tile indices or forged `inputCommitment` hashes were unchecked. Added structural per-tile validation in Layer 1. |
| `AUD-06` | MEDIUM | Missing task cancel/retry endpoints, rate limiting, and OpenAPI discovery. Added `/cancel`, `/retry`, rate limiter, and `/api/v1/openapi.json`. |

## Known Limitations

1. **No Hardware Attestation:** Software verification does not establish physical silicon identity.
2. **Local Append-Only Ledger:** Single-node JSONL file storage detects tampering via hash-chaining and Ed25519 signatures, but an attacker with host root + private key access could rewrite history unless off-host log replication is added.
3. **Single-Process Coordinator:** Worker/task coordination runs in a single Node.js process (`DistributedCoordinator`); multi-host clustering requires external database backing (e.g. PostgreSQL) in a future phase.
