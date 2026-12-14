# System Architecture — Spot-Check Proof (`v0.2.1`)

## 7-Stage Protocol Flow

1. **Task Assign (`TASK_ASSIGN`):** Coordinator assigns deterministic workload manifest (`protocolVersion`, `taskId`, `workloadType`, `numTiles`, `workPerTile`, `profile`, `keyId`) and 16-byte nonce with a 300s lease TTL.
2. **Seed Commit (`SEED_COMMIT`):** Seed engine derives task seed via key-versioned HMAC-SHA-256 and publishes SHA-256 seed commitment.
3. **Execution & Commit (`TASK_RESULT`):** Volunteer computes `N` independent tiles via ChaCha20 deterministic PRNG, builds binary SHA-256 Merkle tree over tile checkpoints, and signs `scp/v2 || taskId || merkleRoot || finalOutputHash` with Ed25519.
4. **Post-Commit Challenge (`AUDIT_CHALLENGE`):** Challenge authority issues fresh 32-byte `challengeSecret` bound to the volunteer's committed `merkleRoot` with `expiresAt` TTL and policy-adjusted sample size `k`.
5. **Proof Extraction (`AUDIT_EVIDENCE`):** Rejection-sampled Fisher-Yates selects `k` unique tile indices without modulo bias; Merkle inclusion proofs are extracted.
6. **Multi-Auditor Replay (`REPLAY_RESULT`):** Independent auditors (`auditor-alpha`, `auditor-beta`) recompute sampled tiles and verify Merkle inclusion and aggregate output hash consistency; disagreement triggers `INCONCLUSIVE`.
7. **Verdict & Ledger (`VERIFY_REPORT`):** Hybrid decision (`PASS` / `FAIL` / `INCONCLUSIVE`) updates fair worker reputation (`TRUSTED`, `PROBATION`, `FLAGGED`) and appends a hash-chained, Ed25519-signed entry to `data/audit-ledger.jsonl`.
