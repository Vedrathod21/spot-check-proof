# Spot-Check Proof (`scp/v2`)

**Cloud Dynasty — Deterministic Blockchain-Free Computational Verification Platform (v0.3.0)**

Spot-Check Proof independently verifies whether distributed CPU worker nodes genuinely performed assigned deterministic computational work using cryptographic commitments, Merkle checkpoint proofs, Ed25519 signatures, and unbiased post-commitment spot-check sampling—without blockchain consensus or gas fees.

## Quick Start

```bash
npm install
npm run lint
npm run build
npm run dev
```

The server listens on `http://0.0.0.0:3000`, serving the React Workbench UI and REST APIs.

## Core Architecture

| File | Responsibility |
|------|----------------|
| `src/server/spotCheckProof.ts` | `scp/v2` domain-separated HMAC-SHA-256 seed derivation, rotating key ring, ChaCha20 PRNG, 4 CPU workload adapters (`tile_compute`, `raytrace_tile`, `scientific_matrix`, `data_pipeline`), binary Merkle tree & proofs, Ed25519 signatures, Merkle-bound commit-reveal challenges with TTL, 3-layer hybrid verifier, multi-auditor quorum, Experiment 001, and core unit/adversarial tests. |
| `src/server/distributedEngine.ts` | Stateful task leasing (`CREATED -> LEASED -> COMMITTED -> CHALLENGED -> VERIFIED \| CANCELLED`), task retry recovery, worker Ed25519 registration & heartbeats, fair reputation scoring, and live security alerts. |
| `src/server/storage.ts` | Durable atomic persistence for `ServerKeyRing` (`data/keyring.json`), cluster workers/tasks/alerts (`data/cluster-state.json`), verified task evidence snapshots (`data/evidence/*.json`), and append-only hash-chained ledger (`data/audit-ledger.jsonl`). |
| `src/server/workerAuth.ts` | Ed25519 signed HTTP request verification (`scp-auth-v1`) with 60s clock skew check and anti-replay nonce tracking. |
| `src/server/workerSandbox.ts` | V8 heap-limited (`64 MB`) parallel `worker_threads` tile execution with timeout enforcement and sequential-vs-parallel bitwise parity benchmarking. |
| `server.ts` | Express API server (`/api/*` + `/api/v1/*`), per-IP sliding-window rate limiter, schema validation, and `/api/v1/openapi.json`. |
| `src/App.tsx`, `src/components/*` | Verification Workbench, Cluster & Nodes dashboard, Experiment 001 detection curves, Signed Audit Ledger, and Live Tests & Security Audit views. |

## API Endpoints (`/api/v1/*`)

- `GET /api/v1/health` — Coordinator health and active HMAC key ring status
- `GET /api/v1/openapi.json` — OpenAPI 3.0.3 schema
- `POST /api/v1/keys/rotate` — Rotate active HMAC key while retaining prior keys for in-flight tasks
- `GET /api/v1/workers` / `POST /api/v1/workers/register` / `POST /api/v1/workers/:id/heartbeat`
- `GET|POST /api/v1/tasks` & `/submit`, `/challenge`, `/verify`, `/cancel`, `/retry`, `/evidence`
- `POST /api/v1/tasks/signed-parallel-dispatch` — Execute task in sandboxed `worker_threads` + Ed25519 signed HTTP auth + verify
- `POST /api/v1/benchmark` — Run sequential vs parallel `worker_threads` benchmark and bitwise parity check
- `GET /api/v1/security/alerts`, `GET /api/v1/ledger/export`, `GET /api/v1/audit-report`

## Honest Scope & Security Boundaries

- **Software-only verification:** Cryptographic commitments and deterministic replay verify computational integrity under the defined software/PRNG model; they do not prove physical CPU hardware identity or remote enclave attestation.
- **Probabilistic vs deterministic guarantees:** Layer 2 spot-checking detects partial corruption of fraction `f` with `1 - (1 - f)^k` probability under unbiased sampling; `high_assurance` policy or `doFullReplay=true` performs full deterministic replay.
- **Tamper-evident vs absolute immutability:** The append-only JSONL ledger provides local hash-chain + Ed25519 tamper detection without claiming distributed Byzantine immutability.
