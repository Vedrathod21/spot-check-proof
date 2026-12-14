# 🚀 Spot-Check Proof (`scp/v2`)

**Cloud Dynasty — Deterministic, Blockchain-Free Computational Verification Platform (`v0.3.0`)**

---

## 📌 What is this project?

**Spot-Check Proof** is a blockchain-free, deterministic computational integrity and verification platform built under **Cloud Dynasty**. It helps developers, researchers, and distributed compute coordinators independently verify whether an untrusted worker or volunteer node genuinely executed an assigned CPU workload—or returned fabricated, partially corrupted, or replayed results—using cryptographic seed commitments, Merkle checkpoint proofs, Ed25519 signatures, and unbiased post-commitment spot-check sampling.

---

## 🎯 Problem Statement

Many users, distributed compute projects, and platform engineers face critical verification challenges such as:

- **Prohibitively expensive full replay:** Re-executing 100% of every distributed task defeats the cost and throughput benefits of offloading computation to volunteer or worker nodes.
- **Selective / partial cheating:** Dishonest nodes may compute a small fraction of tiles honestly and fabricate or corrupt the remaining outputs unless every commitment is cryptographically bound before challenge reveal.
- **Blockchain overhead & gas fees:** On-chain verification or consensus schemes introduce latency, transaction fees, and complexity even when off-chain cryptographic proof-of-execution is sufficient.
- **Weak non-repudiation & replay exposure:** Without signed worker payloads, Merkle-bound challenges with strict TTLs, and tamper-evident logs, old outputs or mismatched seeds can be replayed across tasks.

---

## ✨ Features

- **3-Layer Hybrid Verification Pipeline (`scp/v2`):**
  - **Layer 1 (Static & Cryptographic Validation):** Checks checkpoint schema integrity, version/manifest bindings, Ed25519 payload signatures, seed/task commitments, and challenge TTL freshness.
  - **Layer 2 (Unbiased Spot-Check Sampling & Replay):** Derives deterministic challenges bound to the committed Merkle root (`1 - (1 - f)^k` detection model), verifies Merkle inclusion proofs, and replays sampled tiles across a multi-auditor quorum (`PASS` / `FAIL` / `INCONCLUSIVE`).
  - **Layer 3 (Optional Full Replay):** Supports full deterministic tile-by-tile verification via `high_assurance` policy or `doFullReplay=true`.
- **Four Deterministic CPU Workload Adapters:** `tile_compute`, `raytrace_tile`, `scientific_matrix`, and `data_pipeline`, supporting both `bitwise_deterministic` and `numerically_tolerant` profiles.
- **Distributed Cluster Coordinator & Sandboxed Execution:** Stateful task leasing (`CREATED → LEASED → COMMITTED → CHALLENGED → VERIFIED | CANCELLED`), Ed25519 signed HTTP worker auth (`scp-auth-v1`) with anti-replay nonces, reputation scoring, and V8 heap-limited (`64 MB`) parallel `worker_threads` execution.
- **Interactive Cloud Dynasty Workbench UI:** Five-view web console (**Workbench**, **Cluster**, **Experiment 001**, **Audit Ledger**, **Tests & Audit**) with interactive tile matrices, Merkle path inspection, empirical detection curves, and live cryptographic self-tests (`13/13`).
- **Durable Atomic Persistence:** Persists rotating HMAC key rings (`data/keyring.json`), cluster state (`data/cluster-state.json`), verified task evidence (`data/evidence/*.json`), and an append-only hash-chained Ed25519 ledger (`data/audit-ledger.jsonl`).

---

## 🛠️ Tech Stack

- **Runtime & Server:** Node.js, TypeScript (`tsx`), Express (`server.ts`), `worker_threads`, Node `crypto` (HMAC-SHA-256, SHA-256, ChaCha20, Ed25519)
- **Frontend:** React 18, TypeScript, Vite 5, Tailwind CSS v4 (`@tailwindcss/vite`), Lucide React
- **Visual System:** Cloud Dynasty *Celestial Sovereignty* design tokens (`Cormorant Garamond`, `Instrument Serif`, `Manrope`, `Space Grotesk`, `IBM Plex Mono`)
- **API & Testing:** REST JSON API (`/api/v1/*`), OpenAPI 3.0.3 schema (`/api/v1/openapi.json`), built-in live unit & adversarial test runner (`POST /api/run-tests`)

---

## 📥 Installation

### Prerequisites

- **Node.js** `v20+`
- **npm** (or **bun**)

### Setup Steps

```bash
# 1. Clone the repository
git clone https://github.com/Vedrathod21/spot-check-proof.git
cd spot-check-proof

# 2. Install dependencies
npm install

# 3. Verify TypeScript types and build the frontend bundle
npm run lint
npm run build

# 4. Start the full-stack development server (port 3000)
npm run dev
```

For production execution after building:

```bash
npm start
```

---

## 🚀 How to Use

1. **Open the Workbench:** Navigate to `http://localhost:3000` in your browser after starting `npm run dev`.
2. **Simulate Attacks & Policies (`Workbench` tab):** Choose a workload adapter, set total tiles (`N`) and audit sample size (`k`), pick an honest or adversarial scenario (e.g., *Partial Checkpoint Fabrication*, *Forged Ed25519 Signature*, *Replay Attack*), and click **Run Audit**.
3. **Inspect Cluster & Parallel Dispatch (`Cluster` tab):** Register or heartbeat worker nodes, rotate server HMAC keys (`POST /api/v1/keys/rotate`), dispatch signed parallel `worker_threads` tasks, or run sequential-vs-parallel bitwise parity benchmarks.
4. **Analyze Detection Curves (`Experiment 001` tab):** Run multi-trial statistical evaluations comparing empirical FAR/FRR and CPU overhead savings against the theoretical `1 - (1 - f)^k` model.
5. **Audit the Ledger & Live Tests (`Audit Ledger` / `Tests & Audit` tabs):** Inspect the Ed25519-signed hash-chained log and execute the live 13-test cryptographic verification suite.

### Key REST API Endpoints

- `GET /api/v1/health` — Coordinator health and active HMAC key ring status
- `GET /api/v1/openapi.json` — OpenAPI 3.0.3 specification
- `POST /api/v1/keys/rotate` — Rotate active HMAC key while preserving prior keys for in-flight tasks
- `GET|POST /api/v1/tasks` & `/submit`, `/challenge`, `/verify`, `/cancel`, `/retry`, `/evidence`
- `POST /api/v1/tasks/signed-parallel-dispatch` — Sandboxed parallel execution + `scp-auth-v1` signed HTTP auth
- `POST /api/v1/benchmark` — Sequential vs. parallel `worker_threads` bitwise parity benchmark
- `POST /api/run-tests` — Execute all unit, integration, and adversarial verification tests

---

## 🏗️ Project Architecture

The project follows a modular four-layer architecture:

### Input Layer
- **Frontend Controls & API Schemas (`src/App.tsx`, `src/components/ClusterWorkersView.tsx`, `server.ts`):** Captures task manifests (`taskId`, `workloadType`, `numTiles`, `workPerTile`, `kSample`, `profile`, `policy`), worker heartbeats, Ed25519 signed HTTP headers (`scp-auth-v1`), and rate-limited REST inputs.

### Processing Layer
- **Seed & Parallel Execution (`src/server/spotCheckProof.ts`, `src/server/workerSandbox.ts`):** Derives domain-separated HMAC-SHA-256 task seeds from the rotating `ServerKeyRing`, runs ChaCha20 deterministic PRNG per tile across 4 CPU workload adapters, and executes parallel tiles inside `64 MB` V8 heap-limited `worker_threads` sandboxes.

### Logic Layer
- **Cryptographic Commitments, Quorum & Coordinator (`src/server/spotCheckProof.ts`, `src/server/distributedEngine.ts`, `src/server/workerAuth.ts`):** Builds binary Merkle checkpoint trees, signs commitments with Ed25519, issues Merkle-bound commit-reveal challenges with TTLs, enforces Layer 1/2/3 verification + multi-auditor quorum consensus, checks anti-replay nonces, and updates worker reputation & security alerts.

### Output Layer
- **Durable Storage & Observatory UI (`src/server/storage.ts`, `src/App.tsx`, `src/components/DetectionCurveChart.tsx`):** Persists atomic JSON snapshots and the append-only hash-chained audit ledger (`data/audit-ledger.jsonl`), exposes OpenAPI/health telemetry, and renders interactive tile matrices, Merkle inclusion proof trees, and detection probability curves.

---

## 💡 Why use this project?

- **Dramatic CPU verification savings:** Auditors verify `k` randomly sampled tiles instead of replaying all `N` tiles while preserving strong probabilistic tamper detection (`1 - (1 - f)^k`).
- **Zero blockchain dependency:** Achieves non-repudiation, commit-reveal fairness, and tamper-evident audit logging using standard cryptography (HMAC-SHA-256, ChaCha20, Merkle trees, Ed25519) with millisecond latency.
- **Honest engineering boundaries:** Transparently separates software deterministic replay guarantees from hardware/enclave attestation (`SECURITY.md`, `ARCHITECTURE.md`).

---

## ❓ Frequently Asked Questions (FAQ)

### What is this project?
Spot-Check Proof is a deterministic computational verification platform that audits whether volunteer or distributed CPU workers genuinely executed assigned tasks using Merkle commitments, Ed25519 signatures, and randomized tile replay—without any blockchain.

### Is this project free?
The source code in this repository is open for inspection, learning, and research evaluation. Note that `package.json` currently sets `"private": true` and no formal OSS `LICENSE` file is bundled yet—check with the repository author before commercial redistribution.

### How can I install it?
Ensure Node.js `v20+` is installed, clone the repository, run `npm install`, validate with `npm run lint && npm run build`, and launch the server via `npm run dev` on port `3000`.

### Can developers contribute?
Yes! Contributions—including new workload adapters, cryptographic test cases, performance improvements, and UI enhancements—are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the workflow and guidelines.

### Is it suitable for beginners?
Yes. While the cryptography and distributed state machine are production-structured, the interactive Workbench UI, clear modular TypeScript files (`src/server/`), and built-in test suite make it approachable for learners exploring applied cryptography and distributed systems.

---

## 🤝 Contributing

Contributions are welcome and appreciated! Please review [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a Pull Request to follow coding, testing, and documentation standards.

---

## 🐛 Issues and Feedback

Found a bug, edge case, or unexpected verification outcome? Open an issue using the structured bug report template at [`.github/ISSUE_TEMPLATE/bug_report.md`](.github/ISSUE_TEMPLATE/bug_report.md).

---

## 📄 License

This project is developed by **Rathod Ved Manishkumar** under **Cloud Dynasty** (`package.json` currently marks `"private": true`). Please add or refer to an explicit `LICENSE` file if publishing under an open-source license (such as MIT or Apache-2.0).

---

## ⭐ Support

If you find **Spot-Check Proof** useful for your research, distributed computing experiments, or applied cryptography learning:

- Star the repository on GitHub to support ongoing development
- Share feedback or test new attack scenarios in the Workbench
- Connect with the author via [`AUTHOR/ABOUT.md`](AUTHOR/ABOUT.md)
