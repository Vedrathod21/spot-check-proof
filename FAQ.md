# 🧑‍🔬 Frequently Asked Questions (FAQ) — Spot-Check Proof

---

## General Questions

### What is Spot-Check Proof?
**Spot-Check Proof** (`scp/v2`, by **Cloud Dynasty**) is a blockchain-free computational verification platform. It enables a coordinator or auditor to independently verify that distributed CPU workers genuinely executed assigned deterministic work rather than returning fabricated, truncated, or stale outputs.

### Why was this project created?
Distributed and volunteer computing systems face a fundamental trust problem: full re-execution of every task wastes compute, while trusting workers blindly invites cheating. Spot-Check Proof was created to bridge that gap using lightweight cryptography—seed commitments, binary Merkle trees, Ed25519 signatures, and randomized tile spot-checks—without the cost or latency of a blockchain.

### Who can use this project?
- **Distributed systems & infrastructure engineers** building verifiable off-chain compute pipelines
- **Cryptography & security researchers** studying commit-reveal spot-checking, FAR/FRR trade-offs, and adversarial replay defenses
- **Students and developers** exploring deterministic PRNGs, Merkle inclusion proofs, `worker_threads` sandboxing, and multi-auditor quorum protocols

---

## Installation Questions

### How do I install this project?
1. Clone the repository to your local machine.
2. Run `npm install` to install runtime and TypeScript/Vite dependencies.
3. Run `npm run lint` and `npm run build` to verify compilation.
4. Start the full-stack Express + Vite server with `npm run dev` and visit `http://localhost:3000`.

### What are the requirements?
- **Node.js:** `v20` or newer (required for native `crypto` Ed25519/ChaCha20 support, `worker_threads`, and TypeScript tooling)
- **Package Manager:** `npm` (or `bun`)
- **Browser:** Any modern Chromium, Firefox, or Safari browser for the React Workbench UI

---

## Technical Questions

### Which technologies are used?
- **Backend & Cryptography:** Node.js, TypeScript (`tsx`), Express, native Node `crypto` (HMAC-SHA-256, SHA-256, ChaCha20, Ed25519), and V8 heap-limited `worker_threads`
- **Frontend:** React 18, Vite 5, Tailwind CSS v4, Lucide icons, and custom SVG charts/emblems styled with the Cloud Dynasty *Celestial Sovereignty* system
- **Persistence:** Atomic JSON state snapshots (`data/keyring.json`, `data/cluster-state.json`, `data/evidence/*.json`) and an append-only hash-chained JSONL audit ledger (`data/audit-ledger.jsonl`)

### Can I modify the source code?
Yes. The codebase is cleanly split into modular TypeScript files across `src/server/` (cryptography, distributed coordinator, auth, sandbox, storage) and `src/components/` (UI modules), making it straightforward to add custom workload adapters, verification policies, or ledger backends.

### Does it support APIs?
Yes. Every capability in the Workbench and Cluster UI is backed by REST JSON endpoints under `/api/*` and `/api/v1/*`, including task lifecycle routes, Ed25519 signed HTTP dispatch (`POST /api/v1/tasks/signed-parallel-dispatch`), benchmarking (`POST /api/v1/benchmark`), key rotation (`POST /api/v1/keys/rotate`), and a live OpenAPI 3.0.3 schema at `GET /api/v1/openapi.json`.

---

## Contribution Questions

### How can I contribute?
Fork the repository, create a feature or fix branch, implement your changes cleanly, verify everything passes `npm run lint`, `npm run build`, and `POST /api/run-tests` (`13/13`), and open a Pull Request. Full step-by-step instructions are in [`CONTRIBUTING.md`](CONTRIBUTING.md).

### How can I report bugs?
Use GitHub Issues together with the structured bug report template in [`.github/ISSUE_TEMPLATE/bug_report.md`](.github/ISSUE_TEMPLATE/bug_report.md). Include reproduction steps, expected vs. actual verdict/behavior, environment details, and any API or console logs.

---

## Support

If you need help running Spot-Check Proof, interpreting verification verdicts (`PASS` / `FAIL` / `INCONCLUSIVE`), or proposing improvements:

- Check [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`SECURITY.md`](SECURITY.md) for deep technical details
- Open a GitHub Issue with your question or bug report
- Reach out to **Rathod Ved Manishkumar** via the contact channels listed in [`AUTHOR/ABOUT.md`](AUTHOR/ABOUT.md)
