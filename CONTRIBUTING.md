# Contributing Guidelines

Thank you for your interest in contributing to **Spot-Check Proof** (Cloud Dynasty)!

## How to Contribute

1. Fork the repository.
2. Clone your fork:
   ```bash
   git clone https://github.com/<your-username>/spot-check-proof.git
   ```
3. Create a new branch:
   ```bash
   git checkout -b feat/your-feature-name
   ```
4. Make your changes cleanly across the modular `src/server/` or `src/` components.
5. Test your changes:
   - Run `npm run lint` (`tsc --noEmit`)
   - Run `npm run build` (`vite build`)
   - Start `npm run dev` and verify all live cryptographic tests pass via **Tests & Audit** (`POST /api/run-tests`)
6. Commit your changes with clear, descriptive commit messages.
7. Open a Pull Request describing the motivation, changes, and verification results.

## Code Guidelines

- Write clean, strongly typed, and readable TypeScript code.
- Follow existing coding conventions and Cloud Dynasty UI styling tokens (`src/index.css`).
- Never introduce hardcoded secrets or weaken cryptographic validation boundaries.
- Add concise comments where cryptographic invariants or non-obvious logic benefit from context.
- Update documentation (`README.md`, `FAQ.md`, `ARCHITECTURE.md`, `SECURITY.md`) when behavior or APIs change.
- Always test before submitting changes.

## Reporting Issues

Use GitHub Issues (with [`.github/ISSUE_TEMPLATE/bug_report.md`](.github/ISSUE_TEMPLATE/bug_report.md)) to report bugs, unexpected verification verdicts, or feature suggestions.

Thank you for helping improve this project!
