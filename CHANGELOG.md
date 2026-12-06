# Changelog

All notable changes to **NetPulse** (`kip003/NetPulse-DEV` -> `kip003/NetPulse`) are documented in this file in accordance with **GNU General Public License v2.0 (Section 2a)**:

> *"You must cause the modified files to carry prominent notices stating that you changed the files and the date of any change."*

## Repository & Sync Policy

- **License**: GNU General Public License v2.0 (`LICENSE`)
- **Private Development Mirror (`origin`)**: `https://github.com/kip003/NetPulse-DEV.git`
- **Public Upstream (`public`)**: `https://github.com/kip003/NetPulse.git`
- **Automated Log Generation**: Run `make gpl-log` (or `./scripts/gpl-changelog.sh`) before syncing to append commit history, dates, authors, and modified file paths since `public/main`.
- **Sync to Public**: Run `make sync-public` (or `./scripts/sync-public.sh`) to review pending changes, verify GPLv2 modification notices, and push `main` to `public`.

---

### 2026-12-06 — Synced Development Changes (public/main..HEAD)

#### Commits
- `e012601` (2026-12-06, kip003): chore: add GPLv2 CHANGELOG, scripts, and NetPulse-DEV sync workflow
- `ffab5d7` (2026-12-06, kip003): chore: link public/main (401b625) as GPLv2 baseline ancestor
- `8d87379` (2026-12-05, kip003): fix: resolve concurrency races, UDP FD leak, Windows SSH resize, and build hygiene
- `1fe57da` (2026-12-05, kip003): feat: prepare NetPulse v1.1.1 release and documentation
- `ca6584b` (2026-11-25, Kip Casagranda): feat: initial NetPulse-Go commit with static build hygiene
- `53d3862` (2026-11-25, Kip Casagranda): chore: configure .gitignore and Makefile for static builds

#### Modified Files (GPLv2 Section 2a)
- `M` `ARCHITECTURAL_REVIEW.md`
- `A` `CHANGELOG.md`
- `M` `FEATURES_AND_SECURITY.md`
- `M` `Makefile`
- `M` `NETPULSE_CONVERSATION_STARTER.md`
- `R100` `NetPulse_Executive_Brief_and_Security_Architecture.docx`
- `M` `TECHNICAL_DOCUMENTATION.md`
- `A` `scripts/gpl-changelog.sh`
- `A` `scripts/sync-public.sh`

## [Unreleased - Private Dev]

### 2026-12-06 — GPLv2 Compliance & Private Dev Fork Setup
- **Author**: kip003
- **Base Commit**: `401b625` (`kip003/NetPulse` `main`)
- **Added**:
  - `LICENSE` — GNU General Public License v2.0 (linked from `kip003/NetPulse`).
  - `CHANGELOG.md` — GPLv2 Section 2(a) change log and sync policy.
  - `scripts/gpl-changelog.sh` — Generates GPLv2-compliant per-commit and per-file modification logs from `public/main..HEAD` and verifies modification notices in changed source files.
  - `scripts/sync-public.sh` — Safe, interactive sync workflow from `origin/main` (`NetPulse-DEV`) to `public/main` (`NetPulse`).
- **Modified**:
  - `Makefile` — Added `gpl-log`, `gpl-check`, `push-dev`, and `sync-public` targets.
