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
