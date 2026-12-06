#!/usr/bin/env bash
# ==============================================================================
# sync-public.sh — Sync private NetPulse-DEV (origin) to public NetPulse (public)
# Modified: 2026-12-06 — Initial creation with GPLv2 Section 2(a) gate
# ==============================================================================
set -euo pipefail

AUTO_YES=false
SKIP_GPL_CHECK=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes)       AUTO_YES=true; shift ;;
    --skip-gpl)     SKIP_GPL_CHECK=true; shift ;;
    -h|--help)
      echo "Usage: $(basename "$0") [-y|--yes] [--skip-gpl]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo "[ERROR] Working tree has uncommitted tracked changes. Commit or stash before syncing to public." >&2
  git status -sb
  exit 1
fi

echo "==> Fetching remotes (origin & public)..."
git fetch origin
git fetch public

PENDING=$(git log --oneline public/main..HEAD)
if [[ -z "$PENDING" ]]; then
  echo "==> public/main is already up to date with HEAD."
  exit 0
fi

echo ""
echo "==> Commits to be published to kip003/NetPulse (public/main):"
echo "$PENDING"
echo ""
echo "==> File summary (public/main..HEAD):"
git diff --stat public/main..HEAD
echo ""

if [[ "$SKIP_GPL_CHECK" == "false" ]]; then
  if ! bash scripts/gpl-changelog.sh --check --base public/main; then
    echo ""
    echo "[WARN] Some modified files are missing GPLv2 Section 2(a) notices."
    if [[ "$AUTO_YES" == "false" ]]; then
      read -r -p "Continue anyway? [y/N] " resp
      [[ "$resp" =~ ^[Yy]$ ]] || { echo "Aborted."; exit 1; }
    fi
  fi
fi

if [[ "$AUTO_YES" == "false" ]]; then
  read -r -p "Push main to PUBLIC repo (kip003/NetPulse)? [y/N] " confirm
  [[ "$confirm" =~ ^[Yy]$ ]] || { echo "Sync cancelled. Private origin/main untouched."; exit 0; }
fi

echo "==> Pushing main to origin (kip003/NetPulse-DEV)..."
git push origin main

echo "==> Pushing main to public (kip003/NetPulse)..."
git push public main

echo "==> Sync complete."
