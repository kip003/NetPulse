#!/usr/bin/env bash
# ==============================================================================
# gpl-changelog.sh — GPLv2 Section 2(a) Change Log & Notice Auditor
# Modified: 2026-12-06 — Initial creation for NetPulse-DEV -> NetPulse sync
# ==============================================================================
set -euo pipefail

BASE_REF="${BASE_REF:-public/main}"
CHANGELOG_FILE="CHANGELOG.md"
MODE="update"

usage() {
  cat <<EOF
Usage: $(basename "$0") [--check | --update | --dry-run] [--base <ref>]

Options:
  --update    Generate/append commit & file logs from <base>..HEAD into CHANGELOG.md (default)
  --dry-run   Print the generated log entry without modifying CHANGELOG.md
  --check     Verify modified source files carry GPLv2 modification notices
  --base REF  Compare against REF (default: public/main)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check)   MODE="check"; shift ;;
    --update)  MODE="update"; shift ;;
    --dry-run) MODE="dry-run"; shift ;;
    --base)    BASE_REF="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if ! git rev-parse --verify "$BASE_REF" >/dev/null 2>&1; then
  echo "Base ref '$BASE_REF' not found locally. Fetching 'public'..."
  git fetch public
fi

COMMITS=$(git log --oneline "${BASE_REF}..HEAD")
if [[ -z "$COMMITS" ]]; then
  echo "==> No new commits between ${BASE_REF} and HEAD."
  exit 0
fi

if [[ "$MODE" == "check" ]]; then
  echo "==> Checking GPLv2 Section 2(a) modification notices for ${BASE_REF}..HEAD..."
  MISSING=0
  while IFS= read -r file; do
    [[ -z "$file" ]] && continue
    [[ ! -f "$file" ]] && continue
    case "$file" in
      *.go|*.sh|*.py|*.ps1|*.js|*.ts)
        if ! grep -qiE "Modified:|SPDX-License-Identifier:|GNU General Public License" "$file"; then
          echo "  [WARN] $file lacks a 'Modified: YYYY-MM-DD' or GPLv2 notice."
          MISSING=$((MISSING + 1))
        fi
        ;;
    esac
  done < <(git diff --name-only "${BASE_REF}..HEAD")

  if [[ $MISSING -eq 0 ]]; then
    echo "==> All modified source files contain GPLv2/modification notices."
  else
    echo "==> $MISSING file(s) missing prominent modification notices (GPLv2 Sec. 2a)."
    exit 2
  fi
  exit 0
fi

# Build markdown log block for public/main..HEAD
TODAY=$(date +%Y-%m-%d)
ENTRY=$(cat <<EOF
### ${TODAY} — Synced Development Changes (${BASE_REF}..HEAD)

#### Commits
$(git log --pretty=format:"- \`%h\` (%ad, %an): %s" --date=short "${BASE_REF}..HEAD")

#### Modified Files (GPLv2 Section 2a)
$(git diff --name-status "${BASE_REF}..HEAD" | awk '{print "- `" $1 "` `" $2 "`"}')

EOF
)

if [[ "$MODE" == "dry-run" ]]; then
  echo "$ENTRY"
  exit 0
fi

if [[ ! -f "$CHANGELOG_FILE" ]]; then
  echo "# Changelog" > "$CHANGELOG_FILE"
  echo "" >> "$CHANGELOG_FILE"
fi

TMP_FILE=$(mktemp)
ENTRY_FILE=$(mktemp)
printf "%s\n" "$ENTRY" > "$ENTRY_FILE"

awk -v efile="$ENTRY_FILE" '
  /^---$/ && !inserted {
    print $0
    print ""
    while ((getline line < efile) > 0) print line
    close(efile)
    inserted=1
    next
  }
  { print }
  END {
    if (!inserted) {
      print ""
      while ((getline line < efile) > 0) print line
      close(efile)
    }
  }
' "$CHANGELOG_FILE" > "$TMP_FILE"
rm -f "$ENTRY_FILE"
mv "$TMP_FILE" "$CHANGELOG_FILE"

echo "==> Updated $CHANGELOG_FILE with commits and modified files from ${BASE_REF}..HEAD."
