#!/usr/bin/env bash
# Fetch latest on-chain program binaries, compare with local, and update on approval.
#
# Usage:
#   bash scripts/tools/update_programs.sh          # interactive
#   bash scripts/tools/update_programs.sh --yes     # auto-approve (for CI)

set -euo pipefail

PROG_DIR="programs"
BACKUP_DIR="programs/backup"
TMP_DIR="/tmp/program_update_$$"

# Programs to track: name -> program_id
declare -A PROGRAMS=(
  ["humidifi"]="9H6tua7jkLhdm3w8BvgpTn5LZNU7g4ZynDmCiNN3q6Rp"
  ["bisonfi"]="BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi"
  ["solfiv2"]="SV2EYYJyRz2YhfXwXnhNAevDEui5Q6yrfyo13WtupPF"
  ["alphaq"]="ALPHAQmeA7bjrVuccPsYPiCvsi428SNwte66Srvs4pHA"
  ["tesserav"]="TessVdML9pBGgG9yGks7o4HewRaXVAMuoVj4x83GLQH"
  ["goonfi"]="goonuddtQRrWqqn5nFyczVKaie28f3kDkHWkHtURSLE"
  ["jupiter"]="JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4"
)

AUTO_APPROVE=false
if [[ "${1:-}" == "--yes" ]]; then
  AUTO_APPROVE=true
fi

mkdir -p "$TMP_DIR" "$BACKUP_DIR"

cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

echo "=== Fetching latest program binaries ==="
echo

CHANGED=()
UNCHANGED=()
NEW=()
FAILED=()

for name in humidifi bisonfi solfiv2 alphaq tesserav goonfi arb jupiter; do
  id="${PROGRAMS[$name]}"
  local_file="$PROG_DIR/${id}.so"
  remote_file="$TMP_DIR/${id}.so"

  printf "  %-10s %s ... " "$name" "$id"

  if ! solana program dump "$id" "$remote_file" >/dev/null 2>&1; then
    echo "FETCH FAILED"
    FAILED+=("$name")
    continue
  fi

  remote_size=$(wc -c < "$remote_file" | tr -d ' ')
  remote_md5=$(md5 -q "$remote_file" 2>/dev/null || md5sum "$remote_file" | awk '{print $1}')

  if [[ ! -f "$local_file" ]]; then
    echo "NEW (${remote_size} bytes)"
    NEW+=("$name")
    continue
  fi

  local_size=$(wc -c < "$local_file" | tr -d ' ')
  local_md5=$(md5 -q "$local_file" 2>/dev/null || md5sum "$local_file" | awk '{print $1}')

  if [[ "$local_md5" == "$remote_md5" ]]; then
    echo "unchanged (${local_size} bytes)"
    UNCHANGED+=("$name")
  else
    size_delta=$((remote_size - local_size))
    if [[ $size_delta -ge 0 ]]; then
      delta_str="+${size_delta}"
    else
      delta_str="${size_delta}"
    fi
    echo "CHANGED (${local_size} -> ${remote_size} bytes, ${delta_str})"
    CHANGED+=("$name")
  fi
done

echo
echo "=== Summary ==="
echo "  Unchanged: ${#UNCHANGED[@]} (${UNCHANGED[*]:-none})"
echo "  Changed:   ${#CHANGED[@]} (${CHANGED[*]:-none})"
echo "  New:       ${#NEW[@]} (${NEW[*]:-none})"
echo "  Failed:    ${#FAILED[@]} (${FAILED[*]:-none})"

UPDATES=("${CHANGED[@]}" "${NEW[@]}")

if [[ ${#UPDATES[@]} -eq 0 ]]; then
  echo
  echo "All programs up to date. Nothing to do."
  exit 0
fi

echo
echo "The following programs will be updated:"
for name in "${UPDATES[@]}"; do
  id="${PROGRAMS[$name]}"
  local_file="$PROG_DIR/${id}.so"
  remote_file="$TMP_DIR/${id}.so"
  remote_size=$(wc -c < "$remote_file" | tr -d ' ')
  if [[ -f "$local_file" ]]; then
    local_size=$(wc -c < "$local_file" | tr -d ' ')
    echo "  $name: ${local_size} -> ${remote_size} bytes"
  else
    echo "  $name: NEW (${remote_size} bytes)"
  fi
done

if [[ "$AUTO_APPROVE" != true ]]; then
  echo
  read -rp "Proceed with update? [y/N] " answer
  if [[ "$answer" != "y" && "$answer" != "Y" ]]; then
    echo "Aborted."
    exit 1
  fi
fi

echo
echo "=== Updating programs ==="
timestamp=$(date +%Y%m%d_%H%M%S)

for name in "${UPDATES[@]}"; do
  id="${PROGRAMS[$name]}"
  local_file="$PROG_DIR/${id}.so"
  remote_file="$TMP_DIR/${id}.so"
  backup_file="$BACKUP_DIR/${id}_${timestamp}.so"

  if [[ -f "$local_file" ]]; then
    cp "$local_file" "$backup_file"
    echo "  $name: backed up to backup/${id}_${timestamp}.so"
  fi

  cp "$remote_file" "$local_file"
  echo "  $name: updated"
done

echo
echo "Done. Backups in $BACKUP_DIR/"
