#!/usr/bin/env bash
# Refetch all program binaries, report changes, then run soak tests for all protocols.
#
# Usage:
#   bash scripts/tools/update_and_soak.sh              # 10x100 soak test (default)
#   bash scripts/tools/update_and_soak.sh 5 50          # 5 iterations, 50 points
#   bash scripts/tools/update_and_soak.sh --skip-update  # skip program update, soak only
#
# Environment:
#   PROTOCOLS="humidifi,bisonfi"   # comma-separated subset (default: all 7)
#   NO_STOP=1                      # continue past soak failures

set -euo pipefail
cd "$(dirname "$0")/../.."

SKIP_UPDATE=false
POSITIONAL=()

for arg in "$@"; do
  case "$arg" in
    --skip-update) SKIP_UPDATE=true ;;
    --*)
      echo "Unknown flag: $arg" >&2
      exit 2
      ;;
    *) POSITIONAL+=("$arg") ;;
  esac
done

ITERATIONS="${POSITIONAL[0]:-1}"
POINTS="${POSITIONAL[1]:-100}"

NO_STOP_FLAG=""
if [[ "${NO_STOP:-0}" == "1" ]]; then
  NO_STOP_FLAG="--no-stop"
fi

# Default: all 8 protocols with quoters (zerofi first)
ALL_PROTOCOLS="zerofi humidifi bisonfi tesserav alphaq solfiv2 goonfi"
if [[ -n "${PROTOCOLS:-}" ]]; then
  ALL_PROTOCOLS=$(echo "$PROTOCOLS" | tr ',' ' ')
fi

TOTAL_START=$(date +%s)

# ============================================================================
# Phase 1: Refetch programs
# ============================================================================

CHANGED_PROGRAMS=()

if [[ "$SKIP_UPDATE" == false ]]; then
  echo "================================================================"
  echo "  Phase 1: Refetch program binaries"
  echo "================================================================"
  echo

  PROG_DIR="programs"
  BACKUP_DIR="programs/backup"
  TMP_DIR="/tmp/program_update_$$"

  declare -A PROGRAMS=(
    ["humidifi"]="9H6tua7jkLhdm3w8BvgpTn5LZNU7g4ZynDmCiNN3q6Rp"
    ["bisonfi"]="BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi"
    ["solfiv2"]="SV2EYYJyRz2YhfXwXnhNAevDEui5Q6yrfyo13WtupPF"
    ["tesserav"]="TessVdML9pBGgG9yGks7o4HewRaXVAMuoVj4x83GLQH"
    ["goonfi"]="goonuddtQRrWqqn5nFyczVKaie28f3kDkHWkHtURSLE"
    ["zerofi"]="ZERor4xhbUycZ6gb9ntrhqscUcZmAbQDjEAtCf4hbZY"
    ["alphaq"]="ALPHAQmeA7bjrVuccPsYPiCvsi428SNwte66Srvs4pHA"
  )

  mkdir -p "$TMP_DIR" "$BACKUP_DIR"
  cleanup() { rm -rf "$TMP_DIR"; }
  trap cleanup EXIT

  UNCHANGED=()
  NEW=()
  FAILED=()

  for name in zerofi humidifi bisonfi solfiv2 tesserav alphaq goonfi; do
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
      if [[ $size_delta -ge 0 ]]; then delta_str="+${size_delta}"; else delta_str="${size_delta}"; fi
      echo "CHANGED (${local_size} -> ${remote_size} bytes, ${delta_str})"
      CHANGED_PROGRAMS+=("$name")
    fi
  done

  echo
  echo "--- Program update summary ---"
  echo "  Unchanged: ${#UNCHANGED[@]} (${UNCHANGED[*]:-none})"
  echo "  Changed:   ${#CHANGED_PROGRAMS[@]} (${CHANGED_PROGRAMS[*]:-none})"
  echo "  New:       ${#NEW[@]} (${NEW[*]:-none})"
  echo "  Failed:    ${#FAILED[@]} (${FAILED[*]:-none})"

  UPDATES=("${CHANGED_PROGRAMS[@]}" "${NEW[@]}")

  if [[ ${#UPDATES[@]} -gt 0 ]]; then
    echo
    timestamp=$(date +%Y%m%d_%H%M%S)
    for name in "${UPDATES[@]}"; do
      id="${PROGRAMS[$name]}"
      local_file="$PROG_DIR/${id}.so"
      remote_file="$TMP_DIR/${id}.so"
      backup_file="$BACKUP_DIR/${id}_${timestamp}.so"

      if [[ -f "$local_file" ]]; then
        cp "$local_file" "$backup_file"
        echo "  $name: backed up -> backup/${id}_${timestamp}.so"
      fi
      cp "$remote_file" "$local_file"
      echo "  $name: updated"
    done
  else
    echo "  All programs up to date."
  fi

  echo
fi

# ============================================================================
# Phase 2: Soak tests
# ============================================================================

echo "================================================================"
echo "  Phase 2: Soak tests ($ITERATIONS iterations x $POINTS points)"
echo "  Protocols: $ALL_PROTOCOLS"
echo "================================================================"
echo

SOAK_PASS=0
SOAK_FAIL=0
FAILED_PROTOCOLS=()

for proto in $ALL_PROTOCOLS; do
  echo "================================================================"
  echo "  [$proto] Starting soak test: $ITERATIONS iterations, $POINTS points"
  echo "================================================================"

  proto_start=$(date +%s)

  case "$proto" in
    zerofi)
      if python3 scripts/zerofi/soak_test.py \
           -n "$ITERATIONS" --points "$POINTS" --delay 0.5; then
        SOAK_PASS=$((SOAK_PASS + 1))
      else
        SOAK_FAIL=$((SOAK_FAIL + 1))
        FAILED_PROTOCOLS+=("$proto")
      fi
      ;;
    humidifi)
      if python3 scripts/humidifi/soak_test.py \
           -n "$ITERATIONS" --points "$POINTS" --delay 0.5 $NO_STOP_FLAG; then
        SOAK_PASS=$((SOAK_PASS + 1))
      else
        SOAK_FAIL=$((SOAK_FAIL + 1))
        FAILED_PROTOCOLS+=("$proto")
      fi
      ;;
    bisonfi)
      if python3 scripts/bisonfi/soak_test.py \
           -n "$ITERATIONS" --points "$POINTS" --delay 0.5 $NO_STOP_FLAG; then
        SOAK_PASS=$((SOAK_PASS + 1))
      else
        SOAK_FAIL=$((SOAK_FAIL + 1))
        FAILED_PROTOCOLS+=("$proto")
      fi
      ;;
    alphaq)
      if python3 scripts/alphaq/soak_test.py \
           -n "$ITERATIONS" --points "$POINTS" --delay 0.5 $NO_STOP_FLAG; then
        SOAK_PASS=$((SOAK_PASS + 1))
      else
        SOAK_FAIL=$((SOAK_FAIL + 1))
        FAILED_PROTOCOLS+=("$proto")
      fi
      ;;
    tesserav)
      if python3 scripts/tesserav/soak_test.py \
           -n "$ITERATIONS" --points "$POINTS" --delay 0.5 $NO_STOP_FLAG; then
        SOAK_PASS=$((SOAK_PASS + 1))
      else
        SOAK_FAIL=$((SOAK_FAIL + 1))
        FAILED_PROTOCOLS+=("$proto")
      fi
      ;;
    solfiv2)
      if python3 scripts/solfiv2/soak_test.py \
           -n "$ITERATIONS" --points "$POINTS" $NO_STOP_FLAG; then
        SOAK_PASS=$((SOAK_PASS + 1))
      else
        SOAK_FAIL=$((SOAK_FAIL + 1))
        FAILED_PROTOCOLS+=("$proto")
      fi
      ;;
    goonfi)
      if python3 scripts/goonfi/soak_test.py \
           -n "$ITERATIONS" --points "$POINTS" --delay 0.5 $NO_STOP_FLAG; then
        SOAK_PASS=$((SOAK_PASS + 1))
      else
        SOAK_FAIL=$((SOAK_FAIL + 1))
        FAILED_PROTOCOLS+=("$proto")
      fi
      ;;
    *)
      echo "  Unknown protocol: $proto (skipped)"
      continue
      ;;
  esac

  proto_elapsed=$(( $(date +%s) - proto_start ))
  proto_min=$((proto_elapsed / 60))
  proto_sec=$((proto_elapsed % 60))
  echo
  echo "  [$proto] Done in ${proto_min}m${proto_sec}s"
  echo
done

# ============================================================================
# Final summary
# ============================================================================

TOTAL_ELAPSED=$(( $(date +%s) - TOTAL_START ))
TOTAL_MIN=$((TOTAL_ELAPSED / 60))
TOTAL_SEC=$((TOTAL_ELAPSED % 60))

echo "================================================================"
echo "  FINAL SUMMARY"
echo "================================================================"

if [[ "$SKIP_UPDATE" == false ]]; then
  if [[ ${#CHANGED_PROGRAMS[@]} -gt 0 ]]; then
    echo "  Programs changed: ${CHANGED_PROGRAMS[*]}"
  else
    echo "  Programs changed: none"
  fi
fi

echo "  Soak tests:  $SOAK_PASS passed, $SOAK_FAIL failed"
if [[ ${#FAILED_PROTOCOLS[@]} -gt 0 ]]; then
  echo "  Failed:      ${FAILED_PROTOCOLS[*]}"
fi
echo "  Total time:  ${TOTAL_MIN}m${TOTAL_SEC}s"
echo "================================================================"

if [[ $SOAK_FAIL -gt 0 ]]; then
  exit 1
fi
