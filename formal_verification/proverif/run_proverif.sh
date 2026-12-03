#!/usr/bin/env bash
# Run every BattLock ProVerif model and mutant, and save raw logs to ../results/logs/proverif/.
#
#   PROVERIF=/path/to/proverif ./run_proverif.sh
#
# ProVerif 2.05 was used (built from source: https://bblanche.gitlabpages.inria.fr/proverif/).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
FV="$(dirname "$HERE")"
PROVERIF="${PROVERIF:-proverif}"
LOGS="$FV/results/logs/proverif"
mkdir -p "$LOGS"

command -v "$PROVERIF" >/dev/null 2>&1 || { echo "proverif not found (set PROVERIF=...)"; exit 1; }

python3 "$FV/mutants/generate.py" >/dev/null

run() {
  local file="$1" name
  name="$(basename "$file" .pv)"
  [[ "$file" == *mutants* ]] && name="mutant_$name"
  "$PROVERIF" "$file" > "$LOGS/$name.log" 2>&1
  echo "=== $name"
  grep -E '^RESULT' "$LOGS/$name.log" | sed 's/^RESULT /  /'
}

run "$HERE/battlock.pv"
run "$HERE/battlock_firmware.pv"
for m in "$FV"/mutants/proverif/*.pv; do run "$m"; done
