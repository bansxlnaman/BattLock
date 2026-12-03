#!/usr/bin/env bash
# Run every BattLock HLPSL model and mutant through the AVISPA back-ends and
# save raw output to ../results/logs/avispa/.
#
# Uses a local `avispa` script if it is on PATH (AVISPA 1.1 / SPAN VM).
# Otherwise set AVISPA_DOCKER to an image that has `avispa` on its PATH, e.g.
#     AVISPA_DOCKER=hap231/avispa:arm_bookworm ./run_avispa.sh
# (AVISPA_DOCKER_CMD can override the in-container command, default "avispa").
#
# Back-ends:   OFMC, CL-AtSe   all models (authentication and secrecy goals)
#              SATMC           all models (bounded number of steps)
#              TA4SP           battlock.hlpsl only -- TA4SP checks secrecy only,
#                              so it has nothing to say about the other models'
#                              authentication goals.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
FV="$(dirname "$HERE")"
LOGS="$FV/results/logs/avispa"
mkdir -p "$LOGS"

python3 "$HERE/derive_models.py" >/dev/null || exit 1
python3 "$FV/mutants/generate.py"  >/dev/null || exit 1

if command -v avispa >/dev/null 2>&1; then
  avispa_run() { avispa "$@"; }
elif [[ -n "${AVISPA_DOCKER:-}" ]]; then
  avispa_run() {
    local f="$1"; shift
    docker run --rm -v "$(dirname "$f")":/work -w /work "$AVISPA_DOCKER" \
      ${AVISPA_DOCKER_CMD:-avispa} "$(basename "$f")" "$@"
  }
else
  echo "AVISPA not found: put 'avispa' on PATH or set AVISPA_DOCKER=<image>." >&2
  exit 1
fi

summary() {   # pull the SUMMARY / GOAL lines out of an AVISPA report
  awk '/^SUMMARY/{getline; s=$1} /^GOAL/{getline; g=$0} END{printf "%-8s %s\n", s, g}' "$1"
}

run() {
  local f="$1" backend="$2" extra="${3:-}" name log
  name="$(basename "$f" .hlpsl)"
  [[ "$f" == *mutants* ]] && name="mutant_$name"
  log="$LOGS/${name}.${backend}.log"
  # shellcheck disable=SC2086
  avispa_run "$f" "--$backend" $extra > "$log" 2>&1
  printf "%-36s %-7s " "$name" "$backend"
  summary "$log"
}

MODELS=(battlock battlock_firmware battlock_mutual battlock_telemetry battlock_relay)

for m in "${MODELS[@]}"; do
  for be in ofmc cl-atse satmc; do run "$HERE/$m.hlpsl" "$be"; done
done
run "$HERE/battlock.hlpsl" ta4sp "--level=0"

for f in "$FV"/mutants/avispa/*.hlpsl; do
  for be in ofmc cl-atse; do run "$f" "$be"; done
done
