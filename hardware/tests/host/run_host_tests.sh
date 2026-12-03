#!/usr/bin/env bash
# Compile the REAL battery.ino / vehicle.ino against host stubs and run the
# protocol / state-machine tests. Needs a C++17 compiler (clang++ or g++).
#
#   ./run_host_tests.sh
#
# To reproduce the original (protocol v0) weaknesses, point the vehicle test
# at a v0 copy of vehicle.ino (with the current battlock_protocol.h next to
# it) and build in report mode:
#   V0_VEHICLE=/path/to/v0/vehicle.ino ./run_host_tests.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CXX="${CXX:-$(command -v clang++ || command -v g++)}"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
FLAGS=(-std=c++17 -Wall -Wno-unused-function -I "$HERE/stubs")

"$CXX" "${FLAGS[@]}" -x c++ "$HERE/test_vehicle.cpp" -o "$OUT/test_vehicle"
"$CXX" "${FLAGS[@]}" -x c++ "$HERE/test_battery.cpp" -o "$OUT/test_battery"
status=0
"$OUT/test_vehicle" || status=1
"$OUT/test_battery" || status=1

if [[ -n "${V0_VEHICLE:-}" ]]; then
  "$CXX" "${FLAGS[@]}" -DBATTLOCK_V0 "-DVEHICLE_SKETCH=\"$V0_VEHICLE\"" \
      -x c++ "$HERE/test_vehicle.cpp" -o "$OUT/test_vehicle_v0"
  "$OUT/test_vehicle_v0"
fi
exit $status
