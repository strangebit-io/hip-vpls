#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
snapshot=
if [[ ${1:-} == --snapshot ]]; then
    # Last commit before the archived Mininet series was added on 2025-02-05.
    snapshot=c6ee9c00f043c1880ca89cb96e7af900dc422dd8
    shift
fi
out=${1:?Usage: bash reproduction/run.sh [--snapshot] NEW_DIRECTORY [ROUNDS [SECONDS_PER_ROUND]]}
rounds=${2:-100}
seconds=${3:-10}
[[ "$rounds" =~ ^[1-9][0-9]*$ && "$seconds" =~ ^[1-9][0-9]*$ ]] || exit 2
mkdir "$out"
{
    git rev-parse HEAD
    # Stream the older routers straight into tmpfs, keeping keys out of the results.
    if [[ -n "$snapshot" ]]; then
        git archive "$snapshot" router{1..4} ':!*.log'
    fi | docker compose run --rm -T --no-deps -e HIP_VPLS_MODE=threads \
        -e "ROUTER_SNAPSHOT=$snapshot" \
        -e "ROUNDS=$rounds" -e "SECONDS_PER_ROUND=$seconds" \
        -v "$PWD/hipls-mn.py:/src/topology.py:ro" \
        -v "$PWD/reproduction/benchmark.py:/src/hipls-mn.py:ro" mininet
} 2>&1 | tee "$out/mininet.txt"

# Only publish complete series.
grep -qx "Completed $rounds paired reports" "$out/mininet.txt"
sed -n 's/^CSV,//p' "$out/mininet.txt" > "$out/rounds.csv"
[[ $(wc -l < "$out/rounds.csv") -eq $((rounds + 1)) ]]
