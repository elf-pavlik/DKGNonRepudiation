#!/bin/bash
# Runs the benchmark in the reference environment, RUNS times. Before each run the parties are
# recreated from their images (fresh agents, wallet, pod and DIDComm sessions), so the spread across
# runs shows how reproducible the results are, and not only the spread within one session.
# In each run: the client runs in its own container on a dedicated core with a memory limit; the
# crypto microbenchmark runs inside the CSS container (same cores and limits as the server); the TTP
# write resolution is read from the CSS log. The load of the reserved cores, and of their
# hyperthread siblings, is logged during the whole campaign.
#
# usage: [RUNS=3] [ITER=30] [WARMUP=3] [SIZES=..] benchmark/run_reference.sh [out dir]
# Stack before the Credo 0.7 migration:
#   FILES="-f ../DKGNonRepudiation/docker-compose.yml -f benchmark/docker-compose.reference-pre-credo07.yml" \
#   UP_FLAGS=--no-build benchmark/run_reference.sh benchmark/results/reference-pre-credo07
set -euo pipefail
B=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$B")
OUT=$(realpath -m "${1:-$B/results/reference}")
RUNS=${RUNS:-3}; ITER=${ITER:-30}; WARMUP=${WARMUP:-3}
SIZES=${SIZES:-1024,10240,102400,1048576,5242880,10485760}
FILES=${FILES:--f docker-compose.yml -f benchmark/docker-compose.reference.yml}
UP_FLAGS=${UP_FLAGS:-}
SERVICES="did-host demo-ttp solid-css secure-issuer demo-user demo-app-1 demo-app-2"
CLIENT_CPU=55
RESERVED=44-55,100-111
mkdir -p "$OUT"
case "$OUT" in "$B"/*) ;; *) echo "the out dir must be inside $B (mounted in the client)"; exit 1;; esac

python3 "$B/cpu_load.py" "$RESERVED" > "$OUT/cpu-load.jsonl" &
MON=$!
trap 'kill $MON 2>/dev/null || true' EXIT

client() {
  docker run --rm --user "$(id -u):$(id -g)" --network host --cpuset-cpus "$CLIENT_CPU" -m 1g --memory-swap 1g \
    -e READ_SIZES="$SIZES" -e WRITE_SIZES="$SIZES" -e OIDC_CREDENTIALS="${OIDC:-}" -v "$B:/bench" -w /bench \
    vera-bench-client \
    python3 -u bench.py "$@"
}

docker image inspect vera-bench-client > /dev/null 2>&1 ||
  docker build -q -t vera-bench-client -f "$B/Dockerfile.client" "$B" > /dev/null

for run in $(seq 1 "$RUNS"); do
  R="$OUT/run$run"; mkdir -p "$R"; rm -f "$R/bench.jsonl"
  echo "== run $run/$RUNS $(date -Is)"
  (cd "$REPO" && docker compose -p dkgnonrepudiation $FILES up -d --force-recreate $UP_FLAGS $SERVICES) 2>&1 | tail -1
  python3 "$B/prepare.py" 600
  "$B/setup_pod.sh" ${SIZES//,/ } > /dev/null
  # Solid-OIDC baseline: an identity registered on the fresh CSS (skipped by NO_OIDC=1)
  OIDC=""
  if [ -z "${NO_OIDC:-}" ]; then python3 "$B/oidc.py" "$R/oidc.json" && OIDC="/bench/${R#$B/}/oidc.json"; fi
  {
    echo "date: $(date -Is)"
    echo "host: $(lscpu | sed -n 's/^Model name: *//p'), $(nproc) threads, kernel $(uname -r)"
    echo "loadavg at start: $(cat /proc/loadavg)"
    docker inspect -f '{{.Name}} cpuset={{.HostConfig.CpusetCpus}} mem={{.HostConfig.Memory}} image={{.Config.Image}}' $SERVICES
    echo "client: vera-bench-client (python:3.12-slim + cryptography) cpuset=$CLIENT_CPU mem=1g"
  } > "$R/environment.txt"
  client "$ITER" "$WARMUP" "/bench/${R#$B/}/bench.jsonl" login read write | tail -1
  rm -f "$R/oidc.json"
  docker exec -i solid-css node - /community-server/dist/util/VeraCrypto.js < "$B/crypto_micro.js" \
    2>/dev/null > "$R/crypto-micro.json" || echo "crypto microbenchmark failed"
  "$B/ttp_write.sh" 5 > "$R/ttp-write.txt" || echo "ttp write measurement failed"
  echo "loadavg at end: $(cat /proc/loadavg)" >> "$R/environment.txt"
done
python3 "$B/analyze_reference.py" "$OUT" > "$OUT/summary.txt"
echo "done: $OUT"
