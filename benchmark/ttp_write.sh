#!/bin/bash
# Non-repudiable writes whose K_W the app withholds: the server waits for its timeout (30 s), then
# recovers K_W from the TTP. The resolution time is taken from the CSS log timestamps.
B=$(dirname "$0"); N=${1:-5}
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
for i in $(seq 1 $N); do python3 "$B/nrwrite_e2e.py" "ttp bench $i" --withhold > /dev/null || exit 1; done
deadline=$(( $(date +%s) + 60 + 45 * N ))
until [ "$(docker logs --since "$since" solid-css 2>&1 | grep -c 'applied (K_W released by the ttp)')" -ge "$N" ]; do
  [ "$(date +%s)" -lt "$deadline" ] || { echo "TTP write resolution: not all $N writes resolved in time"; exit 1; }
  sleep 2
done
docker logs --since "$since" solid-css 2>&1 | python3 -c '
import re, sys, statistics
from datetime import datetime
start, d = {}, []
for line in sys.stdin:
    m = re.match(r"(\S+Z) .*K_W for (\w+) not released by the app, turning to the TTP", line)
    if m: start["last"] = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
    m = re.match(r"(\S+Z) .*applied \(K_W released by the ttp\)", line)
    if m and "last" in start: d.append((datetime.fromisoformat(m.group(1).replace("Z", "+00:00")) - start.pop("last")).total_seconds() * 1000)
print("TTP write resolution (ms):", [round(x) for x in d], "median", round(statistics.median(d)))'
