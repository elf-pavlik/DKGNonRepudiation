"""Logs, once per second, the utilisation (%) of the given host CPUs, e.g. `cpu_load.py 44-55,100-111`.

One JSON line per sample: {"t": unix time, "cpu": {"44": 12.5, ...}}. Used during the reference run
to show whether other tenants of the host ran on the cores reserved for the benchmark.
"""
import json
import sys
import time


def parse(spec):
    cpus = []
    for part in spec.split(','):
        lo, _, hi = part.partition('-')
        cpus += range(int(lo), int(hi or lo) + 1)
    return cpus


def snapshot():
    out = {}
    with open('/proc/stat') as f:
        for line in f:
            if line.startswith('cpu') and line[3] != ' ':
                fields = line.split()
                values = list(map(int, fields[1:]))
                out[int(fields[0][3:])] = (sum(values), values[3] + values[4])
    return out


cpus = parse(sys.argv[1])
prev = snapshot()
while True:
    time.sleep(1)
    cur = snapshot()
    load = {str(c): round(100 * (1 - (cur[c][1] - prev[c][1]) / max(1, cur[c][0] - prev[c][0])), 1) for c in cpus}
    print(json.dumps({'t': round(time.time(), 1), 'cpu': load}), flush=True)
    prev = cur
