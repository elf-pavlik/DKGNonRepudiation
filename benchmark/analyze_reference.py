"""Statistics of a reference campaign (run_reference.sh): <out>/run*/bench.jsonl, crypto-micro.json,
ttp-write.txt and <out>/cpu-load.jsonl.

For every operation, mode and size, and for the total and every phase, over the samples of all runs:
n, mean, standard deviation, median with its 95% bootstrap confidence interval, 5th/25th/75th/95th
percentiles, and the median of each run with their standard deviation (run-to-run spread).
Overheads (NR vs VC, VC vs public) and the size-dependent cost of non-repudiation are differences of
medians, with 95% bootstrap confidence intervals.

Writes <out>/summary.json and prints a readable summary.
usage: python3 analyze_reference.py <out dir>
"""
import glob
import json
import os
import random
import re
import statistics as st
import sys
from collections import defaultdict

OUT = sys.argv[1]
B = 2000
rng = random.Random(42)
META = ('header_bytes', 'body_bytes', 'split')


def pct(sorted_values, p):
    k = (len(sorted_values) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


def boot_median(values):
    meds = sorted(st.median(rng.choices(values, k=len(values))) for _ in range(B))
    return [pct(meds, 2.5), pct(meds, 97.5)]


def boot_diff(a, b):
    """95% CI of median(a) - median(b), resampling both."""
    d = sorted(st.median(rng.choices(a, k=len(a))) - st.median(rng.choices(b, k=len(b))) for _ in range(B))
    return [pct(d, 2.5), pct(d, 97.5)]


def describe(values, by_run):
    v = sorted(values)
    run_medians = [st.median(r) for r in by_run if r]
    return {
        'n': len(v), 'mean': st.fmean(v), 'sd': st.stdev(v) if len(v) > 1 else 0.0,
        'median': st.median(v), 'median_ci95': boot_median(v),
        'p5': pct(v, 5), 'p25': pct(v, 25), 'p75': pct(v, 75), 'p95': pct(v, 95),
        'run_medians': run_medians, 'run_sd': st.stdev(run_medians) if len(run_medians) > 1 else 0.0,
    }


runs = sorted(glob.glob(os.path.join(OUT, 'run*')), key=lambda p: int(re.sub(r'\D', '', os.path.basename(p)) or 0))
# samples[(op, mode, size)][phase] = list per run of lists of values
samples = defaultdict(lambda: defaultdict(lambda: [[] for _ in runs]))
for r, run in enumerate(runs):
    path = os.path.join(run, 'bench.jsonl')
    if not os.path.exists(path):
        continue
    for line in open(path):
        row = json.loads(line)
        key = (row['op'], row['mode'], row['size'])
        phases = row['phases']
        total = 0.0
        for name, value in phases.items():
            if name in META:
                continue
            samples[key][name][r].append(value)
            total += value
        samples[key]['total'][r].append(total)
        for name, value in phases.get('split', {}).items():
            samples[key][name][r].append(value)
        # the cost of the non-repudiable part alone: what follows the VP
        if row['op'] == 'read' and row['mode'] in ('nr', 'nr-ttp'):
            samples[key]['nr_part'][r].append(phases['access'] + phases['release'])
        if row['op'] == 'write' and row['mode'] == 'nr':
            samples[key]['nr_part'][r].append(phases['write'])

flat = lambda per_run: [x for r in per_run for x in r]
summary = {'runs': len(runs), 'configs': {}, 'overheads': {}}
for key, phases in samples.items():
    summary['configs']['|'.join(map(str, key))] = {name: describe(flat(v), v) for name, v in phases.items()}


def get(op, mode, size, phase='total'):
    return flat(samples.get((op, mode, size), {}).get(phase, [[]]))


sizes = sorted({k[2] for k in samples if k[0] in ('read', 'write')})
for op in ('read', 'write'):
    for size in sizes:
        base, vc, oidc = get(op, 'public', size), get(op, 'vc', size), get(op, 'oidc', size)
        for mode in ('oidc', 'vc', 'nr', 'nr-ttp'):
            cur = get(op, mode, size)
            if not cur:
                continue
            entry = {}
            if base:
                entry['vs_public'] = {'median_diff': st.median(cur) - st.median(base), 'ci95': boot_diff(cur, base)}
            if oidc and mode != 'oidc':
                entry['vs_oidc'] = {'median_diff': st.median(cur) - st.median(oidc), 'ci95': boot_diff(cur, oidc)}
            if vc and mode in ('nr', 'nr-ttp'):
                entry['vs_vc'] = {'median_diff': st.median(cur) - st.median(vc), 'ci95': boot_diff(cur, vc)}
                # size-dependent cost: the NR exchange after the VP, minus the plain authenticated access
                nr_part, vc_access = get(op, mode, size, 'nr_part'), get(op, 'vc', size, 'access')
                entry['size_dependent'] = {'median_diff': st.median(nr_part) - st.median(vc_access),
                                           'ci95': boot_diff(nr_part, vc_access)}
            summary['overheads'][f'{op}|{mode}|{size}'] = entry

# crypto microbenchmark: per size, the medians of the runs
crypto = defaultdict(lambda: defaultdict(list))
for run in runs:
    path = os.path.join(run, 'crypto-micro.json')
    if os.path.exists(path) and os.path.getsize(path):
        for row in json.load(open(path)):
            for k in ('encrypt', 'decrypt', 'aes'):
                crypto[row['size']][k].append(row[k])
summary['crypto'] = {str(s): {k: {'mean': st.fmean(v), 'sd': st.stdev(v) if len(v) > 1 else 0.0, 'runs': v}
                              for k, v in d.items()} for s, d in sorted(crypto.items())}

ttp = []
for run in runs:
    path = os.path.join(run, 'ttp-write.txt')
    if os.path.exists(path):
        m = re.search(r'\[([\d, ]+)\]', open(path).read())
        if m:
            ttp += [float(x) for x in m.group(1).split(',')]
if ttp:
    summary['ttp_write_resolution'] = describe(ttp, [ttp])

# load of the hyperthread siblings of the reserved cores: the benchmark never runs there, so it is the
# load other tenants put on the same physical cores
load_path = os.path.join(OUT, 'cpu-load.jsonl')
if os.path.exists(load_path):
    sib = [st.fmean(v for c, v in json.loads(l)['cpu'].items() if int(c) >= 100) for l in open(load_path)]
    if sib:
        summary['sibling_load'] = {'mean': st.fmean(sib), 'p95': pct(sorted(sib), 95), 'seconds': len(sib)}

json.dump(summary, open(os.path.join(OUT, 'summary.json'), 'w'), indent=1)

# readable summary
label = lambda s: f'{s // 1048576} MB' if s >= 1048576 else (f'{s // 1024} KB' if s else '-')
print(f"runs: {len(runs)}; all times in ms; median [95% CI]; mean ± sd; p5-p95; sd of the run medians\n")
print(f"{'op':6}{'mode':8}{'size':>7}  {'median [95% CI]':>22}  {'mean ± sd':>14}  {'p5-p95':>13}  {'run sd':>6}  {'n':>4}")
order = {'login': 0, 'read': 1, 'write': 2}
for key in sorted(samples, key=lambda k: (order[k[0]], k[2], ['public', 'oidc', 'vc', 'nr', 'nr-ttp'].index(k[1]))):
    d = summary['configs']['|'.join(map(str, key))]['total']
    ci = d['median_ci95']
    print(f"{key[0]:6}{key[1]:8}{label(key[2]):>7}  {d['median']:7.0f} [{ci[0]:5.0f},{ci[1]:5.0f}]  "
          f"{d['mean']:6.0f} ± {d['sd']:<5.0f}  {d['p5']:5.0f}-{d['p95']:<6.0f}  {d['run_sd']:6.1f}  {d['n']:4}")
print('\noverheads (difference of medians [95% CI])')
for k, e in summary['overheads'].items():
    parts = [f"{name} {v['median_diff']:+.0f} [{v['ci95'][0]:+.0f},{v['ci95'][1]:+.0f}]" for name, v in e.items()]
    op, mode, size = k.split('|')
    print(f"  {op:6}{mode:8}{label(int(size)):>7}  " + '   '.join(parts))
print('\nphases, 1 KB read (median, mean ± sd)')
for mode in ('oidc', 'vc', 'nr', 'nr-ttp'):
    c = summary['configs'].get(f'read|{mode}|1024', {})
    print(f"  {mode:7}" + '  '.join(f"{p} {c[p]['median']:.0f} ({c[p]['mean']:.0f}±{c[p]['sd']:.0f})"
                                    for p in ('proof', 'challenge', 'vp_request', 'vp_accept', 'vp_return', 'vp', 'access', 'release') if p in c))
if summary['crypto']:
    print('\ncrypto only (mean ± sd of the run medians): encrypt / decrypt / aes')
    for s, d in summary['crypto'].items():
        print(f"  {label(int(s)):>6}  " + '  '.join(f"{d[k]['mean']:.2f}±{d[k]['sd']:.2f}" for k in ('encrypt', 'decrypt', 'aes')))
if ttp:
    t = summary['ttp_write_resolution']
    print(f"\nTTP write resolution: median {t['median']:.0f} ms, mean {t['mean']:.0f} ± {t['sd']:.0f}, n {t['n']}")
if 'sibling_load' in summary:
    s = summary['sibling_load']
    print(f"load of the sibling hyperthreads of the reserved cores: mean {s['mean']:.1f}%, p95 {s['p95']:.1f}% over {s['seconds']} s")
