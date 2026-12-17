"""Summarizes bench.py results: per phase and total latency, and the overhead with respect to plain access."""
import json
import statistics
import sys
from collections import defaultdict

rows = [json.loads(line) for line in open(sys.argv[1])]
groups = defaultdict(list)
for r in rows:
    groups[(r['op'], r['mode'], r['size'])].append(r['phases'])


def stats(values):
    v = sorted(values)
    return {
        'median': statistics.median(v),
        'p95': v[min(len(v) - 1, round(0.95 * (len(v) - 1)))],
        'mean': statistics.fmean(v),
        'sd': statistics.stdev(v) if len(v) > 1 else 0.0,
        'n': len(v),
    }


def total(p):
    return sum(v for k, v in p.items() if k not in ('header_bytes', 'body_bytes', 'split'))


summary = {}
for key, phases in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][2], ['public', 'vc', 'nr', 'nr-ttp'].index(kv[0][1]))):
    names = [k for k in phases[0] if k not in ('header_bytes', 'body_bytes', 'split')]
    summary[key] = {name: stats([p[name] for p in phases]) for name in names}
    summary[key]['total'] = stats([total(p) for p in phases])
    if 'header_bytes' in phases[0]:
        summary[key]['header_bytes'] = phases[0]['header_bytes']

size_label = lambda s: f'{s // 1048576} MB' if s >= 1048576 else (f'{s // 1024} KB' if s else '-')
print(f"{'op':6} {'mode':7} {'size':>7}  {'challenge':>9} {'vp':>7} {'access':>7} {'release':>7} {'write':>7} {'login':>7}   {'total median':>12} {'p95':>7} {'mean±sd':>14}   {'vs public':>9} {'vs vc':>7}")
for (op, mode, size), s in summary.items():
    cell = lambda n: f"{s[n]['median']:7.0f}" if n in s else f"{'':7}"
    t = s['total']
    base = summary.get((op, 'public', size), {}).get('total', {}).get('median')
    vc = summary.get((op, 'vc', size), {}).get('total', {}).get('median')
    ratio = f"x{t['median'] / base:.1f}" if base and mode != 'public' else ''
    over_vc = f"+{t['median'] - vc:.0f}" if vc and mode not in ('public', 'vc') else ''
    print(f"{op:6} {mode:7} {size_label(size):>7}  {cell('challenge'):>9} {cell('vp')} {cell('access')} {cell('release')} {cell('write')} {cell('login')}   "
          f"{t['median']:12.0f} {t['p95']:7.0f} {t['mean']:8.0f}±{t['sd']:<5.0f}   {ratio:>9} {over_vc:>7}")
print('\nmedians in ms; n =', next(iter(summary.values()))['total']['n'], 'per row')

# Sub-phases of 'vp', in the runs that recorded them.
split = {k: [p['split'] for p in ps if 'split' in p] for k, ps in groups.items()}
if any(split.values()):
    print(f"\n{'op':6} {'mode':7} {'size':>7}  {'vp_request':>10} {'vp_accept':>10} {'vp_return':>10}")
    for (op, mode, size), ss in sorted(split.items(), key=lambda kv: (kv[0][0], kv[0][2], kv[0][1])):
        if ss:
            m = lambda n: statistics.median(s[n] for s in ss)
            print(f"{op:6} {mode:7} {size_label(size):>7}  {m('vp_request'):10.0f} {m('vp_accept'):10.0f} {m('vp_return'):10.0f}")

json.dump({'|'.join(map(str, k)): v for k, v in summary.items()}, open(sys.argv[1].replace('.jsonl', '-summary.json'), 'w'), indent=1)
