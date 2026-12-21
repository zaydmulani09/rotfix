import json
import sys

r = json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'bench/results.json'))
plan = json.load(open('bench/plan.json'))
order = [f'{f} | {m}' for f, cells in plan.items() for m in cells]
r = {k: r[k] for k in order if k in r}
print('| file | damage | trials | repaired exactly | refused or not repairable | damage not detectable | wrong output | median time when repaired |')
print('|---|---|---|---|---|---|---|---|')
for k, v in r.items():
    fmt, model = k.split(' | ')
    c = v['counts']
    n = v['n']
    fixed = c.get('fixed', 0)
    no = c.get('refused', 0) + c.get('failed', 0) + c.get('error', 0)
    und = c.get('undetected', 0) + c.get('partly fixed, undetectable flip left', 0)
    bad = c.get('FALSE_FIX', 0)
    t = v['median_fixed_s']
    ts = '-' if t is None else ('%.2f s' % t if t < 10 else '%.0f s' % t)
    print(f'| {fmt} ({v["size"] // 1000} kB) | {model} | {n} | {fixed} ({100 * fixed / n:.0f}%) | {no} | {und} | {bad} | {ts} |')
