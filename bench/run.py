import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from trial import corrupt


def sh(cmd, **kw):
    subprocess.run(cmd, shell=True, check=True, **kw)


def make_corpus(d):
    os.makedirs(d, exist_ok=True)
    src = '/usr/include/linux'
    sel = 'netfilter usb'
    tarp = os.path.join(d, 'src.tar')
    if not os.path.exists(tarp):
        sh(f'tar cf {tarp} -C {src} {sel}')
    out = {}
    p = os.path.join(d, 'gnu.tar.gz')
    if not os.path.exists(p):
        sh(f'gzip -6 -n -c {tarp} > {p}')
    out['gzip (GNU gzip -6)'] = p
    p = os.path.join(d, 'py.tar.gz')
    if not os.path.exists(p):
        import gzip
        with open(tarp, 'rb') as f, gzip.open(p, 'wb', 6) as g:
            g.write(f.read())
    out['gzip (Python zlib)'] = p
    p = os.path.join(d, 'infozip.zip')
    if not os.path.exists(p):
        sh(f'cd {src} && zip -q -r {p} netfilter')
    out['zip (Info-ZIP)'] = p
    p = os.path.join(d, 'pyzip.zip')
    if not os.path.exists(p):
        import zipfile
        with zipfile.ZipFile(p, 'w') as z:
            for root, ds, fs in sorted(os.walk(os.path.join(src, 'usb'))):
                for i, f in enumerate(sorted(fs)):
                    fp = os.path.join(root, f)
                    z.write(fp, arcname=os.path.relpath(fp, src), compress_type=zipfile.ZIP_STORED if i % 4 == 0 else zipfile.ZIP_DEFLATED)
    out['zip (Python zipfile)'] = p
    p = os.path.join(d, 'pillow.png')
    if not os.path.exists(p):
        from PIL import Image, ImageDraw
        rnd = random.Random(5)
        im = Image.new('RGB', (1024, 768))
        dr = ImageDraw.Draw(im)
        for y in range(768):
            for x in range(0, 1024, 4):
                dr.rectangle([x, y, x + 3, y], fill=((x * 255) // 1024, (y * 255) // 768, ((x ^ y) + rnd.randint(0, 40)) & 255))
        for i in range(60):
            x0, y0 = rnd.randint(0, 900), rnd.randint(0, 700)
            dr.ellipse([x0, y0, x0 + rnd.randint(10, 80), y0 + rnd.randint(10, 60)], outline=(255, 255, 255), width=3)
        im.save(p)
    out['png (Pillow)'] = p
    p = os.path.join(d, 'ffmpeg.png')
    if not os.path.exists(p):
        sh(f'ffmpeg -loglevel error -y -f lavfi -i testsrc2=size=1280x720 -frames:v 1 {p}')
    out['png (ffmpeg)'] = p
    p = os.path.join(d, 'src.tar.xz')
    if not os.path.exists(p):
        sh(f'tar cf - -C {src} netfilter | xz -6 -c > {p}')
    out['xz (xz -6)'] = p
    p = os.path.join(d, 'src.tar.zst')
    if not os.path.exists(p):
        sh(f'tar cf - -C {src} netfilter | zstd -q -3 -c > {p}')
    out['zstd (zstd -3)'] = p
    return out


MODELS = {
    '1 flip': ('flip', 1),
    '2 flips': ('flip', 2),
    '3 flips': ('flip', 3),
    '4 flips': ('flip', 4),
    '8-bit burst': ('burst', 8),
    'byte swap': ('swap', 0),
}


def undetectable(exe, path, data, i, v):
    wd = tempfile.mkdtemp(prefix='rotfix_bench_')
    try:
        src = os.path.join(wd, os.path.basename(path))
        d = bytearray(data)
        d[i] = v
        with open(src, 'wb') as f:
            f.write(d)
        out = os.path.join(wd, 'out')
        r = subprocess.run([exe, '-q', '--no-salvage', '-j', '1', '-t', '60', '-o', out, src], capture_output=True, text=True)
        return r.returncode == 0 and not os.path.exists(out)
    finally:
        shutil.rmtree(wd, ignore_errors=True)


def one(exe, path, data, sha, mode, k, seed, tlimit):
    rng = random.Random(seed)
    if mode == 'flip':
        bad, flips = corrupt(data, k, rng, 'flip')
    elif mode == 'burst':
        bad, flips = corrupt(data, 0, rng, 'burst', burst=k)
    else:
        bad, flips = corrupt(data, 0, rng, 'swap')
    wd = tempfile.mkdtemp(prefix='rotfix_bench_')
    try:
        src = os.path.join(wd, os.path.basename(path))
        with open(src, 'wb') as f:
            f.write(bad)
        out = os.path.join(wd, 'out')
        t0 = time.time()
        try:
            r = subprocess.run([exe, '-q', '--no-salvage', '-j', '1', '-t', str(tlimit), '-o', out, src], capture_output=True, text=True, timeout=tlimit + 120)
            rc = r.returncode
        except subprocess.TimeoutExpired:
            rc = -9
        dt = time.time() - t0
        if rc == 0:
            if os.path.exists(out):
                fixed = open(out, 'rb').read()
                got = hashlib.sha256(fixed).hexdigest()
                res = 'fixed' if got == sha else 'FALSE_FIX'
                if res == 'FALSE_FIX' and len(fixed) == len(data):
                    diff = [i for i in range(len(data)) if fixed[i] != data[i]]
                    if all(fixed[i] == bad[i] for i in diff) and all(undetectable(exe, path, data, i, bad[i]) for i in diff):
                        res = 'partly fixed, undetectable flip left'
            else:
                res = 'undetected'
        elif rc == 2:
            res = 'refused'
        elif rc == 1:
            res = 'failed'
        else:
            res = 'error'
        return {'res': res, 'time': dt, 'flips': flips}
    finally:
        shutil.rmtree(wd, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', default=os.path.join(ROOT, 'target', 'release', 'rotfix'))
    ap.add_argument('--corpus', default=os.path.join(HERE, 'corpus'))
    ap.add_argument('--plan', default=os.path.join(HERE, 'plan.json'))
    ap.add_argument('--out', default=os.path.join(HERE, 'results.json'))
    ap.add_argument('--workers', type=int, default=3)
    ap.add_argument('--only', default='')
    args = ap.parse_args()
    files = make_corpus(args.corpus)
    plan = json.load(open(args.plan))
    results = {}
    if os.path.exists(args.out):
        results = json.load(open(args.out))
    for fmt, cells in plan.items():
        if args.only and args.only not in fmt:
            continue
        path = files[fmt]
        data = open(path, 'rb').read()
        sha = hashlib.sha256(data).hexdigest()
        for model, cfg in cells.items():
            key = f'{fmt} | {model}'
            if key in results and results[key].get('done'):
                continue
            mode, k = MODELS[model]
            n = cfg['n']
            tl = cfg.get('t', 120)
            t0 = time.time()
            with ThreadPoolExecutor(args.workers) as ex:
                rs = list(ex.map(lambda s: one(args.exe, path, data, sha, mode, k, 1000 * s + 17, tl), range(n)))
            counts = {}
            for r in rs:
                counts[r['res']] = counts.get(r['res'], 0) + 1
            times = sorted(r['time'] for r in rs if r['res'] == 'fixed')
            results[key] = {
                'done': True,
                'n': n,
                'size': len(data),
                'counts': counts,
                'median_fixed_s': times[len(times) // 2] if times else None,
                'wall_s': time.time() - t0,
                'false': [r for r in rs if r['res'] == 'FALSE_FIX'],
            }
            print(key, counts, 'median %.2fs' % (results[key]['median_fixed_s'] or 0), flush=True)
            json.dump(results, open(args.out, 'w'), indent=1)


if __name__ == '__main__':
    main()
