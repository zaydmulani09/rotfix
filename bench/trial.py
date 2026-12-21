import hashlib, os, random, subprocess, sys, time, tempfile, json

def corrupt(data, k, rng, mode='flip', burst=8, lo=0):
    b = bytearray(data)
    flips = []
    if mode == 'flip':
        pos = set()
        while len(pos) < k:
            pos.add(rng.randrange(lo * 8, len(b) * 8))
        for p in sorted(pos):
            b[p // 8] ^= 1 << (p % 8)
            flips.append(p)
    elif mode == 'burst':
        start = rng.randrange(lo * 8, len(b) * 8 - burst)
        pat = (1 | (rng.getrandbits(burst - 2) << 1) | (1 << (burst - 1))) if burst > 1 else 1
        for i in range(burst):
            if pat >> i & 1:
                p = start + i
                b[p // 8] ^= 1 << (p % 8)
                flips.append(p)
    elif mode == 'swap':
        i = rng.randrange(lo, len(b) - 1)
        while b[i] == b[i + 1]:
            i = rng.randrange(lo, len(b) - 1)
        b[i], b[i + 1] = b[i + 1], b[i]
        flips.append(i * 8)
    return bytes(b), flips

def run_one(exe, path, data, orig_sha, workdir, extra=()):
    src = os.path.join(workdir, os.path.basename(path))
    with open(src, 'wb') as f:
        f.write(data)
    out = src + '.out'
    if os.path.exists(out):
        os.remove(out)
    t0 = time.time()
    try:
        r = subprocess.run([exe, '-q', '--no-salvage', '-t', '240', '-o', out, *extra, src], capture_output=True, text=True, timeout=400)
    except subprocess.TimeoutExpired:
        return 'timeout', time.time() - t0, ''
    dt = time.time() - t0
    if r.returncode == 0:
        if os.path.exists(out):
            got = hashlib.sha256(open(out, 'rb').read()).hexdigest()
        else:
            got = hashlib.sha256(data).hexdigest()
        res = 'fixed' if got == orig_sha else 'FALSEFIX'
        if not os.path.exists(out) and got != orig_sha:
            res = 'undetected'
    elif r.returncode == 2:
        res = 'ambiguous'
    elif r.returncode == 1:
        res = 'failed'
    else:
        res = 'error'
    return res, dt, r.stdout + r.stderr

if __name__ == '__main__':
    exe, path, k, n, seed = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
    mode = sys.argv[6] if len(sys.argv) > 6 else 'flip'
    data = open(path, 'rb').read()
    sha = hashlib.sha256(data).hexdigest()
    rng = random.Random(seed)
    stats = {}
    times = []
    wd = tempfile.mkdtemp(prefix='rotfix_trial_')
    for t in range(n):
        bad, flips = corrupt(data, k, rng, mode)
        res, dt, log = run_one(exe, path, bad, sha, wd)
        stats[res] = stats.get(res, 0) + 1
        times.append(dt)
        if res in ('FALSEFIX', 'error'):
            print('!!', res, flips, log[-2000:])
        print(t, res, flips, '%.2fs' % dt, flush=True)
    print(stats, 'median %.2fs' % sorted(times)[len(times)//2])
