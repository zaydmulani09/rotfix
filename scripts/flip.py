import random
import sys

path, count = sys.argv[1], int(sys.argv[2])
seed = int(sys.argv[3]) if len(sys.argv) > 3 else None
data = bytearray(open(path, 'rb').read())
rng = random.Random(seed)
bits = sorted(rng.randrange(len(data) * 8) for _ in range(count))
for b in bits:
    data[b // 8] ^= 1 << (b % 8)
open(path, 'wb').write(data)
for b in bits:
    print(f'flipped bit {b % 8} of byte {b // 8}')
