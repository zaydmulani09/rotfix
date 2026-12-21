use crate::inflate::Patch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZErr {
    Corrupt,
    Overrun,
}

type R<T> = Result<T, ZErr>;

pub struct Src<'a> {
    pub data: &'a [u8],
    pub patches: &'a [Patch],
}

impl<'a> Src<'a> {
    #[inline(always)]
    pub fn byte(&self, i: usize) -> u8 {
        let mut b = if i < self.data.len() { self.data[i] } else { 0 };
        for p in self.patches {
            if p.byte == i {
                b ^= p.xor;
            }
        }
        b
    }
    fn bytes(&self, s: usize, n: usize) -> Vec<u8> {
        (s..s + n).map(|i| self.byte(i)).collect()
    }
}

pub fn xxh64(data: &[u8], seed: u64) -> u64 {
    const P1: u64 = 11400714785074694791;
    const P2: u64 = 14029467366897019727;
    const P3: u64 = 1609587929392839161;
    const P4: u64 = 9650029242287828579;
    const P5: u64 = 2870177450012600261;
    let round = |acc: u64, x: u64| -> u64 { acc.wrapping_add(x.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1) };
    let merge = |acc: u64, v: u64| -> u64 { (acc ^ round(0, v)).wrapping_mul(P1).wrapping_add(P4) };
    let n = data.len();
    let mut i = 0;
    let mut h;
    if n >= 32 {
        let mut v = [seed.wrapping_add(P1).wrapping_add(P2), seed.wrapping_add(P2), seed, seed.wrapping_sub(P1)];
        while i + 32 <= n {
            for k in 0..4 {
                let x = u64::from_le_bytes(data[i + k * 8..i + k * 8 + 8].try_into().unwrap());
                v[k] = round(v[k], x);
            }
            i += 32;
        }
        h = v[0].rotate_left(1).wrapping_add(v[1].rotate_left(7)).wrapping_add(v[2].rotate_left(12)).wrapping_add(v[3].rotate_left(18));
        for k in 0..4 {
            h = merge(h, v[k]);
        }
    } else {
        h = seed.wrapping_add(P5);
    }
    h = h.wrapping_add(n as u64);
    while i + 8 <= n {
        let x = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        h ^= round(0, x);
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        i += 8;
    }
    if i + 4 <= n {
        let x = u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) as u64;
        h ^= x.wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        i += 4;
    }
    while i < n {
        h ^= (data[i] as u64).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
        i += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^= h >> 32;
    h
}

struct Fwd<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Fwd<'a> {
    fn bits(&mut self, n: u32) -> R<u32> {
        if n == 0 {
            return Ok(0);
        }
        let mut v = 0u64;
        for k in 0..((n as usize + (self.pos & 7) + 7) / 8) {
            let i = self.pos / 8 + k;
            if i >= self.b.len() {
                return Err(ZErr::Overrun);
            }
            v |= (self.b[i] as u64) << (8 * k);
        }
        let r = ((v >> (self.pos & 7)) & ((1u64 << n) - 1)) as u32;
        self.pos += n as usize;
        Ok(r)
    }
}

pub struct Back<'a> {
    b: &'a [u8],
    bit: i64,
}

impl<'a> Back<'a> {
    pub fn new(b: &'a [u8]) -> R<Back<'a>> {
        if b.is_empty() {
            return Err(ZErr::Corrupt);
        }
        let last = b[b.len() - 1];
        if last == 0 {
            return Err(ZErr::Corrupt);
        }
        let hb = 7 - last.leading_zeros() as i64;
        Ok(Back { b, bit: (b.len() as i64 - 1) * 8 + hb })
    }
    #[inline(always)]
    fn word(&self, pos: usize) -> u64 {
        let byte = pos / 8;
        let mut w = 0u64;
        if byte + 8 <= self.b.len() {
            w = u64::from_le_bytes(self.b[byte..byte + 8].try_into().unwrap());
        } else {
            for k in 0..8 {
                if byte + k < self.b.len() {
                    w |= (self.b[byte + k] as u64) << (8 * k);
                }
            }
        }
        w >> (pos % 8)
    }
    #[inline(always)]
    fn get(&self, pos: i64, n: u32) -> u64 {
        if n == 0 {
            return 0;
        }
        let mask = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
        if pos >= 0 {
            return self.word(pos as usize) & mask;
        }
        let avail = n as i64 + pos;
        if avail <= 0 {
            return 0;
        }
        (self.word(0) & ((1u64 << avail) - 1)) << (-pos)
    }
    #[inline(always)]
    pub fn read(&mut self, n: u32) -> u64 {
        self.bit -= n as i64;
        self.get(self.bit, n)
    }
    #[inline(always)]
    pub fn peek(&self, n: u32) -> u64 {
        self.get(self.bit - n as i64, n)
    }
    pub fn skip(&mut self, n: u32) {
        self.bit -= n as i64;
    }
    pub fn remaining(&self) -> i64 {
        self.bit
    }
}

#[derive(Clone)]
pub struct Fse {
    pub log: u32,
    pub sym: Vec<u8>,
    pub nb: Vec<u8>,
    pub base: Vec<u16>,
}

fn highbit(x: u32) -> u32 {
    31 - x.leading_zeros()
}

pub fn build_fse(norm: &[i32], log: u32) -> R<Fse> {
    let size = 1usize << log;
    let mut sym = vec![0u8; size];
    let mut high = size as i64 - 1;
    let mut next = vec![0u32; norm.len()];
    for (s, &c) in norm.iter().enumerate() {
        if c == -1 {
            if high < 0 {
                return Err(ZErr::Corrupt);
            }
            sym[high as usize] = s as u8;
            high -= 1;
            next[s] = 1;
        } else {
            next[s] = c.max(0) as u32;
        }
    }
    let step = (size >> 1) + (size >> 3) + 3;
    let mask = size - 1;
    let mut pos = 0usize;
    for (s, &c) in norm.iter().enumerate() {
        for _ in 0..c.max(0) {
            sym[pos] = s as u8;
            loop {
                pos = (pos + step) & mask;
                if (pos as i64) <= high {
                    break;
                }
            }
        }
    }
    if pos != 0 {
        return Err(ZErr::Corrupt);
    }
    let mut nb = vec![0u8; size];
    let mut base = vec![0u16; size];
    for i in 0..size {
        let s = sym[i] as usize;
        let ns = next[s];
        next[s] += 1;
        if ns == 0 {
            return Err(ZErr::Corrupt);
        }
        let n = log - highbit(ns);
        nb[i] = n as u8;
        base[i] = ((ns << n) as usize - size) as u16;
    }
    Ok(Fse { log, sym, nb, base })
}

fn read_fse_table(b: &[u8], max_sym: usize, max_log: u32) -> R<(Fse, usize)> {
    let mut f = Fwd { b, pos: 0 };
    let log = f.bits(4)? + 5;
    if log > max_log {
        return Err(ZErr::Corrupt);
    }
    let mut remaining: i32 = (1 << log) + 1;
    let mut threshold: i32 = 1 << log;
    let mut nbits = log + 1;
    let mut norm: Vec<i32> = Vec::new();
    while remaining > 1 {
        if norm.len() > max_sym {
            return Err(ZErr::Corrupt);
        }
        let max = (2 * threshold - 1) - remaining;
        let low = f.bits(nbits - 1)? as i32;
        let count;
        if low < max {
            count = low;
        } else {
            let hi = f.bits(1)? as i32;
            let v = low + (hi << (nbits - 1));
            count = if v >= threshold { v - max } else { v };
        }
        let c = count - 1;
        remaining -= c.abs();
        norm.push(c);
        if c == 0 {
            loop {
                let rep = f.bits(2)?;
                for _ in 0..rep {
                    norm.push(0);
                }
                if rep != 3 {
                    break;
                }
            }
        }
        while remaining < threshold && threshold > 1 {
            nbits -= 1;
            threshold >>= 1;
        }
    }
    if remaining != 1 || norm.len() > max_sym + 1 {
        return Err(ZErr::Corrupt);
    }
    let used = (f.pos + 7) / 8;
    Ok((build_fse(&norm, log)?, used))
}

#[derive(Clone)]
pub struct Huf {
    pub max: u32,
    pub sym: Vec<u8>,
    pub nb: Vec<u8>,
}

fn build_huf(weights: &[u8]) -> R<Huf> {
    let mut total: u32 = 0;
    for &w in weights {
        if w > 11 {
            return Err(ZErr::Corrupt);
        }
        if w > 0 {
            total += 1 << (w - 1);
        }
    }
    if total == 0 {
        return Err(ZErr::Corrupt);
    }
    let max = highbit(total) + 1;
    let left = (1u32 << max) - total;
    if left & (left - 1) != 0 || max > 11 {
        return Err(ZErr::Corrupt);
    }
    let last = highbit(left) + 1;
    let mut w: Vec<u8> = weights.to_vec();
    w.push(last as u8);
    let size = 1usize << max;
    let mut sym = vec![0u8; size];
    let mut nb = vec![0u8; size];
    let mut pos = 0usize;
    for wt in 1..=max as u8 {
        for (s, &x) in w.iter().enumerate() {
            if x == wt {
                let n = 1usize << (wt - 1);
                for k in pos..pos + n {
                    sym[k] = s as u8;
                    nb[k] = (max + 1 - wt as u32) as u8;
                }
                pos += n;
            }
        }
    }
    if pos != size {
        return Err(ZErr::Corrupt);
    }
    Ok(Huf { max, sym, nb })
}

fn read_huf(b: &[u8]) -> R<(Huf, usize)> {
    if b.is_empty() {
        return Err(ZErr::Overrun);
    }
    let h = b[0] as usize;
    if h >= 128 {
        let n = h - 127;
        let bytes = (n + 1) / 2;
        if 1 + bytes > b.len() {
            return Err(ZErr::Overrun);
        }
        let mut w = Vec::with_capacity(n);
        for i in 0..n {
            let x = b[1 + i / 2];
            w.push(if i % 2 == 0 { x >> 4 } else { x & 15 });
        }
        return Ok((build_huf(&w)?, 1 + bytes));
    }
    if 1 + h > b.len() {
        return Err(ZErr::Overrun);
    }
    let body = &b[1..1 + h];
    let (fse, used) = read_fse_table(body, 255, 6)?;
    let mut br = Back::new(&body[used..])?;
    let mut s1 = br.read(fse.log) as usize;
    let mut s2 = br.read(fse.log) as usize;
    let mut w = Vec::new();
    loop {
        w.push(fse.sym[s1]);
        s1 = fse.base[s1] as usize + br.read(fse.nb[s1] as u32) as usize;
        if br.remaining() < 0 {
            w.push(fse.sym[s2]);
            break;
        }
        w.push(fse.sym[s2]);
        s2 = fse.base[s2] as usize + br.read(fse.nb[s2] as u32) as usize;
        if br.remaining() < 0 {
            w.push(fse.sym[s1]);
            break;
        }
        if w.len() > 255 {
            return Err(ZErr::Corrupt);
        }
    }
    Ok((build_huf(&w)?, 1 + h))
}

fn huf_stream(h: &Huf, b: &[u8], n: usize, out: &mut Vec<u8>) -> R<()> {
    let mut br = Back::new(b)?;
    for _ in 0..n {
        let k = br.peek(h.max) as usize;
        out.push(h.sym[k]);
        br.skip(h.nb[k] as u32);
    }
    if br.remaining() != 0 {
        return Err(ZErr::Corrupt);
    }
    Ok(())
}

const LL_BASE: [u32; 36] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];
const LL_BITS: [u32; 36] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const ML_BASE: [u32; 53] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539];
const ML_BITS: [u32; 53] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const LL_DEF: [i32; 36] = [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1];
const ML_DEF: [i32; 53] = [1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1];
const OF_DEF: [i32; 29] = [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];

#[derive(Clone)]
pub struct Ctx {
    pub huf: Option<Huf>,
    pub ll: Option<Fse>,
    pub of: Option<Fse>,
    pub ml: Option<Fse>,
    pub reps: [usize; 3],
}

impl Default for Ctx {
    fn default() -> Self {
        Ctx { huf: None, ll: None, of: None, ml: None, reps: [1, 4, 8] }
    }
}

fn rle_fse(s: u8) -> Fse {
    Fse { log: 0, sym: vec![s], nb: vec![0], base: vec![0] }
}

fn seq_table(b: &[u8], mode: u8, which: u8, prev: &Option<Fse>) -> R<(Fse, usize)> {
    let (def, deflog, maxsym, maxlog): (&[i32], u32, usize, u32) = match which {
        0 => (&LL_DEF, 6, 35, 9),
        1 => (&OF_DEF, 5, 31, 8),
        _ => (&ML_DEF, 6, 52, 9),
    };
    match mode {
        0 => Ok((build_fse(def, deflog)?, 0)),
        1 => {
            if b.is_empty() {
                return Err(ZErr::Overrun);
            }
            if b[0] as usize > maxsym {
                return Err(ZErr::Corrupt);
            }
            Ok((rle_fse(b[0]), 1))
        }
        2 => {
            let (f, used) = read_fse_table(b, maxsym, maxlog)?;
            Ok((f, used))
        }
        _ => match prev {
            Some(p) => Ok((p.clone(), 0)),
            None => Err(ZErr::Corrupt),
        },
    }
}

pub fn literal_streams(b: &[u8], ctx: &Ctx) -> Option<(Huf, Vec<(usize, usize, usize)>)> {
    let lt = b[0] & 3;
    if lt < 2 {
        return None;
    }
    let sf = (b[0] >> 2) & 3;
    let (regen, csize, hl, streams) = match sf {
        0 | 1 => {
            let v = b[0] as u32 | (b[1] as u32) << 8 | (b[2] as u32) << 16;
            (((v >> 4) & 0x3ff) as usize, ((v >> 14) & 0x3ff) as usize, 3, if sf == 0 { 1 } else { 4 })
        }
        2 => {
            let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            (((v >> 4) & 0x3fff) as usize, ((v >> 18) & 0x3fff) as usize, 4, 4)
        }
        _ => {
            let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], 0, 0, 0]);
            (((v >> 4) & 0x3ffff) as usize, ((v >> 22) & 0x3ffff) as usize, 5, 4)
        }
    };
    if hl + csize > b.len() {
        return None;
    }
    let sec = &b[hl..hl + csize];
    let (h, q) = if lt == 2 { read_huf(sec).ok()? } else { (ctx.huf.clone()?, 0) };
    let mut v = Vec::new();
    if streams == 1 {
        v.push((hl + q, hl + csize, regen));
    } else {
        if q + 6 > sec.len() {
            return None;
        }
        let s1 = u16::from_le_bytes([sec[q], sec[q + 1]]) as usize;
        let s2 = u16::from_le_bytes([sec[q + 2], sec[q + 3]]) as usize;
        let s3 = u16::from_le_bytes([sec[q + 4], sec[q + 5]]) as usize;
        let d = hl + q + 6;
        let per = (regen + 3) / 4;
        v.push((d, d + s1, per));
        v.push((d + s1, d + s1 + s2, per));
        v.push((d + s1 + s2, d + s1 + s2 + s3, per));
        v.push((d + s1 + s2 + s3, hl + csize, regen.saturating_sub(3 * per)));
    }
    Some((h, v))
}

pub fn stream_ok(h: &Huf, b: &[u8], n: usize) -> bool {
    let mut tmp = Vec::with_capacity(n);
    huf_stream(h, b, n, &mut tmp).is_ok()
}

pub fn decode_literals(b: &[u8], ctx: &mut Ctx) -> R<(Vec<u8>, usize)> {
    if b.is_empty() {
        return Err(ZErr::Overrun);
    }
    let lt = b[0] & 3;
    let sf = (b[0] >> 2) & 3;
    let mut lits: Vec<u8> = Vec::new();
    let mut p;
    match lt {
        0 | 1 => {
            let (regen, hl) = match sf {
                0 | 2 => ((b[0] >> 3) as usize, 1),
                1 => {
                    if b.len() < 2 {
                        return Err(ZErr::Overrun);
                    }
                    (((b[0] >> 4) as usize) | (b[1] as usize) << 4, 2)
                }
                _ => {
                    if b.len() < 3 {
                        return Err(ZErr::Overrun);
                    }
                    (((b[0] >> 4) as usize) | (b[1] as usize) << 4 | (b[2] as usize) << 12, 3)
                }
            };
            p = hl;
            if lt == 0 {
                if p + regen > b.len() {
                    return Err(ZErr::Overrun);
                }
                lits.extend_from_slice(&b[p..p + regen]);
                p += regen;
            } else {
                if p >= b.len() {
                    return Err(ZErr::Overrun);
                }
                lits.resize(regen, b[p]);
                p += 1;
            }
        }
        _ => {
            let (regen, csize, hl, streams) = match sf {
                0 | 1 => {
                    if b.len() < 3 {
                        return Err(ZErr::Overrun);
                    }
                    let v = b[0] as u32 | (b[1] as u32) << 8 | (b[2] as u32) << 16;
                    (((v >> 4) & 0x3ff) as usize, ((v >> 14) & 0x3ff) as usize, 3, if sf == 0 { 1 } else { 4 })
                }
                2 => {
                    if b.len() < 4 {
                        return Err(ZErr::Overrun);
                    }
                    let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    (((v >> 4) & 0x3fff) as usize, ((v >> 18) & 0x3fff) as usize, 4, 4)
                }
                _ => {
                    if b.len() < 5 {
                        return Err(ZErr::Overrun);
                    }
                    let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], 0, 0, 0]);
                    (((v >> 4) & 0x3ffff) as usize, ((v >> 22) & 0x3ffff) as usize, 5, 4)
                }
            };
            p = hl;
            if p + csize > b.len() {
                return Err(ZErr::Overrun);
            }
            let sec = &b[p..p + csize];
            let mut q = 0;
            if lt == 2 {
                let (h, used) = read_huf(sec)?;
                ctx.huf = Some(h);
                q = used;
            }
            let h = match &ctx.huf {
                Some(h) => h.clone(),
                None => return Err(ZErr::Corrupt),
            };
            if streams == 1 {
                huf_stream(&h, &sec[q..], regen, &mut lits)?;
            } else {
                if q + 6 > sec.len() {
                    return Err(ZErr::Overrun);
                }
                let s1 = u16::from_le_bytes([sec[q], sec[q + 1]]) as usize;
                let s2 = u16::from_le_bytes([sec[q + 2], sec[q + 3]]) as usize;
                let s3 = u16::from_le_bytes([sec[q + 4], sec[q + 5]]) as usize;
                let d = q + 6;
                if d + s1 + s2 + s3 > sec.len() {
                    return Err(ZErr::Corrupt);
                }
                let per = (regen + 3) / 4;
                if per * 3 > regen {
                    return Err(ZErr::Corrupt);
                }
                huf_stream(&h, &sec[d..d + s1], per, &mut lits)?;
                huf_stream(&h, &sec[d + s1..d + s1 + s2], per, &mut lits)?;
                huf_stream(&h, &sec[d + s1 + s2..d + s1 + s2 + s3], per, &mut lits)?;
                huf_stream(&h, &sec[d + s1 + s2 + s3..], regen - 3 * per, &mut lits)?;
            }
            p += csize;
        }
    }
    Ok((lits, p))
}

pub fn decode_block(b: &[u8], ctx: &mut Ctx, out: &mut Vec<u8>, frame_start: usize, window: usize) -> R<()> {
    let (lits, p) = decode_literals(b, ctx)?;
    decode_sequences(b, p, &lits, ctx, out, frame_start, window, true)
}

#[allow(clippy::too_many_arguments)]
pub fn decode_sequences(b: &[u8], mut p: usize, lits: &[u8], ctx: &mut Ctx, out: &mut Vec<u8>, frame_start: usize, window: usize, exec: bool) -> R<()> {
    if p >= b.len() {
        return Err(ZErr::Overrun);
    }
    let b0 = b[p] as usize;
    let nseq;
    if b0 == 0 {
        nseq = 0;
        p += 1;
    } else if b0 < 128 {
        nseq = b0;
        p += 1;
    } else if b0 < 255 {
        if p + 1 >= b.len() {
            return Err(ZErr::Overrun);
        }
        nseq = ((b0 - 128) << 8) + b[p + 1] as usize;
        p += 2;
    } else {
        if p + 2 >= b.len() {
            return Err(ZErr::Overrun);
        }
        nseq = b[p + 1] as usize + ((b[p + 2] as usize) << 8) + 0x7f00;
        p += 3;
    }
    if nseq == 0 {
        if p != b.len() {
            return Err(ZErr::Corrupt);
        }
        if exec {
            out.extend_from_slice(lits);
        }
        return Ok(());
    }
    if p >= b.len() {
        return Err(ZErr::Overrun);
    }
    let modes = b[p];
    p += 1;
    if modes & 3 != 0 {
        return Err(ZErr::Corrupt);
    }
    let (ll, u) = seq_table(&b[p..], modes >> 6, 0, &ctx.ll)?;
    p += u;
    let (of, u) = seq_table(&b[p..], (modes >> 4) & 3, 1, &ctx.of)?;
    p += u;
    let (ml, u) = seq_table(&b[p..], (modes >> 2) & 3, 2, &ctx.ml)?;
    p += u;
    ctx.ll = Some(ll.clone());
    ctx.of = Some(of.clone());
    ctx.ml = Some(ml.clone());
    if p >= b.len() {
        return Err(ZErr::Overrun);
    }
    let mut br = Back::new(&b[p..])?;
    let mut sl = br.read(ll.log) as usize;
    let mut so = br.read(of.log) as usize;
    let mut sm = br.read(ml.log) as usize;
    let mut li = 0usize;
    let mut virt = out.len() - frame_start;
    for i in 0..nseq {
        let ofc = of.sym[so] as u32;
        if ofc > 31 {
            return Err(ZErr::Corrupt);
        }
        let llc = ll.sym[sl] as usize;
        let mlc = ml.sym[sm] as usize;
        if llc >= 36 || mlc >= 53 {
            return Err(ZErr::Corrupt);
        }
        let ofv = (1u64 << ofc) + br.read(ofc) as u64;
        let mlen = ML_BASE[mlc] as usize + br.read(ML_BITS[mlc]) as usize;
        let llen = LL_BASE[llc] as usize + br.read(LL_BITS[llc]) as usize;
        let offset;
        if ofv > 3 {
            offset = (ofv - 3) as usize;
            ctx.reps = [offset, ctx.reps[0], ctx.reps[1]];
        } else {
            let mut idx = ofv as usize;
            if llen == 0 {
                idx += 1;
            }
            if idx == 1 {
                offset = ctx.reps[0];
            } else {
                let o = if idx == 4 { ctx.reps[0].wrapping_sub(1) } else { ctx.reps[idx - 1] };
                if o == 0 {
                    return Err(ZErr::Corrupt);
                }
                if idx == 2 {
                    ctx.reps = [o, ctx.reps[0], ctx.reps[2]];
                } else {
                    ctx.reps = [o, ctx.reps[0], ctx.reps[1]];
                }
                offset = o;
            }
        }
        if i + 1 < nseq {
            sl = ll.base[sl] as usize + br.read(ll.nb[sl] as u32) as usize;
            sm = ml.base[sm] as usize + br.read(ml.nb[sm] as u32) as usize;
            so = of.base[so] as usize + br.read(of.nb[so] as u32) as usize;
        }
        if br.remaining() < 0 {
            return Err(ZErr::Corrupt);
        }
        if li + llen > lits.len() {
            return Err(ZErr::Corrupt);
        }
        li += llen;
        if exec {
            out.extend_from_slice(&lits[li - llen..li]);
            let have = out.len() - frame_start;
            if offset > have || offset > window.max(1 << 10) {
                return Err(ZErr::Corrupt);
            }
            let s = out.len() - offset;
            for k in 0..mlen {
                let x = out[s + k];
                out.push(x);
            }
        } else {
            virt += llen;
            if offset > virt || offset > window.max(1 << 10) {
                return Err(ZErr::Corrupt);
            }
            virt += mlen;
        }
    }
    if br.remaining() != 0 {
        return Err(ZErr::Corrupt);
    }
    if exec {
        out.extend_from_slice(&lits[li..]);
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct BlockPos {
    pub hdr: usize,
    pub data: usize,
    pub size: usize,
    pub btype: u8,
    pub last: bool,
    pub out_start: usize,
}

pub struct Frame {
    pub start: usize,
    pub hdr_len: usize,
    pub window: usize,
    pub fcs: Option<u64>,
    pub checksum: bool,
    pub blocks: Vec<BlockPos>,
    pub ctxs: Vec<Ctx>,
    pub end: usize,
    pub err: Option<usize>,
    pub out_start: usize,
}

pub fn frame_header(src: &Src, s: usize) -> Option<(usize, usize, Option<u64>, bool)> {
    if src.bytes(s, 4) != [0x28, 0xb5, 0x2f, 0xfd] {
        return None;
    }
    let d = src.byte(s + 4);
    if d & 0x08 != 0 {
        return None;
    }
    let fcs_flag = d >> 6;
    let single = d & 0x20 != 0;
    let cksum = d & 0x04 != 0;
    let did = d & 3;
    let mut p = s + 5;
    let mut window = 0usize;
    if !single {
        let w = src.byte(p);
        p += 1;
        let exp = (w >> 3) as u32 + 10;
        if exp > 41 {
            return None;
        }
        let base = 1u64 << exp;
        window = (base + (base / 8) * (w & 7) as u64) as usize;
    }
    p += [0, 1, 2, 4][did as usize];
    let fcs_len = match fcs_flag {
        0 => {
            if single {
                1
            } else {
                0
            }
        }
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut fcs = None;
    if fcs_len > 0 {
        let mut v = 0u64;
        for k in 0..fcs_len {
            v |= (src.byte(p + k) as u64) << (8 * k);
        }
        if fcs_len == 2 {
            v += 256;
        }
        fcs = Some(v);
        p += fcs_len;
    }
    if single {
        window = fcs.unwrap_or(0) as usize;
    }
    Some((p - s, window.max(1), fcs, cksum))
}

pub fn decode_frame(src: &Src, s: usize, out: &mut Vec<u8>, keep: bool) -> Option<Frame> {
    let (hl, window, fcs, ck) = frame_header(src, s)?;
    let mut f = Frame { start: s, hdr_len: hl, window, fcs, checksum: ck, blocks: Vec::new(), ctxs: Vec::new(), end: 0, err: None, out_start: out.len() };
    let mut p = s + hl;
    let mut ctx = Ctx::default();
    loop {
        if p + 3 > src.data.len() {
            f.err = Some(p);
            return Some(f);
        }
        let h = src.byte(p) as u32 | (src.byte(p + 1) as u32) << 8 | (src.byte(p + 2) as u32) << 16;
        let last = h & 1 == 1;
        let bt = ((h >> 1) & 3) as u8;
        let size = (h >> 3) as usize;
        let bp = BlockPos { hdr: p, data: p + 3, size, btype: bt, last, out_start: out.len() };
        if keep {
            f.ctxs.push(ctx.clone());
        }
        f.blocks.push(bp);
        if bt == 3 || size > (128 << 10) {
            f.err = Some(p);
            return Some(f);
        }
        let d = p + 3;
        match bt {
            0 => {
                if d + size > src.data.len() {
                    f.err = Some(p);
                    return Some(f);
                }
                out.extend(src.bytes(d, size));
                p = d + size;
            }
            1 => {
                let x = src.byte(d);
                out.extend(std::iter::repeat(x).take(size));
                p = d + 1;
            }
            _ => {
                if d + size > src.data.len() {
                    f.err = Some(p);
                    return Some(f);
                }
                let body = src.bytes(d, size);
                if decode_block(&body, &mut ctx, out, f.out_start, window).is_err() {
                    f.err = Some(p);
                    return Some(f);
                }
                p = d + size;
            }
        }
        if out.len() - f.out_start > (1usize << 34) {
            f.err = Some(p);
            return Some(f);
        }
        if last {
            break;
        }
    }
    if let Some(c) = fcs {
        if (out.len() - f.out_start) as u64 != c {
            f.err = Some(p);
            return Some(f);
        }
    }
    if ck {
        if p + 4 > src.data.len() {
            f.err = Some(p);
            return Some(f);
        }
        let want = (xxh64(&out[f.out_start..], 0) & 0xffff_ffff) as u32;
        let have = u32::from_le_bytes(src.bytes(p, 4).try_into().unwrap());
        if want != have {
            f.err = Some(p);
            f.end = p + 4;
            return Some(f);
        }
        p += 4;
    }
    f.end = p;
    Some(f)
}

use crate::deflate::Cfg;
use crate::inflate::{apply_patches, merge_patches};
use crate::report::{FileReport, Fix, Status};
use crate::ui;

fn frame_ok(buf: &[u8], s: usize, ps: &[Patch]) -> Option<(usize, Vec<u8>)> {
    let src = Src { data: buf, patches: ps };
    let mut out = Vec::new();
    let f = decode_frame(&src, s, &mut out, false)?;
    if f.err.is_none() {
        Some((f.end, out))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn block_alone(buf: &[u8], ps: &[Patch], b: &BlockPos, ctx: &Ctx, work: &mut Vec<u8>, plen: usize, frame_out_start: usize, window: usize, cache: Option<&(Vec<u8>, usize, Option<Huf>)>, streams: Option<&(Huf, Vec<(usize, usize, usize)>)>, bodybuf: &mut Option<&mut Vec<u8>>) -> bool {
    let src = Src { data: buf, patches: ps };
    let h = src.byte(b.hdr) as u32 | (src.byte(b.hdr + 1) as u32) << 8 | (src.byte(b.hdr + 2) as u32) << 16;
    let bt = ((h >> 1) & 3) as u8;
    let size = (h >> 3) as usize;
    if bt == 3 || size > (128 << 10) {
        return false;
    }
    if bt != 2 {
        return true;
    }
    if b.data + size > buf.len() {
        return false;
    }
    let mut owned: Vec<u8>;
    let body: &[u8] = if size == b.size && b.data + size <= buf.len() && ps.iter().all(|p| p.byte >= b.data && p.byte < b.data + size) {
        let bb = bodybuf.as_mut().unwrap();
        for p in ps {
            bb[p.byte - b.data] ^= p.xor;
        }
        owned = std::mem::take(*bb);
        &owned
    } else {
        owned = src.bytes(b.data, size);
        &owned
    };
    let res = block_alone_inner(body, ps, b, ctx, work, plen, frame_out_start, window, cache, streams, size);
    if size == b.size && b.data + size <= buf.len() && ps.iter().all(|p| p.byte >= b.data && p.byte < b.data + size) {
        for p in ps {
            owned[p.byte - b.data] ^= p.xor;
        }
        **bodybuf.as_mut().unwrap() = owned;
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn block_alone_inner(body: &[u8], ps: &[Patch], b: &BlockPos, ctx: &Ctx, work: &mut Vec<u8>, plen: usize, frame_out_start: usize, window: usize, cache: Option<&(Vec<u8>, usize, Option<Huf>)>, streams: Option<&(Huf, Vec<(usize, usize, usize)>)>, size: usize) -> bool {
    if let Some((h, ss)) = streams {
        if size == b.size {
            for &(a, e, n) in ss {
                if ps.iter().all(|p| p.byte >= b.data + a && p.byte < b.data + e) {
                    if e > body.len() || !stream_ok(h, &body[a..e], n) {
                        return false;
                    }
                }
            }
        }
    }
    let mut c = ctx.clone();
    work.truncate(plen);
    let r = match cache {
        Some((lits, lend, huf)) if size == b.size && ps.iter().all(|p| p.byte >= b.data + *lend) => {
            c.huf = huf.clone();
            decode_sequences(body, *lend, lits, &mut c, work, frame_out_start, window, false).is_ok() && {
                let mut c2 = ctx.clone();
                c2.huf = huf.clone();
                decode_sequences(body, *lend, lits, &mut c2, work, frame_out_start, window, true).is_ok()
            }
        }
        _ => decode_block(body, &mut c, work, frame_out_start, window).is_ok(),
    };
    work.truncate(plen);
    r
}

pub fn repair(data: &[u8], cfg: &Cfg) -> FileReport {
    let mut rep = FileReport::new("zstd");
    rep.salvage_raw = true;
    let mut buf = data.to_vec();
    let mut s = 0usize;
    let mut salvage: Vec<u8> = Vec::new();
    let mut nframe = 0;
    while s < buf.len() {
        nframe += 1;
        let m = u32::from_le_bytes(buf[s..(s + 4).min(buf.len())].iter().chain([0u8; 4].iter()).take(4).cloned().collect::<Vec<u8>>().try_into().unwrap());
        if m & 0xffff_fff0 == 0x184d_2a50 && s + 8 <= buf.len() {
            let l = u32::from_le_bytes(buf[s + 4..s + 8].try_into().unwrap()) as usize;
            s += 8 + l;
            continue;
        }
        let magic = [0x28u8, 0xb5, 0x2f, 0xfd];
        let dist: u32 = (0..4).map(|k| (buf.get(s + k).copied().unwrap_or(0) ^ magic[k]).count_ones()).sum();
        if dist > 0 && dist <= 2 {
            for k in 0..4 {
                if buf[s + k] != magic[k] {
                    rep.fixes.push(Fix { byte: s + k, xor: buf[s + k] ^ magic[k], what: format!("frame {} magic", nframe) });
                    buf[s + k] = magic[k];
                }
            }
        } else if dist > 2 {
            if buf[s..].iter().all(|&b| b == 0) {
                break;
            }
            rep.status = Status::Failed;
            rep.notes.push(format!("no zstd frame at byte {}", s));
            rep.salvage = Some(salvage);
            return rep;
        }
        let mut rounds = 0;
        loop {
            rounds += 1;
            if let Some((end, out)) = frame_ok(&buf, s, &[]) {
                salvage.extend_from_slice(&out);
                s = end;
                break;
            }
            if rounds > cfg.max_flips + 1 || cfg.deadline.map(|d| std::time::Instant::now() > d).unwrap_or(false) {
                rep.status = Status::Failed;
                rep.notes.push(format!("frame {} could not be repaired", nframe));
                rep.salvage = Some(salvage);
                return rep;
            }
            match fix_one(&buf, s, cfg, nframe) {
                Some((ps, what)) => {
                    for p in &ps {
                        rep.fixes.push(Fix { byte: p.byte, xor: p.xor, what: what.clone() });
                    }
                    apply_patches(&mut buf, &ps);
                }
                None => {
                    rep.status = Status::Failed;
                    rep.notes.push(format!("frame {}: no single fix makes the damaged block decode", nframe));
                    let src = Src { data: &buf, patches: &[] };
                    let mut out = Vec::new();
                    if let Some(f) = decode_frame(&src, s, &mut out, false) {
                        if let Some(b) = f.blocks.last() {
                            out.truncate(b.out_start);
                        }
                    }
                    salvage.extend_from_slice(&out);
                    rep.salvage = Some(salvage);
                    return rep;
                }
            }
        }
    }
    rep.status = if rep.fixes.is_empty() { Status::Clean } else { Status::Repaired };
    rep.repaired = Some(buf);
    rep
}

fn fix_one(buf: &[u8], s: usize, cfg: &Cfg, nframe: usize) -> Option<(Vec<Patch>, String)> {
    let src = Src { data: buf, patches: &[] };
    let mut out = Vec::new();
    let hdr = frame_header(&src, s);
    if hdr.is_none() {
        for k in 4..18usize {
            for b in 0..8 {
                let ps = [Patch { byte: s + k, xor: 1 << b }];
                if frame_ok(buf, s, &ps).is_some() {
                    return Some((ps.to_vec(), format!("frame {} header", nframe)));
                }
            }
        }
        return None;
    }
    let f = decode_frame(&src, s, &mut out, true)?;
    let errp = f.err?;
    let blocks_done = f.blocks.last().map(|b| errp != b.hdr).unwrap_or(true);
    if blocks_done && f.checksum && f.end == errp + 4 {
        let want = (xxh64(&out[f.out_start..], 0) & 0xffff_ffff) as u32;
        let have = u32::from_le_bytes(src.bytes(errp, 4).try_into().unwrap());
        let d = want ^ have;
        if d.count_ones() as usize <= cfg.max_flips.min(3) {
            let x = d.to_le_bytes();
            let ps: Vec<Patch> = (0..4).filter(|&k| x[k] != 0).map(|k| Patch { byte: errp + k, xor: x[k] }).collect();
            return Some((ps, format!("frame {} content checksum field", nframe)));
        }
        ui::say(&format!("  frame {}: content checksum mismatch with no decoding error; trying every bit (slow)", nframe));
        let total = (errp - s) as u64 * 8;
        if total * out.len() as u64 > 40_000_000_000 {
            return None;
        }
        return brute(buf, s, s + f.hdr_len, errp, cfg, None, nframe);
    }
    let bi = f.blocks.len() - 1;
    let b = f.blocks[bi].clone();
    let lo = b.hdr;
    let hi = if b.btype == 2 || b.btype == 3 { (b.data + b.size).min(buf.len()) } else { (b.data + 4).min(buf.len()) };
    let hi = hi.max(lo + 3).min(buf.len());
    let ctx = f.ctxs[bi].clone();
    let prefix = out[..b.out_start].to_vec();
    ui::say(&format!("  frame {}: block {} at byte {} fails to decode; trying each bit flip in it", nframe, bi, b.hdr));
    let pre = (ctx, prefix, b, f.out_start, f.window);
    brute(buf, s, lo, hi, cfg, Some(&pre), nframe)
}

fn brute(buf: &[u8], s: usize, lo: usize, hi: usize, cfg: &Cfg, pre: Option<&(Ctx, Vec<u8>, BlockPos, usize, usize)>, nframe: usize) -> Option<(Vec<Patch>, String)> {
    let total = ((hi - lo) * 8) as u64;
    let _live = ui::live("zstd bit search", total);
    let found = std::sync::Mutex::new(Vec::<Vec<Patch>>::new());
    let next = std::sync::atomic::AtomicUsize::new(lo);
    std::thread::scope(|sc| {
        for _ in 0..cfg.threads.max(1) {
            sc.spawn(|| {
                let mut work: Vec<u8> = pre.map(|p| p.1.clone()).unwrap_or_default();
                let plen = work.len();
                let cache: Option<(Vec<u8>, usize, Option<Huf>)> = pre.and_then(|(ctx, _, b, _, _)| {
                    if b.btype != 2 || b.data + b.size > buf.len() {
                        return None;
                    }
                    let mut c = ctx.clone();
                    let body = &buf[b.data..b.data + b.size];
                    decode_literals(body, &mut c).ok().map(|(l, e)| (l, e, c.huf.clone()))
                });
                let mut bodyb: Vec<u8> = pre.map(|(_, _, b, _, _)| buf[b.data.min(buf.len())..(b.data + b.size).min(buf.len())].to_vec()).unwrap_or_default();
                let streams = pre.and_then(|(ctx, _, b, _, _)| {
                    if b.btype != 2 || b.data + b.size > buf.len() {
                        return None;
                    }
                    literal_streams(&buf[b.data..b.data + b.size], ctx)
                });
                loop {
                if cfg.deadline.map(|d| std::time::Instant::now() > d).unwrap_or(false) || found.lock().unwrap().len() > 1 {
                    return;
                }
                let byte = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if byte >= hi {
                    return;
                }
                for bit in 0..8 {
                    ui::ui().tested.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let ps = [Patch { byte, xor: 1 << bit }];
                    if let Some((ctx, prefix, b, fo, w)) = pre {
                        let _ = prefix;
                        let mut bref = Some(&mut bodyb);
                        if !block_alone(buf, &ps, b, ctx, &mut work, plen, *fo, *w, cache.as_ref(), streams.as_ref(), &mut bref) {
                            continue;
                        }
                    }
                    ui::ui().hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if frame_ok(buf, s, &ps).is_some() {
                        found.lock().unwrap().push(ps.to_vec());
                    }
                }
                }
            });
        }
    });
    ui::debug(&format!("zstd brute: {} of {} candidates needed a full frame check", ui::ui().hits.load(std::sync::atomic::Ordering::Relaxed), total));
    let mut f = found.into_inner().unwrap();
    f.sort();
    f.dedup();
    if f.len() == 1 {
        let ps = merge_patches(&f[0]);
        return Some((ps, format!("frame {} block data", nframe)));
    }
    None
}
