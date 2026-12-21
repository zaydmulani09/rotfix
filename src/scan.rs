use crate::base::Base;
use crate::crc;
use crate::inflate::*;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

#[derive(Clone, Debug)]
pub struct Cand {
    pub patches: Vec<Patch>,
    pub tok: u32,
    pub resync: u32,
    pub delta: i64,
    pub dtok: i64,
    pub e: u32,
    pub bit: u64,
}

#[derive(Default, Clone, Copy)]
pub struct FastHash(u64);

impl std::hash::Hasher for FastHash {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ b as u64).wrapping_mul(0x51_7cc1_b727_220a_95);
        }
    }
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ i as u64).wrapping_mul(0x51_7cc1_b727_220a_95);
    }
    fn write_i64(&mut self, i: i64) {
        self.0 = (self.0.rotate_left(5) ^ i as u64).wrapping_mul(0x51_7cc1_b727_220a_95);
    }
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x51_7cc1_b727_220a_95);
    }
}

pub type FastBuild = std::hash::BuildHasherDefault<FastHash>;

#[derive(Default)]
pub struct Targets {
    pub map: HashMap<(i64, u32), Vec<(u64, u64, u32)>, FastBuild>,
    pub deltas: HashSet<i64, FastBuild>,
    pub dvec: Vec<i64>,
}

impl Targets {
    pub fn add(&mut self, delta: i64, e: u32, lo: u64, hi: u64, id: u32) {
        self.map.entry((delta, e)).or_default().push((lo, hi, id));
        if self.deltas.insert(delta) {
            self.dvec.push(delta);
        }
    }
    pub fn len(&self) -> usize {
        self.map.values().map(|v| v.len()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    #[inline]
    pub fn want(&self, delta: i64) -> bool {
        if self.dvec.len() <= 8 {
            self.dvec.contains(&delta)
        } else {
            self.deltas.contains(&delta)
        }
    }
    #[inline]
    pub fn any(&self, delta: i64, e: u32) -> bool {
        self.map.contains_key(&(delta, e))
    }
    pub fn hits(&self, delta: i64, e: u32, bit: u64) -> Vec<u32> {
        match self.map.get(&(delta, e)) {
            Some(v) => v.iter().filter(|(lo, hi, _)| bit >= *lo && bit < *hi).map(|x| x.2).collect(),
            None => Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct ScanCfg {
    pub threads: usize,
    pub burst: u32,
    pub byteswap: bool,
    pub max_syms: usize,
    pub lo_bit: u64,
    pub hi_bit: u64,
    pub defer: bool,
    pub min_burst: u32,
}

impl Default for ScanCfg {
    fn default() -> Self {
        ScanCfg { threads: 4, burst: 1, byteswap: true, max_syms: 4096, lo_bit: 0, hi_bit: u64::MAX, defer: false, min_burst: 1 }
    }
}

pub fn patterns(burst: u32) -> Vec<u32> {
    patterns_range(1, burst)
}

pub fn patterns_range(min: u32, burst: u32) -> Vec<u32> {
    let mut v = if min <= 1 { vec![1u32] } else { Vec::new() };
    for l in 2.max(min)..=burst {
        let mid = l - 2;
        for m in 0..(1u32 << mid) {
            v.push(1 | (m << 1) | (1 << (l - 1)));
        }
    }
    v
}

#[inline]
pub fn patches_arr(start: u64, pattern: u32, buf: &mut [Patch; 6]) -> usize {
    let mut n = 0usize;
    let mut k = 0u64;
    let mut pat = pattern;
    while pat != 0 {
        if pat & 1 != 0 {
            let bp = start + k;
            let byte = (bp >> 3) as usize;
            let x = 1u8 << (bp & 7);
            if n > 0 && buf[n - 1].byte == byte {
                buf[n - 1].xor ^= x;
            } else {
                buf[n] = Patch { byte, xor: x };
                n += 1;
            }
        }
        pat >>= 1;
        k += 1;
    }
    n
}

pub fn patches_from_bits(start: u64, pattern: u32) -> Vec<Patch> {
    let mut ps = Vec::new();
    for k in 0..32 {
        if pattern & (1 << k) != 0 {
            ps.push(bit_patch(start + k));
        }
    }
    merge_patches(&ps)
}

pub fn count_candidates(base: &Base, cfg: &ScanCfg) -> u64 {
    let np = patterns_range(cfg.min_burst, cfg.burst).len() as u64;
    let mut total = 0u64;
    for b in &base.dec.blocks {
        let lo = b.start.max(cfg.lo_bit);
        let hi = b.end.min(cfg.hi_bit);
        if hi > lo {
            total += (hi - lo) * np;
            if cfg.byteswap {
                total += (hi - lo) / 8;
            }
        }
    }
    total
}

pub fn block_tables(blk: &BlockInfo) -> Option<(Huff, Huff)> {
    match blk.btype {
        1 => Some((fixed().lit.clone(), fixed().dist.clone())),
        2 => blk.lens.as_ref().map(|l| tables_from_lens(l)),
        _ => None,
    }
}

pub fn decode_block_at(data: &[u8], patches: &[Patch], pos: u64, history: &[u8], max_out: usize) -> Option<(Vec<u8>, u64, bool, u32)> {
    let r = Reader::new(data, patches);
    let (last, hdr) = parse_header(&r, pos).ok()?;
    let mut out = Vec::new();
    let mut ntok = 0u32;
    match hdr {
        Header::Stored { len, data_start } => {
            let b = (data_start >> 3) as usize;
            if b + len as usize > data.len() {
                return None;
            }
            for k in 0..len as usize {
                out.push((r.peek((b + k) as u64 * 8) & 0xff) as u8);
            }
            Some((out, data_start + len as u64 * 8, last, if len > 0 { 1 } else { 0 }))
        }
        Header::Huff { lit, dist, data_start, .. } => {
            let mut p = data_start;
            let lim = r.len_bits();
            let hl = history.len();
            loop {
                if p >= lim || out.len() > max_out {
                    return None;
                }
                let w = r.peek(p);
                let (sym, l) = lit.decode(w)?;
                if sym < 256 {
                    out.push(sym as u8);
                    p += l as u64;
                    ntok += 1;
                    continue;
                }
                if sym == 256 {
                    return Some((out, p + l as u64, last, ntok));
                }
                let li = (sym - 257) as usize;
                if li >= 29 {
                    return None;
                }
                let mut w2 = w >> l;
                let mut used = l;
                let eb = LEN_EXTRA[li] as u32;
                let len = LEN_BASE[li] as usize + (w2 & ((1 << eb) - 1)) as usize;
                w2 >>= eb;
                used += eb;
                let (ds, dl) = dist.decode(w2)?;
                if ds >= 30 {
                    return None;
                }
                w2 >>= dl;
                used += dl;
                let db = DIST_EXTRA[ds as usize] as u32;
                let d = DIST_BASE[ds as usize] as usize + (w2 & ((1 << db) - 1)) as usize;
                used += db;
                if d > hl + out.len() {
                    return None;
                }
                for _ in 0..len {
                    let src = hl + out.len() - d;
                    let b = if src < hl { history[src] } else { out[src - hl] };
                    out.push(b);
                }
                p += used as u64;
                ntok += 1;
            }
        }
    }
}

pub struct Scanner<'a> {
    pub base: &'a Base,
    pub data: &'a [u8],
    pub cfg: ScanCfg,
    pub targets: &'a Targets,
    pub keep: Option<&'a (dyn Fn(&Cand) -> bool + Sync)>,
    pub pre: Option<&'a (dyn Fn(usize, i64, i64) -> bool + Sync)>,
}

impl<'a> Scanner<'a> {
    pub fn run(&self) -> Vec<(Cand, Vec<u32>)> {
        let nb = self.base.dec.blocks.len();
        let next = AtomicUsize::new(0);
        let found: Mutex<Vec<(Cand, Vec<u32>)>> = Mutex::new(Vec::new());
        let threads = self.cfg.threads.max(1);
        std::thread::scope(|sc| {
            for _ in 0..threads {
                sc.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let bi = next.fetch_add(1, Ordering::Relaxed);
                        if bi >= nb || crate::ui::expired() {
                            break;
                        }
                        self.scan_block(bi, &mut local);
                    }
                    found.lock().unwrap().extend(local);
                });
            }
        });
        let mut v = found.into_inner().unwrap();
        v.sort_by_key(|c| c.0.bit);
        v
    }

    fn report(&self, c: Cand, out: &mut Vec<(Cand, Vec<u32>)>) {
        crate::ui::ui().compared.fetch_add(1, Ordering::Relaxed);
        if self.keep.is_none() && !self.targets.any(c.delta, c.e) {
            return;
        }
        let h = self.targets.hits(c.delta, c.e, c.bit);
        let keep = self.keep.map(|f| f(&c)).unwrap_or(false);
        if !h.is_empty() || keep {
            if !h.is_empty() {
                crate::ui::ui().hits.fetch_add(1, Ordering::Relaxed);
            }
            out.push((c, h));
        }
    }

    pub fn scan_block(&self, bi: usize, out: &mut Vec<(Cand, Vec<u32>)>) {
        let base = self.base;
        let blk = &base.dec.blocks[bi];
        let lo = blk.start.max(self.cfg.lo_bit);
        let hi = blk.end.min(self.cfg.hi_bit);
        if hi <= lo || blk.end == u64::MAX {
            return;
        }
        let pats = patterns_range(self.cfg.min_burst, self.cfg.burst);
        let toks = &base.dec.toks;
        let ts = blk.tok_start as usize;
        let te = blk.tok_end as usize;
        let n = base.n;
        let mut wtok = vec![0u32; te - ts + 1];
        let mut w = crc::x8n((n - blk.out_end) as i64);
        wtok[te - ts] = w;
        for k in (ts..te).rev() {
            let l = toks.tok_len(k) as i64;
            w = crc::mul(w, crc::x8n(l));
            wtok[k - ts] = w;
        }
        let mut tested = 0u64;
        let hdr_hi = blk.data_start.min(hi);
        let mut p = lo;
        while p < hdr_hi {
            for &pat in &pats {
                let ps = patches_from_bits(p, pat);
                tested += 1;
                if let Some(c) = self.header_cand(bi, &ps, p) {
                    if self.pre.map(|f| f(bi, c.dtok, c.delta)).unwrap_or(true) {
                        self.report(c, out);
                    }
                }
            }
            p += 1;
        }
        if blk.btype == 0 {
            if te > ts {
                let q0 = toks.out[ts] as u64;
                let b0 = blk.data_start;
                let s = lo.max(b0);
                let e = hi.min(blk.eob);
                for p in s..e {
                    for &pat in &pats {
                        tested += 1;
                        let mut eff = 0u32;
                        let mut ok = true;
                        let mut ps = Vec::new();
                        for k in 0..32u64 {
                            if pat & (1 << k) != 0 {
                                let bp = p + k;
                                if bp >= blk.eob {
                                    ok = false;
                                    break;
                                }
                                let q = q0 + (bp - b0) / 8;
                                eff ^= crc::mul(crc::bit_effect(((bp - b0) % 8) as u32), base.acc[q as usize]);
                                ps.push(bit_patch(bp));
                            }
                        }
                        if !ok {
                            continue;
                        }
                        let c = Cand { patches: merge_patches(&ps), tok: ts as u32, resync: te as u32, delta: 0, dtok: 0, e: eff, bit: p };
                        if self.targets.want(0) {
                            self.report(c, out);
                        }
                    }
                    if self.cfg.byteswap && (p - b0) % 8 == 0 && p + 16 <= blk.eob {
                        tested += 1;
                        let byte = (p >> 3) as usize;
                        let x = self.data[byte] ^ self.data[byte + 1];
                        if x != 0 {
                            let q = (q0 + (p - b0) / 8) as usize;
                            let eff = crc::mul(crc::byte_effect(x), base.acc[q] ^ base.acc[q + 1]);
                            let c = Cand { patches: vec![Patch { byte, xor: x }, Patch { byte: byte + 1, xor: x }], tok: ts as u32, resync: te as u32, delta: 0, dtok: 0, e: eff, bit: p };
                            if self.targets.want(0) {
                                self.report(c, out);
                            }
                        }
                    }
                }
            }
            crate::ui::ui().tested.fetch_add(tested, Ordering::Relaxed);
            return;
        }
        let (lit, dist) = match block_tables(blk) {
            Some(x) => x,
            None => return,
        };
        let ctx = ProbeCtx { data: self.data, old: &base.dec.out, toks, blk, lit: &lit, dist: &dist, fail_bit: u64::MAX };
        let mut scratch = Vec::with_capacity(4096);
        let mut sa = Vec::new();
        for t in ts..te {
            let s = toks.bit[t] as u64;
            let e = if t + 1 < te { toks.bit[t + 1] as u64 } else { blk.eob };
            let s2 = s.max(lo);
            let e2 = e.min(hi);
            for p in s2..e2 {
                for &pat in &pats {
                    tested += 1;
                    let mut pb = [Patch { byte: 0, xor: 0 }; 6];
                    let np = patches_arr(p, pat, &mut pb);
                    let ps = &pb[..np];
                    if let (Probe::Resync { tok, ntok, .. }, produced) = ctx.parse(t, ps, self.cfg.max_syms) {
                        let a = toks.out[t] as i64;
                        let b = base.tok_out(tok as usize) as i64;
                        let delta = produced as i64 - (b - a);
                        let dtok = ntok as i64 - (tok as i64 - t as i64);
                        if let Some(f) = self.pre {
                            if !f(bi, dtok, delta) {
                                continue;
                            }
                        }
                        if self.cfg.defer {
                            let c = Cand { patches: ps.to_vec(), tok: t as u32, resync: tok, delta, dtok, e: 0, bit: p };
                            out.push((c, Vec::new()));
                            continue;
                        }
                        if self.targets.want(delta) || self.keep.is_some() {
                            ctx.run(t, ps, self.cfg.max_syms, &mut scratch);
                            let wb = wtok[tok as usize - ts];
                            let (d2, ef) = base.effect(t, tok as usize, &scratch, Some(wb), &mut sa);
                            if d2 == 0 && ef == 0 {
                                continue;
                            }
                            if self.keep.is_none() && !self.targets.any(d2, ef) {
                                crate::ui::ui().compared.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let c = Cand { patches: ps.to_vec(), tok: t as u32, resync: tok, delta: d2, dtok: ntok as i64 - (tok as i64 - t as i64), e: ef, bit: p };
                            self.report(c, out);
                        }
                    }
                }
                if self.cfg.byteswap && p % 8 == 0 && p + 16 <= blk.eob {
                    tested += 1;
                    let byte = (p >> 3) as usize;
                    let x = self.data[byte] ^ self.data[byte + 1];
                    if x != 0 {
                        let ps = vec![Patch { byte, xor: x }, Patch { byte: byte + 1, xor: x }];
                        if let Probe::Resync { tok, ntok, .. } = ctx.run(t, &ps, self.cfg.max_syms, &mut scratch) {
                            let a = toks.out[t] as i64;
                            let b = base.tok_out(tok as usize) as i64;
                            let delta = scratch.len() as i64 - (b - a);
                            let dtok = ntok as i64 - (tok as i64 - t as i64);
                            let okpre = self.pre.map(|f| f(bi, dtok, delta)).unwrap_or(true);
                            if okpre && self.cfg.defer {
                                let c = Cand { patches: ps.clone(), tok: t as u32, resync: tok, delta, dtok, e: 0, bit: p };
                                out.push((c, Vec::new()));
                            } else if okpre && (self.targets.want(delta) || self.keep.is_some()) {
                                let wb = wtok[tok as usize - ts];
                                let (d2, ef) = base.effect(t, tok as usize, &scratch, Some(wb), &mut sa);
                                if !(d2 == 0 && ef == 0) {
                                    let c = Cand { patches: ps, tok: t as u32, resync: tok, delta: d2, dtok: ntok as i64 - (tok as i64 - t as i64), e: ef, bit: p };
                                    self.report(c, out);
                                }
                            }
                        }
                    }
                }
            }
            if tested > 1 << 16 {
                crate::ui::ui().tested.fetch_add(tested, Ordering::Relaxed);
                tested = 0;
            }
        }
        crate::ui::ui().tested.fetch_add(tested, Ordering::Relaxed);
    }

    fn header_cand(&self, bi: usize, ps: &[Patch], bit: u64) -> Option<Cand> {
        let base = self.base;
        let blk = &base.dec.blocks[bi];
        let hist = &base.dec.out[..blk.out_start as usize];
        let maxo = (blk.out_end - blk.out_start) as usize * 2 + 65536;
        let (region, end, last, ntok) = decode_block_at(self.data, ps, blk.start, hist, maxo)?;
        if end != blk.end || last != blk.last {
            return None;
        }
        let ts = blk.tok_start as usize;
        let te = blk.tok_end as usize;
        let mut sa = Vec::new();
        let (delta, e) = base.effect(ts, te, &region, None, &mut sa);
        if delta == 0 && e == 0 {
            return None;
        }
        Some(Cand { patches: ps.to_vec(), tok: ts as u32, resync: te as u32, delta, dtok: ntok as i64 - (te as i64 - ts as i64), e, bit })
    }
}

pub fn decode_huff_from(r: &Reader, lit: &Huff, dist: &Huff, start: u64, history: &[u8], out: &mut Vec<u8>, max_out: usize) -> Option<u64> {
    let mut p = start;
    let lim = r.len_bits();
    let hl = history.len();
    loop {
        if p >= lim {
            return None;
        }
        if out.len() > max_out {
            return Some(u64::MAX);
        }
        let w = r.peek(p);
        let (sym, l) = lit.decode(w)?;
        if sym < 256 {
            out.push(sym as u8);
            p += l as u64;
            continue;
        }
        if sym == 256 {
            return Some(p + l as u64);
        }
        let li = (sym - 257) as usize;
        if li >= 29 {
            return None;
        }
        let mut w2 = w >> l;
        let mut used = l;
        let eb = LEN_EXTRA[li] as u32;
        let len = LEN_BASE[li] as usize + (w2 & ((1 << eb) - 1)) as usize;
        w2 >>= eb;
        used += eb;
        let (ds, dl) = dist.decode(w2)?;
        if ds >= 30 {
            return None;
        }
        w2 >>= dl;
        used += dl;
        let db = DIST_EXTRA[ds as usize] as u32;
        let d = DIST_BASE[ds as usize] as usize + (w2 & ((1 << db) - 1)) as usize;
        used += db;
        if d > hl + out.len() {
            return None;
        }
        for _ in 0..len {
            let src = hl + out.len() - d;
            let b = if src < hl { history[src] } else { out[src - hl] };
            out.push(b);
        }
        p += used as u64;
    }
}

pub fn local_decode(base: &Base, data: &[u8], t: usize, patches: &[Patch], want: usize) -> Option<Vec<u8>> {
    let toks = &base.dec.toks;
    let bi = base.dec.blocks.partition_point(|b| (b.tok_start as usize) <= t).saturating_sub(1);
    let blk = &base.dec.blocks[bi];
    let (lit, dist) = block_tables(blk)?;
    let r = Reader::new(data, patches);
    let a = toks.out[t] as usize;
    let hist = &base.dec.out[..a];
    let mut out = Vec::new();
    let mut end = decode_huff_from(&r, &lit, &dist, toks.bit[t] as u64, hist, &mut out, want)?;
    let mut last = blk.last;
    while out.len() < want && end != u64::MAX {
        if last {
            break;
        }
        let (l2, hdr) = parse_header(&r, end).ok()?;
        last = l2;
        match hdr {
            Header::Stored { len, data_start } => {
                let b = (data_start >> 3) as usize;
                if b + len as usize > data.len() {
                    return None;
                }
                for k in 0..len as usize {
                    out.push((r.peek((b + k) as u64 * 8) & 0xff) as u8);
                }
                end = data_start + len as u64 * 8;
            }
            Header::Huff { lit, dist, data_start, .. } => {
                end = decode_huff_from(&r, &lit, &dist, data_start, hist, &mut out, want)?;
            }
        }
    }
    out.truncate(want);
    Some(out)
}

pub fn fill_effects(base: &Base, data: &[u8], cands: &mut [Cand], threads: usize) {
    if cands.is_empty() {
        return;
    }
    let mut rs: Vec<usize> = cands.iter().map(|c| c.resync as usize).collect();
    rs.sort();
    rs.dedup();
    let mut clusters: Vec<(usize, usize)> = Vec::new();
    for &r in &rs {
        match clusters.last_mut() {
            Some(c) if r <= c.1 + 65536 => c.1 = r,
            _ => clusters.push((r, r)),
        }
    }
    let cl_of = |r: usize| -> usize { clusters.partition_point(|c| c.1 < r) };
    let mut by: HashMap<(i64, usize), (usize, usize)> = HashMap::new();
    for c in cands.iter() {
        let k = (c.delta, cl_of(c.resync as usize));
        let e = by.entry(k).or_insert((usize::MAX, 0));
        e.0 = e.0.min(c.resync as usize);
        e.1 = e.1.max(c.resync as usize);
    }
    let keys: Vec<((i64, usize), (usize, usize))> = by.into_iter().collect();
    let xs: HashMap<(i64, usize), (usize, Vec<u32>)> = std::thread::scope(|sc| {
        let th = threads.max(1);
        let chunk = (keys.len() + th - 1) / th;
        let hs: Vec<_> = keys.chunks(chunk.max(1)).map(|ch| sc.spawn(move || ch.iter().map(|&(k, (lo, hi))| (k, (lo, base.x_range(k.0, lo, hi)))).collect::<Vec<_>>())).collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let th = threads.max(1);
    let chunk = (cands.len() + th - 1) / th;
    std::thread::scope(|sc| {
        for ch in cands.chunks_mut(chunk) {
            let xs = &xs;
            let cl_of = &cl_of;
            sc.spawn(move || {
                let mut scratch = Vec::new();
                let mut sa = Vec::new();
                let mut cur_bi = usize::MAX;
                let mut tabs: Option<(Huff, Huff)> = None;
                for c in ch.iter_mut() {
                    let t = c.tok as usize;
                    let bi = base.dec.blocks.partition_point(|b| (b.tok_start as usize) <= t).saturating_sub(1);
                    let blk = &base.dec.blocks[bi];
                    let j = c.resync as usize;
                    let region: Vec<u8>;
                    if blk.btype == 0 || c.dtok != 0 && false {
                        continue;
                    }
                    if bi != cur_bi {
                        tabs = block_tables(blk);
                        cur_bi = bi;
                    }
                    let (lit, dist) = match &tabs {
                        Some(x) => (&x.0, &x.1),
                        None => continue,
                    };
                    let ctx = ProbeCtx { data, old: &base.dec.out, toks: &base.dec.toks, blk, lit, dist, fail_bit: u64::MAX };
                    match ctx.run(t, &c.patches, 4096, &mut scratch) {
                        Probe::Resync { tok, .. } if tok as usize == j => {
                            region = scratch.clone();
                        }
                        _ => continue,
                    }
                    let (lo, xv) = &xs[&(c.delta, cl_of(j))];
                    let x = xv[j - lo];
                    let (d2, e) = base.effect_x(t, j, &region, None, Some(x), &mut sa);
                    c.delta = d2;
                    c.e = e;
                }
            });
        }
    });
}
