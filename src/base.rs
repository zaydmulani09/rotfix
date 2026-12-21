use crate::crc;
use crate::inflate::*;

pub struct Base {
    pub dec: Decoded,
    pub acc: Vec<u32>,
    pub n: u64,
    pub fraw: u32,
    pub fchk: Vec<u32>,
    pub xdelta: i64,
    pub xtok: Vec<u32>,
    pub far3: bool,
}

pub const FCHK: usize = 256;

impl Base {
    pub fn new(dec: Decoded) -> Base {
        let n = dec.out.len() as u64;
        let mut acc = vec![0u32; n as usize];
        let toks = &dec.toks;
        let mut w = crc::ONE;
        let mut c = n as usize;
        for i in (0..toks.len()).rev() {
            let v = toks.val[i];
            let q = toks.out[i] as usize;
            let l = toks.tok_len(i) as usize;
            while c > q + l {
                c -= 1;
                acc[c] ^= w;
                w = crc::zero1(w);
            }
            if tok_kind(v) == KIND_COPY {
                let d = copy_dist(v) as usize;
                for k in (0..l).rev() {
                    let p = q + k;
                    acc[p] ^= w;
                    w = crc::zero1(w);
                    let s = p - d;
                    let a = acc[p];
                    acc[s] ^= a;
                }
                c = q;
            } else {
                for k in (0..l).rev() {
                    let p = q + k;
                    acc[p] ^= w;
                    w = crc::zero1(w);
                }
                c = q;
            }
        }
        while c > 0 {
            c -= 1;
            acc[c] ^= w;
            w = crc::zero1(w);
        }
        let mut fchk = Vec::with_capacity(toks.len() / FCHK + 2);
        let mut f = 0u32;
        let mut last = 0usize;
        for i in 0..toks.len() {
            if i % FCHK == 0 {
                let q = toks.out[i] as usize;
                f = crc::update_raw(f, &dec.out[last..q]);
                last = q;
                fchk.push(f);
            }
        }
        let fraw = crc::update_raw(f, &dec.out[last..]);
        let mut b = Base { dec, acc, n, fraw, fchk, xdelta: 0, xtok: Vec::new(), far3: false };
        b.far3 = crate::localize::uses_too_far(&b);
        b
    }

    pub fn ntok(&self) -> usize {
        self.dec.toks.len()
    }

    pub fn tok_out(&self, j: usize) -> u64 {
        if j >= self.ntok() {
            self.n
        } else {
            self.dec.toks.out[j] as u64
        }
    }

    pub fn fpre_tok(&self, t: usize) -> u32 {
        let toks = &self.dec.toks;
        if t >= toks.len() {
            return self.fraw;
        }
        let k = t / FCHK;
        let f = self.fchk[k];
        let s = toks.out[k * FCHK] as usize;
        let e = toks.out[t] as usize;
        crc::update_raw(f, &self.dec.out[s..e])
    }

    pub fn fpre_out(&self, pos: u64) -> u32 {
        let toks = &self.dec.toks;
        if toks.is_empty() {
            return crc::raw(&self.dec.out[..pos as usize]);
        }
        let t = toks.find_by_out(pos).min(toks.len() - 1);
        let k = t / FCHK;
        let s = toks.out[k * FCHK] as usize;
        crc::update_raw(self.fchk[k], &self.dec.out[s..pos as usize])
    }

    #[inline]
    pub fn val_at(&self, i: i64) -> u8 {
        if i < 0 || i as u64 >= self.n {
            0
        } else {
            self.dec.out[i as usize]
        }
    }

    pub fn build_x(&mut self, delta: i64) {
        self.xdelta = delta;
        self.xtok.clear();
        if delta == 0 {
            return;
        }
        let n = self.n as usize;
        let toks = &self.dec.toks;
        let out = &self.dec.out;
        let fval = |c: usize, s: usize| -> u32 {
            let si = s as i64 + delta;
            let nv = if si < 0 || si as usize >= n { 0 } else { out[si as usize] };
            let dv = nv ^ out[s];
            if dv == 0 {
                0
            } else {
                crc::mul(crc::byte_effect(dv), self.acc[c])
            }
        };
        let mut childf = vec![0u32; n];
        for i in 0..toks.len() {
            let v = toks.val[i];
            if tok_kind(v) != KIND_COPY {
                continue;
            }
            let q = toks.out[i] as usize;
            let l = copy_len(v) as usize;
            let d = copy_dist(v) as usize;
            for k in 0..l {
                let c = q + k;
                childf[c - d] ^= fval(c, c - d);
            }
        }
        let mut xt = Vec::with_capacity(toks.len() + 1);
        let mut x = 0u32;
        for i in 0..toks.len() {
            xt.push(x);
            let v = toks.val[i];
            let q = toks.out[i] as usize;
            let l = toks.tok_len(i) as usize;
            if tok_kind(v) == KIND_COPY {
                let d = copy_dist(v) as usize;
                for k in 0..l {
                    let c = q + k;
                    x ^= fval(c, c - d);
                    x ^= childf[c];
                }
            } else {
                for k in 0..l {
                    x ^= childf[q + k];
                }
            }
        }
        xt.push(x);
        self.xtok = xt;
    }

    pub fn cross_edges(&self, j: usize, delta: i64) -> u32 {
        if delta == 0 {
            return 0;
        }
        if delta == self.xdelta && !self.xtok.is_empty() {
            return self.xtok[j.min(self.xtok.len() - 1)];
        }
        let b = self.tok_out(j) as usize;
        let toks = &self.dec.toks;
        let mut x = 0u32;
        let mut i = j;
        while i < toks.len() {
            let q = toks.out[i] as usize;
            if q > b + 32768 + 258 {
                break;
            }
            let v = toks.val[i];
            if tok_kind(v) == KIND_COPY {
                let l = copy_len(v) as usize;
                let d = copy_dist(v) as usize;
                for k in 0..l {
                    let c = q + k;
                    let s = c - d;
                    if s >= b {
                        continue;
                    }
                    let dv = self.val_at(s as i64 + delta) ^ self.dec.out[s];
                    if dv != 0 {
                        x ^= crc::mul(crc::byte_effect(dv), self.acc[c]);
                    }
                }
            }
            i += 1;
        }
        x
    }

    pub fn effect(&self, t: usize, j: usize, region: &[u8], wb: Option<u32>, scratch_a: &mut Vec<u32>) -> (i64, u32) {
        self.effect_x(t, j, region, wb, None, scratch_a)
    }

    pub fn effect_x(&self, t: usize, j: usize, region: &[u8], wb: Option<u32>, xo: Option<u32>, scratch_a: &mut Vec<u32>) -> (i64, u32) {
        let a = self.tok_out(t) as usize;
        let b = self.tok_out(j) as usize;
        let lold = b - a;
        let lnew = region.len();
        let delta = lnew as i64 - lold as i64;
        let out = &self.dec.out;
        let wb = wb.unwrap_or_else(|| crc::x8n((self.n as usize - b) as i64));
        let mut bracket;
        if delta == 0 {
            let mut diff_any = false;
            bracket = 0u32;
            let mut r = 0u32;
            let tb = &crc::tables().t[0];
            for k in 0..lnew {
                let dv = region[k] ^ out[a + k];
                if dv != 0 {
                    diff_any = true;
                }
                r = (r >> 8) ^ tb[((r ^ dv as u32) & 0xff) as usize];
            }
            if !diff_any {
                return (0, 0);
            }
            bracket ^= r;
        } else {
            let fa = self.fpre_out(a as u64);
            let fnew = crc::raw(region);
            let fold = crc::raw(&out[a..b]);
            bracket = crc::mul(fa, crc::x8n(lnew as i64) ^ crc::x8n(lold as i64)) ^ fnew ^ fold;
        }
        let mut e = crc::mul(bracket, wb);
        e ^= match xo {
            Some(x) => x,
            None => self.cross_edges(j, delta),
        };
        let rmin = (a as i64 - delta).max(0) as usize;
        if rmin < b {
            let cnt = b - rmin;
            scratch_a.clear();
            scratch_a.resize(cnt, 0);
            let mut w = wb;
            for k in (0..cnt).rev() {
                let s = rmin + k;
                scratch_a[k] = self.acc[s] ^ w;
                w = crc::zero1(w);
            }
            let toks = &self.dec.toks;
            let mut i = t.min(toks.len().saturating_sub(1));
            while i > 0 && toks.out[i] as usize > rmin {
                i -= 1;
            }
            while i < toks.len() {
                let q = toks.out[i] as usize;
                if q >= b {
                    break;
                }
                let v = toks.val[i];
                if tok_kind(v) == KIND_COPY {
                    let l = copy_len(v) as usize;
                    let d = copy_dist(v) as usize;
                    for k in 0..l {
                        let c = q + k;
                        if c >= b {
                            break;
                        }
                        if c <= rmin {
                            continue;
                        }
                        let s = c - d;
                        if s >= rmin {
                            scratch_a[s - rmin] ^= self.acc[c];
                        }
                    }
                }
                i += 1;
            }
            for k in 0..cnt {
                let s = rmin + k;
                let np = s as i64 + delta;
                let newv = region[(np - a as i64) as usize];
                let oldv = self.val_at(np);
                let dv = newv ^ oldv;
                if dv != 0 && scratch_a[k] != 0 {
                    e ^= crc::mul(crc::byte_effect(dv), scratch_a[k]);
                }
            }
        }
        (delta, e)
    }

    pub fn x_range(&self, delta: i64, j_lo: usize, j_hi: usize) -> Vec<u32> {
        let toks = &self.dec.toks;
        let nt = toks.len();
        let j_hi = j_hi.min(nt);
        let mut res = Vec::with_capacity(j_hi - j_lo + 1);
        if delta == 0 {
            res.resize(j_hi - j_lo + 1, 0);
            return res;
        }
        if delta == self.xdelta && !self.xtok.is_empty() {
            return self.xtok[j_lo..=j_hi].to_vec();
        }
        let b0 = self.tok_out(j_lo) as usize;
        let b1 = self.tok_out(j_hi) as usize;
        let out = &self.dec.out;
        let n = self.n as usize;
        let f = |c: usize, s: usize| -> u32 {
            let si = s as i64 + delta;
            let nv = if si < 0 || si as usize >= n { 0 } else { out[si as usize] };
            let dv = nv ^ out[s];
            if dv == 0 {
                0
            } else {
                crc::mul(crc::byte_effect(dv), self.acc[c])
            }
        };
        let mut childf = vec![0u32; b1 - b0 + 1];
        let mut i = j_lo;
        while i < nt {
            let q = toks.out[i] as usize;
            if q > b1 + 32768 + 258 {
                break;
            }
            let v = toks.val[i];
            if tok_kind(v) == KIND_COPY {
                let l = copy_len(v) as usize;
                let d = copy_dist(v) as usize;
                for k in 0..l {
                    let c = q + k;
                    let s = c - d;
                    if s >= b0 && s < b1 {
                        childf[s - b0] ^= f(c, s);
                    }
                }
            }
            i += 1;
        }
        let mut x = self.cross_edges(j_lo, delta);
        res.push(x);
        for i in j_lo..j_hi {
            let v = toks.val[i];
            let q = toks.out[i] as usize;
            let l = toks.tok_len(i) as usize;
            if tok_kind(v) == KIND_COPY {
                let d = copy_dist(v) as usize;
                for k in 0..l {
                    let c = q + k;
                    x ^= f(c, c - d);
                    x ^= childf[c - b0];
                }
            } else {
                for k in 0..l {
                    x ^= childf[q + k - b0];
                }
            }
            res.push(x);
        }
        res
    }
}
