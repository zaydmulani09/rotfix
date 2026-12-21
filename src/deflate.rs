use crate::base::Base;
use crate::crc;
use crate::hmode::{HCtx, HOut};
use crate::inflate::*;
use crate::scan::{self, Cand, ScanCfg, Scanner, Targets};
use crate::ui;

pub trait Expect: Sync {
    fn expect(&self, end_byte: usize, patches: &[Patch]) -> Option<(u32, u64)>;
    fn len_mod32(&self) -> bool;
    fn trailer(&self) -> bool;
}

pub struct GzExpect<'a> {
    pub data: &'a [u8],
}

impl<'a> Expect for GzExpect<'a> {
    fn expect(&self, end: usize, patches: &[Patch]) -> Option<(u32, u64)> {
        if end + 8 > self.data.len() {
            return None;
        }
        let mut t = [0u8; 8];
        t.copy_from_slice(&self.data[end..end + 8]);
        for p in patches {
            if p.byte >= end && p.byte < end + 8 {
                t[p.byte - end] ^= p.xor;
            }
        }
        Some((u32::from_le_bytes(t[..4].try_into().unwrap()), u32::from_le_bytes(t[4..].try_into().unwrap()) as u64))
    }
    fn len_mod32(&self) -> bool {
        true
    }
    fn trailer(&self) -> bool {
        true
    }
}

pub struct FixedExpect {
    pub crc: u32,
    pub len: u64,
}

impl Expect for FixedExpect {
    fn expect(&self, _end: usize, _p: &[Patch]) -> Option<(u32, u64)> {
        Some((self.crc, self.len))
    }
    fn len_mod32(&self) -> bool {
        false
    }
    fn trailer(&self) -> bool {
        false
    }
}

#[derive(Clone)]
pub struct Cfg {
    pub max_flips: usize,
    pub threads: usize,
    pub burst: u32,
    pub window_burst: u32,
    pub max_survivors: usize,
    pub accept_risk: f64,
    pub max_out: usize,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg { max_flips: 4, threads: 4, burst: 1, window_burst: 6, max_survivors: 24, accept_risk: 0.05, max_out: 1 << 33 }
    }
}

#[derive(Clone, Debug)]
pub struct Solution {
    pub patches: Vec<Patch>,
    pub weight: usize,
    pub end_byte: usize,
    pub crc: u32,
    pub out_len: u64,
}

pub enum Outcome {
    Clean { end_byte: usize, out_len: u64 },
    Fixed { sol: Solution, trials: f64 },
    Ambiguous { sols: Vec<Solution> },
    Failed { reason: String, salvage: Vec<u8> },
}

pub struct Member<'a> {
    pub data: &'a [u8],
    pub expect: &'a dyn Expect,
    pub cfg: Cfg,
    pub trials: std::sync::Mutex<f64>,
    pub label: String,
}

pub fn weight(ps: &[Patch]) -> usize {
    ps.iter().map(|p| p.xor.count_ones() as usize).sum()
}

fn len_ok(m: &Member, want: u64, got: u64) -> bool {
    if m.expect.len_mod32() {
        (got & 0xffff_ffff) == want
    } else {
        got == want
    }
}

impl<'a> Member<'a> {
    pub fn new(data: &'a [u8], expect: &'a dyn Expect, cfg: Cfg, label: &str) -> Self {
        Member { data, expect, cfg, trials: std::sync::Mutex::new(0.0), label: label.to_string() }
    }

    pub fn verify(&self, patches: &[Patch]) -> Option<Solution> {
        let d = decode(self.data, 0, patches, &DecodeOpts { record: false, max_out: self.cfg.max_out });
        if d.err.is_some() {
            return None;
        }
        let end = ((d.end_bit + 7) / 8) as usize;
        let c = crc::crc32(&d.out);
        let (ec, el) = self.expect.expect(end, patches)?;
        if c == ec && len_ok(self, el, d.out.len() as u64) {
            Some(Solution { patches: patches.to_vec(), weight: weight(patches), end_byte: end, crc: c, out_len: d.out.len() as u64 })
        } else {
            None
        }
    }

    pub fn solve(&self) -> Outcome {
        let d = decode(self.data, 0, &[], &DecodeOpts { record: true, max_out: self.cfg.max_out });
        if d.err.is_none() {
            let end = ((d.end_bit + 7) / 8) as usize;
            if let Some((ec, el)) = self.expect.expect(end, &[]) {
                if crc::crc32(&d.out) == ec && len_ok(self, el, d.out.len() as u64) {
                    return Outcome::Clean { end_byte: end, out_len: d.out.len() as u64 };
                }
            }
        }
        let salvage_len = self.first_bad_prefix(&d);
        let mut sols = self.search(&[], d, self.cfg.max_flips, 0);
        sols.sort_by(|a, b| a.weight.cmp(&b.weight).then(a.patches.len().cmp(&b.patches.len())));
        sols.dedup_by(|a, b| a.patches == b.patches);
        if sols.is_empty() {
            let d0 = decode(self.data, 0, &[], &DecodeOpts { record: false, max_out: self.cfg.max_out });
            let mut salvage = d0.out;
            salvage.truncate(salvage_len);
            return Outcome::Failed { reason: "no fix within the error model verifies".into(), salvage };
        }
        let w0 = sols[0].weight;
        let best: Vec<Solution> = sols.iter().filter(|s| s.weight == w0).cloned().collect();
        if best.len() > 1 {
            return Outcome::Ambiguous { sols: best };
        }
        Outcome::Fixed { sol: best[0].clone(), trials: *self.trials.lock().unwrap() }
    }

    fn first_bad_prefix(&self, d: &Decoded) -> usize {
        match d.err {
            Some(_) => {
                let mut good = 0usize;
                for b in &d.blocks {
                    if b.end != u64::MAX {
                        good = b.out_end as usize;
                    }
                }
                good.saturating_sub(32768).max(0)
            }
            None => 0,
        }
    }

    fn search(&self, basep: &[Patch], d: Decoded, budget: usize, depth: usize) -> Vec<Solution> {
        if budget == 0 || depth > 6 {
            return Vec::new();
        }
        match d.err {
            Some(e) => self.hard(basep, d, e, budget, depth),
            None => {
                let end = ((d.end_bit + 7) / 8) as usize;
                if let Some((ec, el)) = self.expect.expect(end, basep) {
                    if crc::crc32(&d.out) == ec && len_ok(self, el, d.out.len() as u64) {
                        return vec![Solution { patches: basep.to_vec(), weight: weight(basep), end_byte: end, crc: ec, out_len: d.out.len() as u64 }];
                    }
                }
                self.silent(basep, d, budget)
            }
        }
    }

    fn hard(&self, basep: &[Patch], d: Decoded, e: DecodeErr, budget: usize, depth: usize) -> Vec<Solution> {
        let f = e.bit;
        let nb = d.blocks.len();
        let lo_block = nb.saturating_sub(2);
        let mut lo = if nb > 0 { d.blocks[lo_block].start } else { 0 };
        if f > (4 << 20) && lo < f - (4 << 20) {
            lo = f - (4 << 20);
        }
        let hi = (f + 48).min(self.data.len() as u64 * 8);
        let pats = scan::patterns(self.cfg.window_burst.min(budget as u32).max(1));
        let total = (hi - lo) * pats.len() as u64;
        ui::say(&format!("  {}decoder stopped at byte {} ({:?}); searching {} bits before it", self.label, f / 8, e.kind, ui::human(hi - lo)));
        let _live = ui::live("hard-error search", total);
        let ctx = HCtx { data: self.data, dec: &d, fail_bit: f, fail_kind: e.kind, max_past: 1 << 16 };
        let mut survivors: Vec<(u64, Vec<Patch>)> = Vec::new();
        let mut full: Vec<Vec<Patch>> = Vec::new();
        let toks = &d.toks;
        let tested = &ui::ui().tested;
        let threads = self.cfg.threads.max(1);
        let span = hi - lo;
        let results = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|sc| {
            for ti in 0..threads {
                let ctx = &ctx;
                let pats = &pats;
                let results = &results;
                let d = &d;
                sc.spawn(move || {
                    let mut scratch = Vec::new();
                    let mut local: Vec<(HOut, Vec<Patch>)> = Vec::new();
                    let s0 = lo + span * ti as u64 / threads as u64;
                    let s1 = lo + span * (ti as u64 + 1) / threads as u64;
                    for p in s0..s1 {
                        for &pat in pats.iter() {
                            let mut ps = scan::patches_from_bits(p, pat);
                            for q in basep {
                                ps.push(*q);
                            }
                            let ps = merge_patches(&ps);
                            tested.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let bi = d.blocks.partition_point(|b| b.start <= p);
                            let r = if bi == 0 {
                                HOut::NeedFull
                            } else {
                                let blk = &d.blocks[bi - 1];
                                if p < blk.data_start || blk.btype == 0 || (blk.end != u64::MAX && p >= blk.eob) {
                                    let hist = &d.out[..blk.out_start as usize];
                                    match scan::decode_block_at(self.data, &ps, blk.start, hist, 1 << 24) {
                                        Some((_, end, _, _)) if end > f || blk.end == u64::MAX || end != blk.end => HOut::NeedFull,
                                        Some(_) => HOut::Reject,
                                        None => {
                                            if p >= blk.end && blk.end != u64::MAX {
                                                match scan::decode_block_at(self.data, &ps, blk.end, &d.out[..blk.out_end as usize], 1 << 24) {
                                                    Some(_) => HOut::NeedFull,
                                                    None => HOut::Reject,
                                                }
                                            } else {
                                                HOut::Reject
                                            }
                                        }
                                    }
                                } else {
                                    let ts = blk.tok_start as usize;
                                    let te = blk.tok_end as usize;
                                    let k = toks.bit[ts..te].partition_point(|&b| (b as u64) <= p);
                                    let (sp, a, ft) = if k == 0 { (blk.data_start, blk.out_start as usize, ts) } else { (toks.bit[ts + k - 1] as u64, toks.out[ts + k - 1] as usize, ts + k) };
                                    ctx.probe(bi - 1, sp, a, ft, &ps, &mut scratch)
                                }
                            };
                            if r != HOut::Reject {
                                local.push((r, ps));
                            }
                        }
                    }
                    results.lock().unwrap().extend(local);
                });
            }
        });
        for (r, ps) in results.into_inner().unwrap() {
            match r {
                HOut::Survive(p) => survivors.push((p, ps)),
                HOut::NeedFull => full.push(ps),
                HOut::Reject => {}
            }
        }
        drop(_live);
        survivors.sort_by(|a, b| b.0.cmp(&a.0).then(weight(&a.1).cmp(&weight(&b.1))));
        let mut cands: Vec<Vec<Patch>> = Vec::new();
        for (_, ps) in survivors.iter() {
            cands.push(ps.clone());
        }
        cands.extend(full);
        cands.sort_by_key(|c| weight(c));
        let mut seen = std::collections::HashSet::new();
        cands.retain(|c| seen.insert(c.clone()));
        cands.truncate(self.cfg.max_survivors * 4);
        ui::say(&format!("  {}{} candidates get past the failure point", self.label, cands.len()));
        let mut sols = Vec::new();
        let base_w = weight(basep);
        for ps in cands.iter().take(self.cfg.max_survivors) {
            let used = weight(ps) - base_w;
            if used > budget {
                continue;
            }
            let d2 = decode(self.data, 0, ps, &DecodeOpts { record: true, max_out: self.cfg.max_out });
            if let Some(e2) = d2.err {
                if e2.bit <= f {
                    continue;
                }
            }
            let s = self.search(ps, d2, budget - used, depth + 1);
            sols.extend(s);
            if sols.iter().any(|s| s.weight <= base_w + used) && sols.len() > 1 {
                break;
            }
        }
        sols
    }

    fn silent(&self, basep: &[Patch], d: Decoded, budget: usize) -> Vec<Solution> {
        let end = ((d.end_bit + 7) / 8) as usize;
        let (ec, el) = match self.expect.expect(end, basep) {
            Some(x) => x,
            None => return Vec::new(),
        };
        let n = d.out.len() as u64;
        let ccrc = crc::crc32(&d.out);
        let mut sols = Vec::new();
        let base_w = weight(basep);
        if self.expect.trailer() {
            let dl = (el.wrapping_sub(n) & 0xffff_ffff) as u32;
            let cd = ccrc ^ ec;
            if (cd.count_ones() as usize) + (dl.count_ones() as usize).min(64) <= budget && dl == 0 && cd != 0 {
                let mut ps = basep.to_vec();
                for i in 0..32 {
                    if cd & (1 << i) != 0 {
                        ps.push(Patch { byte: end + i / 8, xor: 1 << (i % 8) });
                    }
                }
                let ps = merge_patches(&ps);
                if let Some(s) = self.verify(&ps) {
                    sols.push(s);
                }
            }
            let ld = ((n & 0xffff_ffff) as u32) ^ (el as u32);
            if cd == 0 && ld != 0 && (ld.count_ones() as usize) <= budget {
                let mut ps = basep.to_vec();
                for i in 0..32 {
                    if ld & (1 << i) != 0 {
                        ps.push(Patch { byte: end + 4 + i / 8, xor: 1 << (i % 8) });
                    }
                }
                let ps = merge_patches(&ps);
                if let Some(s) = self.verify(&ps) {
                    sols.push(s);
                }
            }
            if !sols.is_empty() {
                return sols;
            }
        }
        let delta: i64 = if self.expect.len_mod32() { (el as u32).wrapping_sub(n as u32) as i32 as i64 } else { el as i64 - n as i64 };
        ui::debug("base start");
        let mut base = Base::new(d);
        ui::debug("base done");
        let mut targets = Targets::default();
        let fdata = base.fraw;
        let tgt = |c: u32, nlen: i64| -> u32 { crc::raw_from_crc(c, nlen.max(0) as u64) ^ fdata };
        if delta.abs() < (1 << 24) {
            targets.add(delta, tgt(ec, n as i64 + delta), 0, u64::MAX, 0);
        }
        let mut variants: Vec<Vec<Patch>> = vec![Vec::new()];
        if self.expect.trailer() && budget >= 2 {
            for i in 0..32u32 {
                let id = variants.len() as u32;
                variants.push(vec![Patch { byte: end + (i / 8) as usize, xor: 1 << (i % 8) }]);
                if delta.abs() < (1 << 24) {
                    targets.add(delta, tgt(ec ^ (1 << i), n as i64 + delta), 0, u64::MAX, id);
                }
            }
        }
        if targets.is_empty() {
            return sols;
        }
        if delta != 0 {
            base.build_x(delta);
            ui::debug("x built");
        }
        let cfg = ScanCfg { threads: self.cfg.threads, burst: self.cfg.burst, byteswap: true, max_syms: 4096, lo_bit: 0, hi_bit: u64::MAX };
        let total = scan::count_candidates(&base, &cfg);
        ui::say(&format!("  {}stream decodes but CRC/length mismatch (length off by {}); scanning {} single-error candidates", self.label, delta, ui::human(total)));
        let live = ui::live("CRC algebra scan", total);
        let sc = Scanner { base: &base, data: self.data, cfg, targets: &targets, keep: None };
        ui::debug("scan start");
        let found = sc.run();
        ui::debug(&format!("scan done, {} hits", found.len()));
        drop(live);
        let t = total as f64 * (targets.len() as f64) / 4294967296.0 * 0.5;
        *self.trials.lock().unwrap() += t;
        let mut checked = 0;
        for (c, ids) in found.iter() {
            for &id in ids {
                checked += 1;
                if checked > 256 {
                    break;
                }
                let mut ps = basep.to_vec();
                ps.extend(c.patches.iter().cloned());
                ps.extend(variants[id as usize].iter().cloned());
                let ps = merge_patches(&ps);
                if weight(&ps) - base_w > budget {
                    continue;
                }
                if let Some(s) = self.verify(&ps) {
                    sols.push(s);
                }
            }
        }
        let _ = Cand::clone;
        if !sols.is_empty() {
            ui::say(&format!("  {}{} verified fix(es) found", self.label, sols.len()));
        }
        sols
    }
}
