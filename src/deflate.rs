use crate::base::Base;
use crate::crc;
use crate::hmode::{HCtx, HOut};
use crate::inflate::*;
use crate::multi;
use crate::scan::{self, Cand, ScanCfg, Scanner, Targets};
use crate::ui;

pub trait Expect: Sync {
    fn end_ok(&self, _end_byte: usize) -> bool {
        true
    }
    fn expect(&self, end_byte: usize, patches: &[Patch]) -> Option<(u32, u64)>;
    fn len_mod32(&self) -> bool;
    fn trailer(&self) -> bool;
}

pub struct GzExpect<'a> {
    pub data: &'a [u8],
}

impl<'a> Expect for GzExpect<'a> {
    fn end_ok(&self, end: usize) -> bool {
        let rest = end + 8;
        if rest > self.data.len() {
            return false;
        }
        if rest == self.data.len() {
            return true;
        }
        let t = &self.data[rest..];
        if t.iter().all(|&b| b == 0) {
            return true;
        }
        let m = [0x1fu8, 0x8b, 0x08];
        t.len() >= 3 && (0..3).map(|i| (t[i] ^ m[i]).count_ones()).sum::<u32>() <= 2
    }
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
    pub end: Option<usize>,
}

impl Expect for FixedExpect {
    fn end_ok(&self, end: usize) -> bool {
        self.end.map(|e| e == end).unwrap_or(true)
    }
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
    pub accept_risk_multi: f64,
    pub max_out: usize,
    pub max_window_bits: u64,
    pub deadline: Option<std::time::Instant>,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg { max_flips: 4, threads: 4, burst: 1, window_burst: 6, max_survivors: 24, accept_risk: 0.3, accept_risk_multi: 0.03, max_out: 1 << 33, max_window_bits: 1 << 20, deadline: None }
    }
}

#[derive(Clone, Debug)]
pub struct Solution {
    pub patches: Vec<Patch>,
    pub multi: bool,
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
    pub rule: std::sync::Mutex<Option<multi::Rule>>,
    pub recursions: std::sync::atomic::AtomicUsize,
    pub inv: std::sync::Mutex<bool>,
    pub closer: std::sync::Mutex<bool>,
}

fn depth_hint(basep: &[Patch]) -> usize {
    basep.len()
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
        Member { data, expect, cfg, trials: std::sync::Mutex::new(0.0), label: label.to_string(), rule: std::sync::Mutex::new(None), recursions: std::sync::atomic::AtomicUsize::new(0), inv: std::sync::Mutex::new(false), closer: std::sync::Mutex::new(false) }
    }

    pub fn verify(&self, patches: &[Patch]) -> Option<Solution> {
        let inv = *self.inv.lock().unwrap();
        let d = decode(self.data, 0, patches, &DecodeOpts { record: inv, max_out: self.cfg.max_out });
        if d.err.is_some() {
            return None;
        }
        let end = ((d.end_bit + 7) / 8) as usize;
        if !self.expect.end_ok(end) {
            return None;
        }
        for p in patches {
            for b in 0..8u64 {
                if p.xor & (1 << b) != 0 {
                    let bit = p.byte as u64 * 8 + b;
                    if bit >= d.end_bit && bit < end as u64 * 8 {
                        return None;
                    }
                }
            }
        }
        let c = crc::crc32(&d.out);
        let out_len = d.out.len() as u64;
        let (ec, el) = self.expect.expect(end, patches)?;
        if c == ec && len_ok(self, el, d.out.len() as u64) {
            if let Some(r) = *self.rule.lock().unwrap() {
                if !multi::blocks_conform(&d.blocks, r) {
                    ui::debug("verified by CRC but block symbol counts still off; rejecting");
                    return None;
                }
            }
            if inv {
                let (_, bad, _) = crate::localize::dec_stats(&d);
                if bad > 0 {
                    ui::debug(&format!("verified by CRC but {} matches break the encoder's rules; rejecting", bad));
                    return None;
                }
            } else {
                let d2 = decode(self.data, 0, patches, &DecodeOpts { record: true, max_out: self.cfg.max_out });
                let (copies, bad, _) = crate::localize::dec_stats(&d2);
                let rule = multi::fingerprint(&d2.blocks);
                if bad > 0 && copies > 200 && (rule.is_some() || bad * 200 <= copies) {
                    ui::debug(&format!("verified by CRC but the repaired stream looks like a known encoder and {} matches break its rules; rejecting", bad));
                    return None;
                }
            }
            if *self.closer.lock().unwrap() {
                let d3 = if inv { d } else { decode(self.data, 0, patches, &DecodeOpts { record: true, max_out: self.cfg.max_out }) };
                let cm = crate::localize::closer_matches(&d3, 4096);
                if cm > 0 {
                    ui::debug(&format!("verified by CRC but {} matches skip a closer copy the encoder would have used; rejecting", cm));
                    return None;
                }
            }
            Some(Solution { multi: false, patches: patches.to_vec(), weight: weight(patches), end_byte: end, crc: c, out_len: out_len })
        } else {
            None
        }
    }

    pub fn solve(&self) -> Outcome {
        let d = decode(self.data, 0, &[], &DecodeOpts { record: true, max_out: self.cfg.max_out });
        {
            let (copies, bad, _) = crate::localize::dec_stats(&d);
            let rule = multi::fingerprint(&d.blocks);
            let inv = copies > 200 && (rule.is_some() || bad * 200 <= copies);
            *self.inv.lock().unwrap() = inv;
            *self.rule.lock().unwrap() = rule;
            let cm = crate::localize::closer_matches(&d, 4096);
            *self.closer.lock().unwrap() = copies > 200 && cm * 1000 <= copies;
            ui::debug(&format!("closer-match violations {} -> enforce {}", cm, copies > 200 && cm * 1000 <= copies));
            ui::debug(&format!("copies {} encoder-rule violations {} -> enforce {}", copies, bad, inv));
        }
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
        let risk = *self.trials.lock().unwrap();
        let lim = if best[0].multi { self.cfg.accept_risk_multi } else { self.cfg.accept_risk };
        if risk > lim {
            ui::say(&format!("  {}a fix verifies, but about {:.2} chance-matches were expected in a search this size; not trusting it", self.label, risk));
            return Outcome::Ambiguous { sols: best };
        }
        Outcome::Fixed { sol: best[0].clone(), trials: risk }
    }

    fn first_bad_prefix(&self, d: &Decoded) -> usize {
        let mut lim = d.out.len();
        if d.err.is_some() {
            let mut good = 0usize;
            for b in &d.blocks {
                if b.end != u64::MAX {
                    good = b.out_start as usize;
                }
            }
            lim = lim.min(good.saturating_sub(32768));
        }
        if *self.inv.lock().unwrap() {
            let out = &d.out;
            let n = out.len();
            for i in 0..d.toks.len() {
                let x = d.toks.val[i];
                if tok_kind(x) != KIND_COPY {
                    continue;
                }
                let q = d.toks.out[i] as usize;
                let l = copy_len(x) as usize;
                let dd = copy_dist(x) as usize;
                if l < 258 && q + l < n && out[q + l] == out[q + l - dd] {
                    lim = lim.min(q.saturating_sub(65536));
                    break;
                }
            }
        }
        if let Some(r) = *self.rule.lock().unwrap() {
            for b in multi::flagged(&d.blocks, r) {
                lim = lim.min(d.blocks[b].out_start as usize);
            }
        }
        if crate::localize::looks_like_tar(&d.out[..lim.min(d.out.len())]) {
            let (_, members) = crate::localize::tar_issues(&d.out[..lim]);
            let mut cut = 0usize;
            for (s, e) in members {
                let end = s + (e - s + 511) / 512 * 512;
                if end <= lim {
                    cut = end;
                }
            }
            lim = cut;
        }
        lim
    }

    fn eff_err(&self, d: &Decoded) -> Option<DecodeErr> {
        if d.err.is_some() {
            return d.err;
        }
        if !self.expect.end_ok(((d.end_bit + 7) / 8) as usize) {
            return Some(DecodeErr { bit: d.end_bit, kind: ErrKind::Overrun });
        }
        None
    }

    pub fn out_of_time(&self) -> bool {
        ui::expired() || self.cfg.deadline.map(|d| std::time::Instant::now() > d).unwrap_or(false)
    }

    fn search(&self, basep: &[Patch], d: Decoded, budget: usize, depth: usize) -> Vec<Solution> {
        if budget == 0 || depth > 6 || self.out_of_time() {
            return Vec::new();
        }
        match self.eff_err(&d) {
            Some(e) => self.hard(basep, d, e, budget, depth),
            None => {
                let end = ((d.end_bit + 7) / 8) as usize;
                if let Some((ec, el)) = self.expect.expect(end, basep) {
                    if crc::crc32(&d.out) == ec && len_ok(self, el, d.out.len() as u64) {
                        return vec![Solution { multi: !basep.is_empty(), patches: basep.to_vec(), weight: weight(basep), end_byte: end, crc: ec, out_len: d.out.len() as u64 }];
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
                        if ui::expired() {
                            break;
                        }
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
                                if blk.end != u64::MAX && p >= blk.end {
                                    match scan::decode_block_at(self.data, &ps, blk.end, &d.out[..blk.out_end as usize], 1 << 24) {
                                        Some(_) => HOut::NeedFull,
                                        None => HOut::Reject,
                                    }
                                } else if blk.btype == 0 && p >= blk.data_start && (blk.end == u64::MAX || p < blk.end) {
                                    HOut::Reject
                                } else if p < blk.data_start || blk.btype == 0 || (blk.end != u64::MAX && p >= blk.eob) {
                                    let hist = &d.out[..blk.out_start as usize];
                                    match scan::decode_block_at(self.data, &ps, blk.start, hist, 1 << 24) {
                                        Some((_, end, last, _)) if end > f || blk.end == u64::MAX || end != blk.end || last != blk.last => HOut::NeedFull,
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
                            if let Ok(tb) = std::env::var("ROTFIX_TRACE_BIT") {
                                if tb.parse::<u64>().ok() == Some(p) && pat == 1 {
                                    eprintln!("trace bit {}: {:?}", p, r);
                                }
                            }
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
        let dist_to_f = |ps: &Vec<Patch>| -> u64 {
            let b = crate::inflate::patch_max_bit(ps);
            f.abs_diff(b)
        };
        let mut scored: Vec<(usize, u8, u64, Vec<Patch>)> = Vec::new();
        for (p, ps) in survivors.iter() {
            scored.push((weight(ps), 0, u64::MAX - p, ps.clone()));
        }
        for ps in full.into_iter() {
            let dd = dist_to_f(&ps);
            scored.push((weight(&ps), 1, dd, ps));
        }
        scored.sort();
        let mut cands: Vec<Vec<Patch>> = scored.into_iter().map(|x| x.3).collect();
        let mut seen = std::collections::HashSet::new();
        cands.retain(|c| seen.insert(c.clone()));
        let per = (self.data.len() as u64).max(1);
        let lim = ((400u64 << 20) / per).clamp(self.cfg.max_survivors as u64, 65536) as usize;
        let rlim = ((400u64 << 20) / per).clamp(self.cfg.max_survivors as u64, 256) as usize;
        cands.truncate(lim);
        ui::say(&format!("  {}{} candidates get past the failure point", self.label, cands.len()));
        let mut sols = Vec::new();
        let base_w = weight(basep);
        {
            let direct: Vec<Solution> = std::thread::scope(|sc| {
                let th = self.cfg.threads.max(1);
                let chunk = (cands.len() + th - 1) / th.max(1);
                if chunk == 0 {
                    return Vec::new();
                }
                let hs: Vec<_> = cands.chunks(chunk).map(|ch| sc.spawn(move || ch.iter().filter(|ps| weight(ps) - base_w <= budget).filter_map(|ps| self.verify(ps)).collect::<Vec<_>>())).collect();
                hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
            });
            *self.trials.lock().unwrap() += cands.len() as f64 / 4294967296.0;
            if !direct.is_empty() {
                return direct;
            }
        }
        cands.truncate(rlim);
        for ps in cands.iter() {
            if self.out_of_time() {
                break;
            }
            let used = weight(ps) - base_w;
            if used > budget {
                continue;
            }
            let d2 = decode(self.data, 0, ps, &DecodeOpts { record: true, max_out: self.cfg.max_out });
            if let Some(e2) = self.eff_err(&d2) {
                if e2.bit <= f {
                    continue;
                }
            }
            let s = self.search(ps, d2, budget - used, depth + 1);
            sols.extend(s);
            let wmin = sols.iter().map(|s| s.weight).min().unwrap_or(usize::MAX);
            if sols.iter().filter(|s| s.weight == wmin).count() > 1 && wmin <= base_w + used {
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
            if dl == 0 && cd != 0 && (cd.count_ones() as usize) <= budget.min(3) {
                let mut ps = basep.to_vec();
                for i in 0..32 {
                    if cd & (1 << i) != 0 {
                        ps.push(Patch { byte: end + i / 8, xor: 1 << (i % 8) });
                    }
                }
                if let Some(s) = self.verify(&merge_patches(&ps)) {
                    sols.push(s);
                }
            }
            let ld = ((n & 0xffff_ffff) as u32) ^ (el as u32);
            if cd == 0 && ld != 0 && (ld.count_ones() as usize) <= budget.min(3) {
                let mut ps = basep.to_vec();
                for i in 0..32 {
                    if ld & (1 << i) != 0 {
                        ps.push(Patch { byte: end + 4 + i / 8, xor: 1 << (i % 8) });
                    }
                }
                if let Some(s) = self.verify(&merge_patches(&ps)) {
                    sols.push(s);
                }
            }
            if !sols.is_empty() {
                return sols;
            }
        }
        let delta: i64 = if self.expect.len_mod32() { (el as u32).wrapping_sub(n as u32) as i32 as i64 } else { el as i64 - n as i64 };
        if delta.abs() >= (1 << 24) {
            return sols;
        }
        let rule = *self.rule.lock().unwrap();
        let flagged = rule.map(|r| multi::flagged(&d.blocks, r)).unwrap_or_default();
        let counts: Vec<i64> = d.blocks.iter().map(|b| (b.tok_end - b.tok_start) as i64).collect();
        let lastflags: Vec<bool> = d.blocks.iter().map(|b| b.last || b.btype == 0).collect();
        let pre = move |bi: usize, dtok: i64, _delta: i64| -> bool {
            match rule {
                Some(r) => lastflags[bi] || multi::rule_ok(r, counts[bi] + dtok),
                None => true,
            }
        };
        if let Some(r) = rule {
            ui::debug(&format!("encoder fingerprint {:?}, {} block(s) with a wrong symbol count", r, flagged.len()));
            if !flagged.is_empty() {
                ui::say(&format!("  {}{} deflate block(s) have the wrong symbol count for this encoder; errors are inside them", self.label, flagged.len()));
            }
        }
        let mut base = Base::new(d);
        let fdata = base.fraw;
        let tgt = |c: u32, nlen: i64| -> u32 { crc::raw_from_crc(c, nlen.max(0) as u64) ^ fdata };
        let t_main = tgt(ec, n as i64 + delta);
        if delta != 0 {
            base.build_x(delta);
        }
        let mut variants: Vec<Vec<Patch>> = vec![Vec::new()];
        if flagged.len() <= 1 && base.n > (4 << 20) {
            let mut ws: Vec<(u64, u64)> = crate::localize::windows(&base, self.cfg.max_window_bits).iter().map(|w| (w.lo, w.hi)).collect();
            for &b in &flagged {
                ws.push((base.dec.blocks[b].start, base.dec.blocks[b].end));
            }
            ws.sort();
            if !ws.is_empty() {
                let mut targets = Targets::default();
                targets.add(delta, t_main, 0, u64::MAX, 0);
                let mut total = 0u64;
                for &(lo, hi) in &ws {
                    total += scan::count_candidates(&base, &ScanCfg { threads: 1, burst: 1, byteswap: true, max_syms: 4096, lo_bit: lo, hi_bit: hi, defer: false, min_burst: 1 });
                }
                ui::say(&format!("  {}checking {} suspect region(s) first ({} candidates)", self.label, ws.len(), ui::human(total)));
                let live = ui::live("suspect regions", total);
                ui::ui().compared.store(0, std::sync::atomic::Ordering::Relaxed);
                let mut found = Vec::new();
                for &(lo, hi) in &ws {
                    let cfg = ScanCfg { threads: self.cfg.threads, burst: 1, byteswap: true, max_syms: 4096, lo_bit: lo, hi_bit: hi, defer: false, min_burst: 1 };
                    let sc = Scanner { base: &base, data: self.data, cfg, targets: &targets, keep: None, pre: Some(&pre) };
                    found.extend(sc.run());
                }
                drop(live);
                *self.trials.lock().unwrap() += ui::ui().compared.load(std::sync::atomic::Ordering::Relaxed) as f64 / 4294967296.0;
                for (c, _) in found.iter().take(16) {
                    let mut ps = basep.to_vec();
                    ps.extend(c.patches.iter().cloned());
                    if let Some(s) = self.verify(&merge_patches(&ps)) {
                        sols.push(s);
                    }
                }
                if !sols.is_empty() {
                    return sols;
                }
            }
        }
        if flagged.len() <= 1 {
            let mut targets = Targets::default();
            targets.add(delta, t_main, 0, u64::MAX, 0);
            if self.expect.trailer() && budget >= 2 && basep.is_empty() {
                for i in 0..32u32 {
                    let id = variants.len() as u32;
                    variants.push(vec![Patch { byte: end + (i / 8) as usize, xor: 1 << (i % 8) }]);
                    targets.add(delta, tgt(ec ^ (1 << i), n as i64 + delta), 0, u64::MAX, id);
                }
            }
            let (lo, hi) = if flagged.len() == 1 { (base.dec.blocks[flagged[0]].start, base.dec.blocks[flagged[0]].end) } else { (0, u64::MAX) };
            let cfg = ScanCfg { threads: self.cfg.threads, burst: self.cfg.burst, byteswap: true, max_syms: 4096, lo_bit: lo, hi_bit: hi, defer: false, min_burst: 1 };
            let total = scan::count_candidates(&base, &cfg);
            let frac = if delta == 0 { 0.5 } else { 0.01 };
            let est = total as f64 * frac * targets.len() as f64 / 4294967296.0;
            let limit = if basep.is_empty() { self.cfg.accept_risk } else { self.cfg.accept_risk_multi };
            if *self.trials.lock().unwrap() + est > limit {
                ui::say(&format!("  {}skipping the whole-file scan: {} candidates would leave too much room for a chance match", self.label, ui::human(total)));
                return sols;
            }
            ui::say(&format!("  {}stream decodes but CRC/length mismatch (length off by {}); scanning {} single-error candidates", self.label, delta, ui::human(total)));
            let live = ui::live("CRC algebra scan", total);
            let sc = Scanner { base: &base, data: self.data, cfg, targets: &targets, keep: None, pre: Some(&pre) };
            ui::ui().compared.store(0, std::sync::atomic::Ordering::Relaxed);
            let found = sc.run();
            drop(live);
            let cmp = ui::ui().compared.load(std::sync::atomic::Ordering::Relaxed) as f64;
            *self.trials.lock().unwrap() += cmp * targets.len() as f64 / 4294967296.0;
            ui::debug(&format!("single scan: {} hits, {} comparisons, risk so far {:.5}", found.len(), cmp, *self.trials.lock().unwrap()));
            let mut checked = 0;
            for (c, ids) in found.iter() {
                for &id in ids {
                    checked += 1;
                    if checked > 64 {
                        break;
                    }
                    let mut ps = basep.to_vec();
                    ps.extend(c.patches.iter().cloned());
                    ps.extend(variants[id as usize].iter().cloned());
                    let ps = merge_patches(&ps);
                    if let Some(s) = self.verify(&ps) {
                        sols.push(s);
                    }
                }
            }
            if !sols.is_empty() {
                return sols;
            }
        }
        if budget < 2 {
            return sols;
        }
        if flagged.len() <= 1 && basep.is_empty() && self.cfg.burst < 8 {
            let (lo, hi) = if flagged.len() == 1 { (base.dec.blocks[flagged[0]].start, base.dec.blocks[flagged[0]].end) } else { (0, u64::MAX) };
            let cfg = ScanCfg { threads: self.cfg.threads, burst: 8, byteswap: false, max_syms: 4096, lo_bit: lo, hi_bit: hi, defer: false, min_burst: 2 };
            let total = scan::count_candidates(&base, &cfg);
            if total <= 300_000_000 {
                let mut targets = Targets::default();
                targets.add(delta, t_main, 0, u64::MAX, 0);
                ui::say(&format!("  {}no single-bit fix; scanning {} burst candidates (2 to 8 bits)", self.label, ui::human(total)));
                let live = ui::live("burst scan", total);
                let sc = Scanner { base: &base, data: self.data, cfg, targets: &targets, keep: None, pre: Some(&pre) };
                ui::ui().compared.store(0, std::sync::atomic::Ordering::Relaxed);
                let found = sc.run();
                drop(live);
                let cmp = ui::ui().compared.load(std::sync::atomic::Ordering::Relaxed) as f64;
                *self.trials.lock().unwrap() += cmp / 4294967296.0;
                for (c, _) in found.iter().take(64) {
                    let mut ps = basep.to_vec();
                    ps.extend(c.patches.iter().cloned());
                    let ps = merge_patches(&ps);
                    if let Some(s) = self.verify(&ps) {
                        sols.push(s);
                    }
                }
                if !sols.is_empty() {
                    return sols;
                }
            }
        }
        let nm_first = |tok_lo: usize| -> Option<usize> {
            let toks = &base.dec.toks;
            let out = &base.dec.out;
            let n = out.len();
            for i in tok_lo..toks.len().min(tok_lo + 65536) {
                let x = toks.val[i];
                if tok_kind(x) != KIND_COPY {
                    continue;
                }
                let q = toks.out[i] as usize;
                let l = copy_len(x) as usize;
                let d = copy_dist(x) as usize;
                if (l < 258 && q + l < n && out[q + l] == out[q + l - d]) || d > 32506 || (base.far3 && l == 3 && d > 4096) {
                    return Some(i);
                }
            }
            None
        };
        let inv = *self.inv.lock().unwrap();
        let mut wins: Vec<crate::localize::Window> = flagged
            .iter()
            .map(|&b| {
                let blk = &base.dec.blocks[b];
                let check = if inv { nm_first(blk.tok_start as usize).map(crate::localize::Check::Maximal).unwrap_or(crate::localize::Check::None) } else { crate::localize::Check::None };
                crate::localize::Window { lo: blk.start, hi: blk.end, need_delta: None, why: "symbol count", check }
            })
            .collect();
        let lw = crate::localize::windows(&base, self.cfg.max_window_bits);
        for w in &lw {
            ui::debug(&format!("window {}..{} {:?} {}", w.lo, w.hi, w.need_delta, w.why));
        }
        wins.extend(lw);
        wins.sort_by_key(|w| (w.lo, w.hi));
        wins.dedup_by(|a, b| a.lo == b.lo && a.hi == b.hi && a.check == b.check);
        let merged = wins;
        if merged.is_empty() {
            ui::say(&format!("  {}no single-error fix, and nothing points at where further errors are", self.label));
            return sols;
        }
        let keep_all = |_c: &Cand| true;
        let mut wc: Vec<Cand> = Vec::new();
        let mut strong: Vec<(u32, Cand)> = Vec::new();
        let wburst = self.cfg.window_burst.min(budget as u32).max(1);
        let wburst_big = wburst.min(2);
        let mut total = 0u64;
        for w in &merged {
            let wb = if w.hi - w.lo > 4096 { wburst_big } else { wburst };
            let cfg = ScanCfg { threads: self.cfg.threads, burst: wb, byteswap: true, max_syms: 4096, lo_bit: w.lo, hi_bit: w.hi, defer: false, min_burst: 1 };
            total += scan::count_candidates(&base, &cfg);
        }
        ui::say(&format!("  {}{} suspect region(s); collecting {} local candidates", self.label, merged.len(), ui::human(total)));
        let live = ui::live("window scan", total);
        let empty = Targets::default();
        for w in &merged {
            let wb = if w.hi - w.lo > 4096 { wburst_big } else { wburst };
            let cfg = ScanCfg { threads: self.cfg.threads, burst: wb, byteswap: true, max_syms: 4096, lo_bit: w.lo, hi_bit: w.hi, defer: true, min_burst: 1 };
            let nd = w.need_delta;
            let wpre = |bi: usize, dtok: i64, dl: i64| -> bool { pre(bi, dtok, dl) && nd.map(|x| x == dl).unwrap_or(true) };
            let sc = Scanner { base: &base, data: self.data, cfg, targets: &empty, keep: Some(&keep_all), pre: Some(&wpre) };
            let got: Vec<Cand> = sc.run().into_iter().map(|x| x.0).collect();
            if w.check != crate::localize::Check::None {
                let th = self.cfg.threads.max(1);
                let chunk = (got.len() + th - 1) / th.max(1);
                let mut ok: Vec<(u32, &Cand)> = Vec::new();
                if chunk > 0 {
                    let parts: Vec<Vec<(u32, &Cand)>> = std::thread::scope(|sc| {
                        let hs: Vec<_> = got
                            .chunks(chunk)
                            .map(|ch| {
                                let base = &base;
                                let data = self.data;
                                let chk = w.check;
                                sc.spawn(move || ch.iter().filter_map(|c| if ui::expired() { None } else { crate::localize::passes(chk, base, data, c).map(|s| (s, c)) }).collect::<Vec<_>>())
                            })
                            .collect();
                        hs.into_iter().map(|h| h.join().unwrap()).collect()
                    });
                    for p in parts {
                        ok.extend(p);
                    }
                }
                ok.sort_by_key(|(sc, c)| (*sc, weight(&c.patches)));
                let best = ok.first().map(|x| x.0).unwrap_or(0);
                ui::debug(&format!("window {}..{}: {} candidates, {} pass the local check, best score {}", w.lo, w.hi, got.len(), ok.len(), best));
                let nbest = ok.iter().filter(|x| x.0 == best).count();
                if nbest <= 64 {
                    for (sc, c) in ok.into_iter() {
                        if sc == best {
                            strong.push((sc, c.clone()));
                        }
                    }
                }
            }
            wc.extend(got);
        }
        drop(live);
        wc.sort_by(|a, b| (a.bit, &a.patches).cmp(&(b.bit, &b.patches)));
        wc.dedup_by(|a, b| a.bit == b.bit && a.patches == b.patches);
        if wc.len() > 150_000 {
            ui::debug("too many window candidates for pairing; keeping only the strong ones");
            let keep: std::collections::HashSet<(u64, Vec<Patch>)> = strong.iter().map(|(_, c)| (c.bit, c.patches.clone())).collect();
            wc.retain(|c| keep.contains(&(c.bit, c.patches.clone())));
        }
        ui::debug(&format!("computing CRC effects for {} window candidates", wc.len()));
        scan::fill_effects(&base, self.data, &mut wc, self.cfg.threads);
        for (_, c) in strong.iter_mut() {
            if let Ok(k) = wc.binary_search_by(|x| (x.bit, &x.patches).cmp(&(c.bit, &c.patches))) {
                if wc[k].patches == c.patches {
                    c.e = wc[k].e;
                }
            }
        }
        ui::debug("effects done");
        let maxw = budget;
        ui::debug(&format!("window candidates: {}", wc.len()));
        let need_blocks: Vec<(u64, u64)> = flagged.iter().map(|&b| (base.dec.blocks[b].start, base.dec.blocks[b].end)).collect();
        let covers = |set: &[usize]| -> bool { need_blocks.iter().all(|&(lo, hi)| set.iter().any(|&i| wc[i].bit >= lo && wc[i].bit < hi)) };
        let mut crisk = 0.0f64;
        let combos = multi::combos(&wc, delta, t_main, 1, maxw.min(4), 4096, &mut crisk);
        *self.trials.lock().unwrap() += crisk;
        ui::debug(&format!("window combos: {}, risk {:.5}", combos.len(), crisk));
        let mut tried = 0;
        for set in combos.iter() {
            if !covers(set) {
                continue;
            }
            let mut ps = basep.to_vec();
            for &i in set {
                ps.extend(wc[i].patches.iter().cloned());
            }
            let ps = merge_patches(&ps);
            if weight(&ps) - base_w > budget {
                continue;
            }
            tried += 1;
            if tried > 64 {
                break;
            }
            if let Some(mut s) = self.verify(&ps) {
                s.multi = true;
                sols.push(s);
                if sols.len() >= 4 {
                    break;
                }
            }
        }
        if !sols.is_empty() {
            return sols;
        }
        let mut targets = Targets::default();
        let mut plan: Vec<usize> = Vec::new();
        if wc.len() <= 20000 {
            for (i, c) in wc.iter().enumerate() {
                let w = weight(&c.patches);
                if w >= budget {
                    continue;
                }
                let dg = delta - c.delta;
                let id = plan.len() as u32;
                plan.push(i);
                let e_after = t_main ^ crc::mul(c.e, crc::x8n(dg));
                let last_bit = crate::inflate::patch_max_bit(&c.patches) + 1;
                targets.add(dg, e_after, last_bit + 1, u64::MAX, id);
                let e_before = crc::mul(t_main ^ c.e, crc::x8n(-c.delta));
                targets.add(dg, e_before, 0, c.bit, id);
            }
        }
        let est = targets.len() as f64 * scan::count_candidates(&base, &ScanCfg { threads: 1, burst: 1, byteswap: false, max_syms: 4096, lo_bit: 0, hi_bit: u64::MAX, defer: false, min_burst: 1 }) as f64 * 0.5 / 4294967296.0;
        ui::debug(&format!("pair scan would add risk {:.4}", est));
        if !targets.is_empty() && need_blocks.len() <= 1 && est + *self.trials.lock().unwrap() <= self.cfg.accept_risk_multi {
        let cfg = ScanCfg { threads: self.cfg.threads, burst: 1, byteswap: false, max_syms: 4096, lo_bit: 0, hi_bit: u64::MAX, defer: false, min_burst: 1 };
        let total = scan::count_candidates(&base, &cfg);
        ui::say(&format!("  {}trying {} local candidates against one more error anywhere ({} positions)", self.label, plan.len(), ui::human(total)));
        let live = ui::live("pair scan", total);
        let sc = Scanner { base: &base, data: self.data, cfg, targets: &targets, keep: None, pre: Some(&pre) };
        let found = sc.run();
        drop(live);
        *self.trials.lock().unwrap() += total as f64 * targets.len() as f64 / 4294967296.0 * 0.5;
        let mut tried = 0;
        for (g, ids) in found.iter() {
            for &id in ids {
                let c = &wc[plan[id as usize]];
                let mut ps = basep.to_vec();
                ps.extend(c.patches.iter().cloned());
                ps.extend(g.patches.iter().cloned());
                let ps = merge_patches(&ps);
                if weight(&ps) - base_w > budget {
                    continue;
                }
                let set = [plan[id as usize]];
                let _ = covers(&set);
                tried += 1;
                if tried > 64 {
                    break;
                }
                if let Some(mut s) = self.verify(&ps) {
                    s.multi = true;
                    sols.push(s);
                }
            }
        }
        }
        if !sols.is_empty() {
            return sols;
        }
        strong.sort_by(|x, y| (x.1.bit, &x.1.patches).cmp(&(y.1.bit, &y.1.patches)));
        strong.dedup_by(|x, y| x.1.bit == y.1.bit && x.1.patches == y.1.patches);
        strong.sort_by_key(|(sc, c)| (*sc, weight(&c.patches), c.bit));
        strong.truncate(24);
        if *self.inv.lock().unwrap() && !strong.is_empty() {
            let th = self.cfg.threads.max(1);
            let ranked: Vec<(u32, Cand)> = std::thread::scope(|sc| {
                let chunk = (strong.len() + th - 1) / th;
                let hs: Vec<_> = strong
                    .chunks(chunk)
                    .map(|ch| {
                        sc.spawn(move || {
                            ch.iter()
                                .map(|(_, c)| {
                                    let mut ps = basep.to_vec();
                                    ps.extend(c.patches.iter().cloned());
                                    let ps = merge_patches(&ps);
                                    let d2 = decode(self.data, 0, &ps, &DecodeOpts { record: true, max_out: self.cfg.max_out });
                                    let bad = if d2.err.is_some() { u32::MAX } else { crate::localize::dec_stats(&d2).1 as u32 };
                                    (bad, c.clone())
                                })
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
            });
            strong = ranked;
            strong.sort_by_key(|(sc, c)| (*sc, weight(&c.patches), c.bit));
        }
        let nstrong = strong.len();
        ui::debug(&format!("{} strong candidates", nstrong));
        for (sc, c) in strong.iter().take(16) {
            ui::debug(&format!("  strong score {} bit {} delta {} dtok {} patches {:?}", sc, c.bit, c.delta, c.dtok, c.patches));
        }
        for (_, c) in strong.into_iter().take(if depth_hint(basep) == 0 { 12 } else { 3 }) {
            let w = weight(&c.patches);
            if w >= budget {
                continue;
            }
            if self.out_of_time() || self.recursions.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 40 {
                break;
            }
            let mut ps = basep.to_vec();
            ps.extend(c.patches.iter().cloned());
            let ps = merge_patches(&ps);
            ui::say(&format!("  {}local check passes for a fix near byte {}; re-analysing with it applied", self.label, c.bit / 8));
            let d2 = decode(self.data, 0, &ps, &DecodeOpts { record: true, max_out: self.cfg.max_out });
            if d2.err.is_some() {
                continue;
            }
            let s2 = self.search(&ps, d2, budget - w, 1);
            sols.extend(s2.into_iter().map(|mut x| {
                x.multi = true;
                x
            }));
            if !sols.is_empty() {
                return sols;
            }
        }
        let _ = nstrong;
        sols
    }
}
