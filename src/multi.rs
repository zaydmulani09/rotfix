use crate::crc;
use crate::inflate::BlockInfo;
use crate::scan::{Cand, FastBuild};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    Zlib,
    Gzip,
}

pub fn rule_ok(r: Rule, count: i64) -> bool {
    match r {
        Rule::Zlib => count == 16383,
        Rule::Gzip => count == 32767 || (count > 0 && count % 4096 == 0),
    }
}

fn eligible(b: &BlockInfo) -> bool {
    !b.last && b.btype != 0 && b.end != u64::MAX
}

pub fn fingerprint(blocks: &[BlockInfo]) -> Option<Rule> {
    let counts: Vec<i64> = blocks.iter().filter(|b| eligible(b)).map(|b| (b.tok_end - b.tok_start) as i64).collect();
    if counts.len() < 2 {
        return None;
    }
    for r in [Rule::Zlib, Rule::Gzip] {
        let ok = counts.iter().filter(|&&c| rule_ok(r, c)).count();
        let need = if counts.len() <= 3 { counts.len() - 1 } else { (counts.len() * 3 + 3) / 4 };
        if ok >= need.max(2) {
            return Some(r);
        }
    }
    None
}

pub fn flagged(blocks: &[BlockInfo], r: Rule) -> Vec<usize> {
    blocks
        .iter()
        .enumerate()
        .filter(|(_, b)| eligible(b) && !rule_ok(r, (b.tok_end - b.tok_start) as i64))
        .map(|(i, _)| i)
        .collect()
}

pub fn blocks_conform(blocks: &[BlockInfo], r: Rule) -> bool {
    blocks.iter().filter(|b| eligible(b)).all(|b| rule_ok(r, (b.tok_end - b.tok_start) as i64))
}

fn before(a: &Cand, b: &Cand) -> bool {
    a.resync <= b.tok && a.bit < b.bit
}

pub fn combos(c: &[Cand], delta: i64, t: u32, kmin: usize, kmax: usize, cap: usize) -> Vec<Vec<usize>> {
    let mut res: Vec<Vec<usize>> = Vec::new();
    let mut idx: HashMap<(i64, u32), Vec<usize>, FastBuild> = HashMap::default();
    for (i, x) in c.iter().enumerate() {
        idx.entry((x.delta, x.e)).or_default().push(i);
    }
    let m = c.len();
    if kmin <= 1 {
        if let Some(v) = idx.get(&(delta, t)) {
            for &i in v {
                res.push(vec![i]);
            }
        }
    }
    if kmax >= 2 && kmin <= 2 {
        for j in 0..m {
            let d1 = delta - c[j].delta;
            let e1 = crc::mul(t ^ c[j].e, crc::x8n(-c[j].delta));
            if let Some(v) = idx.get(&(d1, e1)) {
                for &i in v {
                    if before(&c[i], &c[j]) {
                        res.push(vec![i, j]);
                    }
                }
            }
            if res.len() > cap {
                return res;
            }
        }
    }
    if kmax >= 3 && kmin <= 3 && m <= 8000 {
        for j in 0..m {
            for k in 0..m {
                if !before(&c[j], &c[k]) {
                    continue;
                }
                let s = c[k].e ^ crc::mul(c[j].e, crc::x8n(c[k].delta));
                let sig = c[j].delta + c[k].delta;
                let e1 = crc::mul(t ^ s, crc::x8n(-sig));
                if let Some(v) = idx.get(&(delta - sig, e1)) {
                    for &i in v {
                        if before(&c[i], &c[j]) {
                            res.push(vec![i, j, k]);
                        }
                    }
                }
            }
            if res.len() > cap {
                return res;
            }
        }
    }
    if kmax >= 4 && kmin <= 4 && m <= 3000 {
        let mut left: HashMap<(i64, u32), Vec<(u32, u32)>, FastBuild> = HashMap::default();
        for i in 0..m {
            for j in 0..m {
                if before(&c[i], &c[j]) {
                    let a = crc::mul(c[i].e, crc::x8n(c[j].delta)) ^ c[j].e;
                    left.entry((c[i].delta + c[j].delta, a)).or_default().push((i as u32, j as u32));
                }
            }
        }
        for k in 0..m {
            for l in 0..m {
                if !before(&c[k], &c[l]) {
                    continue;
                }
                let b = crc::mul(c[k].e, crc::x8n(c[l].delta)) ^ c[l].e;
                let sig = c[k].delta + c[l].delta;
                let need = crc::mul(t ^ b, crc::x8n(-sig));
                if let Some(v) = left.get(&(delta - sig, need)) {
                    for &(i, j) in v {
                        if before(&c[j as usize], &c[k]) {
                            res.push(vec![i as usize, j as usize, k, l]);
                        }
                    }
                }
            }
            if res.len() > cap {
                return res;
            }
        }
    }
    res
}

pub fn compose(parts: &[(i64, u32)]) -> (i64, u32) {
    let mut acc = 0u32;
    let mut d = 0i64;
    for &(dl, e) in parts {
        acc = crc::mul(acc, crc::x8n(dl)) ^ e;
        d += dl;
    }
    (d, acc)
}
