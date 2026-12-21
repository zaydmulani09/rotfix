#[derive(Clone, Debug)]
pub struct GzHeader {
    pub start: usize,
    pub flags: u8,
    pub len: usize,
    pub name_range: Option<(usize, usize)>,
    pub hcrc_at: Option<usize>,
}

pub fn parse_header(data: &[u8], off: usize) -> Option<GzHeader> {
    if off + 10 > data.len() {
        return None;
    }
    if data[off] != 0x1f || data[off + 1] != 0x8b || data[off + 2] != 8 {
        return None;
    }
    let flags = data[off + 3];
    if flags & 0xe0 != 0 {
        return None;
    }
    let mut p = off + 10;
    if flags & 4 != 0 {
        if p + 2 > data.len() {
            return None;
        }
        let xlen = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
        p += 2 + xlen;
        if p > data.len() {
            return None;
        }
    }
    let mut name_range = None;
    if flags & 8 != 0 {
        let s = p;
        while p < data.len() && data[p] != 0 {
            p += 1;
        }
        if p >= data.len() {
            return None;
        }
        name_range = Some((s, p));
        p += 1;
    }
    if flags & 16 != 0 {
        while p < data.len() && data[p] != 0 {
            p += 1;
        }
        if p >= data.len() {
            return None;
        }
        p += 1;
    }
    let mut hcrc_at = None;
    if flags & 2 != 0 {
        if p + 2 > data.len() {
            return None;
        }
        hcrc_at = Some(p);
        p += 2;
    }
    Some(GzHeader { start: off, flags, len: p - off, name_range, hcrc_at })
}

use crate::deflate::{Cfg, GzExpect, Member, Outcome};
use crate::inflate::{apply_patches, merge_patches, Patch};
use crate::report::{FileReport, Fix, Status};
use crate::ui;

fn first_block_ok(t: &[u8], off: usize) -> bool {
    match parse_header(t, off) {
        Some(h) => crate::scan::decode_block_at(&t[off + h.len..], &[], 0, &[], 1 << 22).is_some(),
        None => false,
    }
}

fn header_variants(buf: &[u8], off: usize) -> (Vec<Patch>, Vec<Vec<Patch>>) {
    let magic = [0x1fu8, 0x8b, 0x08];
    let mut base: Vec<Patch> = Vec::new();
    for i in 0..3 {
        if off + i < buf.len() && buf[off + i] != magic[i] && (buf[off + i] ^ magic[i]).count_ones() <= 2 {
            base.push(Patch { byte: off + i, xor: buf[off + i] ^ magic[i] });
        }
    }
    if off + 3 < buf.len() && buf[off + 3] & 0xe0 != 0 && (buf[off + 3] & 0xe0).count_ones() <= 2 {
        base.push(Patch { byte: off + 3, xor: buf[off + 3] & 0xe0 });
    }
    let mut t = buf[off..(off + 4096).min(buf.len())].to_vec();
    let rel: Vec<Patch> = base.iter().map(|p| Patch { byte: p.byte - off, xor: p.xor }).collect();
    apply_patches(&mut t, &rel);
    let mut vars: Vec<Vec<Patch>> = Vec::new();
    for b in 0..5 {
        let mut v = base.clone();
        v.push(Patch { byte: off + 3, xor: 1 << b });
        vars.push(merge_patches(&v));
    }
    let hl = parse_header(&t, 0).map(|h| h.len).unwrap_or(10).min(t.len());
    let mut scan_to = hl.max(10);
    if t[3] & 0x18 == 0 {
        let mut q = 10;
        while q < t.len().min(1024) && t[q] != 0 {
            q += 1;
        }
        scan_to = scan_to.max((q + 1).min(t.len()));
    }
    for i in 4..scan_to.min(1024) {
        for b in 0..8 {
            let mut v = base.clone();
            v.push(Patch { byte: off + i, xor: 1 << b });
            vars.push(merge_patches(&v));
        }
    }
    let vars = vars
        .into_iter()
        .filter(|v| {
            let mut x = buf[off..(off + (1 << 20)).min(buf.len())].to_vec();
            let r: Vec<Patch> = v.iter().map(|p| Patch { byte: p.byte - off, xor: p.xor }).collect();
            apply_patches(&mut x, &r);
            first_block_ok(&x, 0)
        })
        .collect();
    (base, vars)
}

pub fn repair(data: &[u8], cfg: &Cfg) -> FileReport {
    let mut buf = data.to_vec();
    let mut rep = FileReport::new("gzip");
    rep.salvage_raw = true;
    let mut off = 0usize;
    let mut member = 0usize;
    let mut salvage: Vec<u8> = Vec::new();
    while off < buf.len() {
        if member > 0 && buf[off..].iter().all(|&b| b == 0) {
            rep.notes.push(format!("{} bytes of zero padding after the last member", buf.len() - off));
            break;
        }
        member += 1;
        let label = if member > 1 || off > 0 { format!("member {}: ", member) } else { String::new() };
        let (hbase, hvars) = header_variants(&buf, off);
        let mut tries: Vec<(Vec<Patch>, usize)> = vec![(hbase.clone(), cfg.max_flips)];
        for v in hvars {
            if v != hbase {
                tries.push((v, cfg.max_flips.saturating_sub(1)));
            }
        }
        let mut chosen: Option<(Vec<Patch>, Outcome, usize)> = None;
        let mut first_out: Option<Outcome> = None;
        for (ti, (hp, budget)) in tries.iter().enumerate() {
            if ti > 0 && ti > 48 {
                break;
            }
            let mut t = buf.clone();
            apply_patches(&mut t, hp);
            let h = match parse_header(&t, off) {
                Some(h) => h,
                None => continue,
            };
            if ti > 0 {
                ui::say(&format!("  {}trying a repaired gzip header", label));
            }
            let body = t[off + h.len..].to_vec();
            let ex = GzExpect { data: &body };
            let m = Member::new(&body, &ex, Cfg { max_flips: *budget, ..cfg.clone() }, &label);
            let o = m.solve();
            match o {
                Outcome::Clean { .. } | Outcome::Fixed { .. } => {
                    chosen = Some((hp.clone(), o, h.len));
                    break;
                }
                _ => {
                    let base_ok = ti == 0 && first_block_ok(&t, off);
                    let failed = matches!(o, Outcome::Failed { .. });
                    if first_out.is_none() {
                        first_out = Some(o);
                    }
                    if ti == 0 && (base_ok || !failed) {
                        break;
                    }
                }
            }
        }
        let (hp, outcome, hlen) = match chosen {
            Some(x) => x,
            None => {
                let o = first_out.unwrap_or(Outcome::Failed { reason: "gzip header damaged".into(), salvage: Vec::new() });
                (Vec::new(), o, 0)
            }
        };
        for p in &hp {
            rep.fixes.push(Fix { byte: p.byte, xor: p.xor, what: format!("{}gzip header", label) });
        }
        apply_patches(&mut buf, &hp);
        let h = GzHeader { start: off, flags: 0, len: hlen, name_range: None, hcrc_at: None };
        let bstart = off + h.len;
        match outcome {
            Outcome::Clean { end_byte, out_len } => {
                let d = crate::inflate::decode(&buf[bstart..], 0, &[], &crate::inflate::DecodeOpts { record: false, max_out: cfg.max_out });
                salvage.extend_from_slice(&d.out);
                let _ = out_len;
                off = bstart + end_byte + 8;
            }
            Outcome::Fixed { sol, trials } => {
                for p in &sol.patches {
                    let what = if p.byte >= sol.end_byte && p.byte < sol.end_byte + 4 {
                        format!("{}stored CRC32 field", label)
                    } else if p.byte >= sol.end_byte + 4 && p.byte < sol.end_byte + 8 {
                        format!("{}stored ISIZE field", label)
                    } else {
                        format!("{}deflate data", label)
                    };
                    rep.fixes.push(Fix { byte: bstart + p.byte, xor: p.xor, what });
                }
                rep.risk += trials;
                let mut ps = sol.patches.clone();
                for p in ps.iter_mut() {
                    p.byte += bstart;
                }
                apply_patches(&mut buf, &ps);
                let d = crate::inflate::decode(&buf[bstart..], 0, &[], &crate::inflate::DecodeOpts { record: false, max_out: cfg.max_out });
                salvage.extend_from_slice(&d.out);
                off = bstart + sol.end_byte + 8;
            }
            Outcome::Ambiguous { sols } => {
                rep.status = Status::Ambiguous;
                if sols.len() == 1 {
                    rep.notes.push(format!("{}one fix passes every check, but the search was large enough that a chance match cannot be ruled out; refusing to guess", label));
                } else {
                    rep.notes.push(format!("{}{} different fixes all pass the CRC and length checks; refusing to guess", label, sols.len()));
                }
                for (i, s) in sols.iter().take(8).enumerate() {
                    let locs: Vec<String> = s.patches.iter().map(|p| format!("byte {} xor {:#04x}", bstart + p.byte, p.xor)).collect();
                    rep.notes.push(format!("  option {}: {}", i + 1, locs.join(", ")));
                }
                rep.salvage = Some(salvage);
                return rep;
            }
            Outcome::Failed { reason, salvage: s } => {
                rep.status = Status::Failed;
                rep.notes.push(format!("{}{}", label, reason));
                salvage.extend_from_slice(&s);
                rep.salvage = Some(salvage);
                return rep;
            }
        }
        ui::say(&format!("  {}member ok", label));
    }
    if rep.status != Status::Failed {
        rep.status = if rep.fixes.is_empty() { Status::Clean } else { Status::Repaired };
        rep.repaired = Some(buf);
    } else {
        rep.salvage = Some(salvage);
    }
    rep
}
