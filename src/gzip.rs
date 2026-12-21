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
use crate::inflate::{apply_patches, Patch};
use crate::report::{FileReport, Fix, Status};
use crate::ui;

fn header_candidates(buf: &[u8], off: usize) -> Vec<Vec<Patch>> {
    let mut out = Vec::new();
    let span = (buf.len() - off).min(512);
    let mut tmp = buf[off..off + span.min(buf.len() - off)].to_vec();
    let test = |t: &[u8]| -> bool {
        match parse_header(t, 0) {
            Some(h) => {
                let body = &t[h.len..];
                crate::scan::decode_block_at(body, &[], 0, &[], 1 << 20).is_some()
                    || (t.len() < 512 && body.len() > 2)
            }
            None => false,
        }
    };
    let magic = [0x1fu8, 0x8b, 0x08];
    let mut base: Vec<Patch> = Vec::new();
    for i in 0..3 {
        if tmp.len() > i && tmp[i] != magic[i] && (tmp[i] ^ magic[i]).count_ones() <= 2 {
            base.push(Patch { byte: off + i, xor: tmp[i] ^ magic[i] });
            tmp[i] = magic[i];
        }
    }
    if tmp.len() > 3 && tmp[3] & 0xe0 != 0 {
        let x = tmp[3] & 0xe0;
        if x.count_ones() <= 2 {
            base.push(Patch { byte: off + 3, xor: x });
            tmp[3] ^= x;
        }
    }
    if !base.is_empty() && test(&tmp) {
        out.push(base.clone());
        return out;
    }
    let lim = tmp.len().min(300);
    for i in 0..lim {
        for b in 0..8 {
            tmp[i] ^= 1 << b;
            if test(&tmp) {
                let mut ps = base.clone();
                ps.push(Patch { byte: off + i, xor: 1 << b });
                out.push(crate::inflate::merge_patches(&ps));
            }
            tmp[i] ^= 1 << b;
        }
    }
    out
}

pub fn repair(data: &[u8], cfg: &Cfg) -> FileReport {
    let mut buf = data.to_vec();
    let mut rep = FileReport::new("gzip");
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
        let mut hdr = parse_header(&buf, off);
        let mut quick_fail = false;
        if let Some(h) = &hdr {
            let body = &buf[off + h.len..];
            if crate::scan::decode_block_at(body, &[], 0, &[], 1 << 20).is_none() {
                let d = crate::inflate::decode(body, 0, &[], &crate::inflate::DecodeOpts { record: false, max_out: 1 << 16 });
                if let Some(e) = d.err {
                    if e.bit < 64 {
                        quick_fail = true;
                    }
                }
            }
        }
        if hdr.is_none() || quick_fail {
            let cands = header_candidates(&buf, off);
            if cands.is_empty() {
                if hdr.is_none() {
                    rep.status = Status::Failed;
                    rep.notes.push(format!("{}gzip header at byte {} is damaged beyond the header search", label, off));
                    break;
                }
            } else {
                let mut picked = None;
                for ps in &cands {
                    let mut t = buf.clone();
                    apply_patches(&mut t, ps);
                    if let Some(h) = parse_header(&t, off) {
                        let body = &t[off + h.len..];
                        let ex = GzExpect { data: body };
                        let m = Member::new(body, &ex, Cfg { max_flips: 0, ..cfg.clone() }, &label);
                        if m.verify(&[]).is_some() {
                            picked = Some(ps.clone());
                            break;
                        }
                    }
                }
                let ps = picked.unwrap_or_else(|| cands[0].clone());
                for p in &ps {
                    rep.fixes.push(Fix { byte: p.byte, xor: p.xor, what: format!("{}gzip header", label) });
                }
                apply_patches(&mut buf, &ps);
                hdr = parse_header(&buf, off);
            }
        }
        let h = match hdr {
            Some(h) => h,
            None => {
                rep.status = Status::Failed;
                break;
            }
        };
        let bstart = off + h.len;
        let body = buf[bstart..].to_vec();
        let ex = GzExpect { data: &body };
        let m = Member::new(&body, &ex, cfg.clone(), &label);
        match m.solve() {
            Outcome::Clean { end_byte, out_len } => {
                let d = crate::inflate::decode(&body, 0, &[], &crate::inflate::DecodeOpts { record: false, max_out: cfg.max_out });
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
