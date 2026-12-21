use crate::crc;
use crate::crcsolve::{self, Sol};
use crate::deflate::Cfg;
use crate::inflate::{apply_patches, decode, merge_patches, DecodeOpts, Patch};
use crate::report::{FileReport, Fix, Status};
use crate::ui;

pub const SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

#[derive(Clone, Debug)]
pub struct Chunk {
    pub off: usize,
    pub len: usize,
    pub typ: [u8; 4],
}

impl Chunk {
    pub fn data_off(&self) -> usize {
        self.off + 8
    }
    pub fn crc_off(&self) -> usize {
        self.off + 8 + self.len
    }
    pub fn end(&self) -> usize {
        self.off + 12 + self.len
    }
}

fn type_ok(t: &[u8]) -> bool {
    t.len() == 4 && t.iter().all(|c| c.is_ascii_alphabetic())
}

fn crc_ok(buf: &[u8], c: &Chunk) -> bool {
    if c.end() > buf.len() {
        return false;
    }
    let stored = u32::from_be_bytes(buf[c.crc_off()..c.crc_off() + 4].try_into().unwrap());
    crc::crc32(&buf[c.off + 4..c.crc_off()]) == stored
}

fn read_chunk(buf: &[u8], off: usize) -> Option<Chunk> {
    if off + 12 > buf.len() {
        return None;
    }
    let len = u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
    let mut typ = [0u8; 4];
    typ.copy_from_slice(&buf[off + 4..off + 8]);
    Some(Chunk { off, len, typ })
}

fn fix_length(buf: &[u8], off: usize) -> Option<(usize, Vec<Patch>)> {
    let cur = u32::from_be_bytes(buf[off..off + 4].try_into().ok()?);
    let mut found = Vec::new();
    for i in 0..32u32 {
        for j in i..32u32 {
            let cand = if i == j { cur ^ (1 << i) } else { cur ^ (1 << i) ^ (1 << j) };
            let len = cand as usize;
            let c = Chunk { off, len, typ: [0; 4] };
            if c.end() > buf.len() {
                continue;
            }
            if !crc_ok(buf, &c) {
                continue;
            }
            let next_ok = c.end() == buf.len() || (c.end() + 8 <= buf.len() && type_ok(&buf[c.end() + 4..c.end() + 8]));
            if next_ok {
                let x = (cur ^ cand).to_be_bytes();
                let ps: Vec<Patch> = (0..4).filter(|&k| x[k] != 0).map(|k| Patch { byte: off + k, xor: x[k] }).collect();
                found.push((len, ps));
            }
        }
    }
    if found.len() == 1 {
        found.pop()
    } else {
        None
    }
}

pub struct Ihdr {
    pub w: u32,
    pub h: u32,
    pub depth: u8,
    pub color: u8,
    pub interlace: u8,
}

pub fn ihdr(d: &[u8]) -> Option<Ihdr> {
    if d.len() < 13 {
        return None;
    }
    Some(Ihdr { w: u32::from_be_bytes(d[0..4].try_into().unwrap()), h: u32::from_be_bytes(d[4..8].try_into().unwrap()), depth: d[8], color: d[9], interlace: d[12] })
}

pub fn channels(color: u8) -> u32 {
    match color {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => 0,
    }
}

pub fn raw_size(h: &Ihdr) -> Option<u64> {
    let bpp_bits = channels(h.color) as u64 * h.depth as u64;
    if bpp_bits == 0 {
        return None;
    }
    let row = |w: u64| -> u64 { if w == 0 { 0 } else { 1 + (w * bpp_bits + 7) / 8 } };
    if h.interlace == 0 {
        Some(h.h as u64 * row(h.w as u64))
    } else {
        let passes = [(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)];
        let mut t = 0u64;
        for (x0, y0, dx, dy) in passes {
            let pw = if h.w as u64 > x0 { (h.w as u64 - x0 + dx - 1) / dx } else { 0 };
            let ph = if h.h as u64 > y0 { (h.h as u64 - y0 + dy - 1) / dy } else { 0 };
            if pw > 0 {
                t += ph * row(pw);
            }
        }
        Some(t)
    }
}

pub fn adler32(d: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for ch in d.chunks(5552) {
        for &x in ch {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

pub fn zlib_ok(z: &[u8], expect_len: Option<u64>) -> Option<Vec<u8>> {
    if z.len() < 6 {
        return None;
    }
    if ((z[0] as u16) << 8 | z[1] as u16) % 31 != 0 || z[0] & 0x0f != 8 || z[1] & 0x20 != 0 {
        return None;
    }
    let d = decode(&z[2..], 0, &[], &DecodeOpts { record: false, max_out: 1 << 33 });
    if d.err.is_some() {
        return None;
    }
    let end = 2 + ((d.end_bit + 7) / 8) as usize;
    if end + 4 > z.len() {
        return None;
    }
    let ad = u32::from_be_bytes(z[end..end + 4].try_into().unwrap());
    if ad != adler32(&d.out) {
        return None;
    }
    if let Some(l) = expect_len {
        if d.out.len() as u64 != l {
            return None;
        }
    }
    Some(d.out)
}

fn idat_stream(buf: &[u8], chunks: &[Chunk]) -> Vec<u8> {
    let mut z = Vec::new();
    for c in chunks {
        if &c.typ == b"IDAT" {
            z.extend_from_slice(&buf[c.data_off()..c.crc_off()]);
        }
    }
    z
}

fn filters_ok(raw: &[u8], h: &Ihdr) -> bool {
    if h.interlace != 0 {
        return true;
    }
    let bpp_bits = channels(h.color) as u64 * h.depth as u64;
    let row = (1 + (h.w as u64 * bpp_bits + 7) / 8) as usize;
    raw.chunks(row).all(|r| r[0] <= 4)
}

pub fn file_ok(buf: &[u8]) -> bool {
    let (chunks, ok) = walk(buf);
    if !ok || chunks.iter().any(|c| !crc_ok(buf, c)) {
        return false;
    }
    let hd = match chunks.first().filter(|c| &c.typ == b"IHDR").and_then(|c| ihdr(&buf[c.data_off()..c.crc_off()])) {
        Some(h) => h,
        None => return false,
    };
    let z = idat_stream(buf, &chunks);
    match zlib_ok(&z, raw_size(&hd)) {
        Some(raw) => filters_ok(&raw, &hd),
        None => false,
    }
}

pub fn walk(buf: &[u8]) -> (Vec<Chunk>, bool) {
    let mut v = Vec::new();
    let mut off = 8;
    while off + 12 <= buf.len() {
        let c = match read_chunk(buf, off) {
            Some(c) => c,
            None => return (v, false),
        };
        if c.end() > buf.len() {
            return (v, false);
        }
        off = c.end();
        let end = &c.typ == b"IEND";
        v.push(c);
        if end {
            return (v, true);
        }
    }
    (v, false)
}

pub fn repair(data: &[u8], cfg: &Cfg) -> FileReport {
    let mut buf = data.to_vec();
    let mut rep = FileReport::new("png");
    rep.salvage_ext = "salvage".into();
    for i in 0..8 {
        if buf[i] != SIG[i] {
            rep.fixes.push(Fix { byte: i, xor: buf[i] ^ SIG[i], what: "PNG signature".into() });
            buf[i] = SIG[i];
        }
    }
    let mut chunks: Vec<Chunk> = Vec::new();
    let mut off = 8;
    while off + 12 <= buf.len() {
        let mut c = read_chunk(&buf, off).unwrap();
        let bad_shape = c.end() > buf.len() || !type_ok(&c.typ) || !(c.end() == buf.len() || (c.end() + 8 <= buf.len() && type_ok(&buf[c.end() + 4..c.end() + 8])));
        if bad_shape || !crc_ok(&buf, &c) {
            if let Some((len, ps)) = fix_length(&buf, off) {
                for p in &ps {
                    rep.fixes.push(Fix { byte: p.byte, xor: p.xor, what: format!("length field of chunk at byte {}", off) });
                }
                apply_patches(&mut buf, &ps);
                c = read_chunk(&buf, off).unwrap();
                let _ = len;
            }
        }
        if c.end() > buf.len() {
            rep.notes.push(format!("chunk at byte {} runs past the end of the file", off));
            break;
        }
        let end = &c.typ == b"IEND";
        off = c.end();
        chunks.push(c);
        if end {
            break;
        }
    }
    let mut todo: Vec<(usize, Vec<Sol>)> = Vec::new();
    for (ci, c) in chunks.iter().enumerate() {
        if crc_ok(&buf, c) {
            continue;
        }
        let stored = u32::from_be_bytes(buf[c.crc_off()..c.crc_off() + 4].try_into().unwrap());
        let s = crc::crc32(&buf[c.off + 4..c.crc_off()]) ^ stored;
        let m = c.len + 4;
        let mut sols: Vec<Sol> = Vec::new();
        if let Some(f) = crcsolve::crc_field_fix(c.crc_off(), s, cfg.max_flips.min(3) as u32) {
            sols.push(f);
        }
        let w = crcsolve::solve_window(c.off + 4, m, s, 12, cfg.max_flips as u32);
        sols.extend(w);
        if sols.len() <= 1 && cfg.max_flips >= 2 {
            sols.extend(crcsolve::solve_two(c.off + 4, m, s, 4096));
        }
        if &c.typ == b"IDAT" {
            for x in crcsolve::solve_window(c.off + 4, m, s, 16, 16) {
                if !sols.contains(&x) {
                    sols.push(x);
                }
            }
        }
        sols.sort_by_key(|x| crcsolve::weight(&x.patches));
        let tname = String::from_utf8_lossy(&c.typ).to_string();
        ui::say(&format!("  chunk {} {} at byte {}: CRC mismatch, {} candidate fix(es) from the CRC syndrome", ci, tname, c.off, sols.len()));
        todo.push((ci, sols));
    }
    if todo.is_empty() && !file_ok(&buf) {
        rep.notes.push("all chunk CRCs match but the image data does not decode".into());
        rep.status = Status::Failed;
        return rep;
    }
    let mut base_ps: Vec<Patch> = Vec::new();
    let mut idat_opts: Vec<Vec<Vec<Patch>>> = Vec::new();
    for (ci, sols) in &todo {
        let c = &chunks[*ci];
        let mut good: Vec<Vec<Patch>> = Vec::new();
        for s in sols {
            let mut t = buf.clone();
            apply_patches(&mut t, &s.patches);
            if !crc_ok(&t, c) {
                continue;
            }
            let ok = if &c.typ == b"IHDR" { ihdr(&t[c.data_off()..c.crc_off()]).map(|h| channels(h.color) > 0 && h.w > 0 && h.h > 0).unwrap_or(false) } else { true };
            if ok {
                good.push(s.patches.clone());
            }
        }
        if good.is_empty() {
            rep.notes.push(format!("no fix within {} flipped bits matches the CRC of chunk {}", cfg.max_flips, ci));
            rep.status = Status::Failed;
            rep.salvage = salvage(&buf, &chunks);
            return rep;
        }
        if &c.typ == b"IDAT" {
            idat_opts.push(good);
        } else {
            let w0 = crcsolve::weight(&good[0]);
            let n0 = good.iter().filter(|g| crcsolve::weight(g) == w0).count();
            if n0 > 1 {
                rep.status = Status::Ambiguous;
                rep.notes.push(format!("chunk {} has {} equally small fixes and no second check to pick one", ci, n0));
                return rep;
            }
            base_ps.extend(good[0].iter().cloned());
        }
    }
    let mut combos: Vec<Vec<Patch>> = vec![Vec::new()];
    for g in &idat_opts {
        let mut next = Vec::new();
        for c in &combos {
            for opt in g.iter().take(64) {
                let mut x = c.clone();
                x.extend(opt.iter().cloned());
                next.push(x);
            }
            if next.len() > 4096 {
                break;
            }
        }
        combos = next;
    }
    combos.sort_by_key(|p| crcsolve::weight(p));
    let mut ok_sols: Vec<Vec<Patch>> = Vec::new();
    let total = combos.len() as u64;
    let _live = ui::live("verifying image data", total);
    for c in combos {
        ui::ui().tested.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut ps = base_ps.clone();
        ps.extend(c);
        let ps = merge_patches(&ps);
        let mut t = buf.clone();
        apply_patches(&mut t, &ps);
        if file_ok(&t) {
            ok_sols.push(ps);
            if ok_sols.len() > 1 {
                let w0 = crcsolve::weight(&ok_sols[0]);
                let w1 = crcsolve::weight(&ok_sols[1]);
                if w0 == w1 {
                    break;
                }
            }
        }
    }
    drop(_live);
    ok_sols.sort_by_key(|p| crcsolve::weight(p));
    if ok_sols.is_empty() {
        rep.status = Status::Failed;
        rep.notes.push("no combination of chunk fixes gives image data that decodes with a matching Adler-32".into());
        rep.salvage = salvage(&buf, &chunks);
        return rep;
    }
    if ok_sols.len() > 1 && crcsolve::weight(&ok_sols[0]) == crcsolve::weight(&ok_sols[1]) {
        rep.status = Status::Ambiguous;
        rep.notes.push("more than one fix decodes cleanly".into());
        return rep;
    }
    for p in &ok_sols[0] {
        let what = chunks
            .iter()
            .find(|c| p.byte >= c.off && p.byte < c.end())
            .map(|c| {
                if p.byte >= c.crc_off() {
                    format!("{} chunk CRC field", String::from_utf8_lossy(&c.typ))
                } else {
                    format!("{} chunk data", String::from_utf8_lossy(&c.typ))
                }
            })
            .unwrap_or_else(|| "PNG".into());
        rep.fixes.push(Fix { byte: p.byte, xor: p.xor, what });
    }
    apply_patches(&mut buf, &ok_sols[0]);
    rep.status = if rep.fixes.is_empty() { Status::Clean } else { Status::Repaired };
    rep.repaired = Some(buf);
    rep
}

fn salvage(buf: &[u8], chunks: &[Chunk]) -> Option<Vec<u8>> {
    let hd = chunks.first().filter(|c| &c.typ == b"IHDR").and_then(|c| ihdr(&buf[c.data_off()..c.crc_off()]))?;
    if hd.interlace != 0 {
        return None;
    }
    let z = idat_stream(buf, chunks);
    if z.len() < 3 {
        return None;
    }
    let d = decode(&z[2..], 0, &[], &DecodeOpts { record: true, max_out: 1 << 33 });
    let mut good = d.out.len();
    if d.err.is_some() {
        for b in d.blocks.iter().rev() {
            if b.end != u64::MAX {
                good = b.out_end as usize;
                break;
            }
            good = 0;
        }
    }
    let bpp_bits = channels(hd.color) as u64 * hd.depth as u64;
    let row = (1 + (hd.w as u64 * bpp_bits + 7) / 8) as usize;
    let full = row * hd.h as usize;
    let mut raw = d.out;
    raw.truncate(good / row * row);
    let kept_rows = raw.len() / row;
    raw.resize(full, 0);
    for r in kept_rows..hd.h as usize {
        raw[r * row] = 0;
    }
    Some(encode_png(buf, chunks, &raw))
}

pub fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut z = vec![0x78u8, 0x01];
    let mut i = 0;
    loop {
        let n = (raw.len() - i).min(65535);
        let last = i + n >= raw.len();
        z.push(if last { 1 } else { 0 });
        z.extend_from_slice(&(n as u16).to_le_bytes());
        z.extend_from_slice(&(!(n as u16)).to_le_bytes());
        z.extend_from_slice(&raw[i..i + n]);
        i += n;
        if last {
            break;
        }
    }
    z.extend_from_slice(&adler32(raw).to_be_bytes());
    z
}

fn put_chunk(out: &mut Vec<u8>, typ: &[u8], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let s = out.len();
    out.extend_from_slice(typ);
    out.extend_from_slice(data);
    let c = crc::crc32(&out[s..]);
    out.extend_from_slice(&c.to_be_bytes());
}

fn encode_png(buf: &[u8], chunks: &[Chunk], raw: &[u8]) -> Vec<u8> {
    let mut out = SIG.to_vec();
    let mut wrote_idat = false;
    for c in chunks {
        if &c.typ == b"IDAT" {
            if !wrote_idat {
                put_chunk(&mut out, b"IDAT", &zlib_stored(raw));
                wrote_idat = true;
            }
        } else if &c.typ == b"IEND" {
        } else if crc_ok(buf, c) {
            out.extend_from_slice(&buf[c.off..c.end()]);
        }
    }
    put_chunk(&mut out, b"IEND", &[]);
    out
}
