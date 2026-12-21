use crate::crc;
use crate::crcsolve;
use crate::deflate::Cfg;
use crate::inflate::{apply_patches, Patch};
use crate::lzma::{self, LzErr, Src};
use crate::report::{FileReport, Fix, Status};
use crate::ui;
use std::sync::OnceLock;

const MAGIC: [u8; 6] = [0xfd, b'7', b'z', b'X', b'Z', 0];
const POLY64: u64 = 0xc96c_5795_d787_0f42;

fn t64() -> &'static [u64; 256] {
    static T: OnceLock<[u64; 256]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u64; 256];
        for i in 0..256u64 {
            let mut c = i;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ POLY64 } else { c >> 1 };
            }
            t[i as usize] = c;
        }
        t
    })
}

pub fn crc64(d: &[u8]) -> u64 {
    let t = t64();
    let mut c = !0u64;
    for &b in d {
        c = t[((c ^ b as u64) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
        0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = data.to_vec();
    let bl = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bl.to_be_bytes());
    for blk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(blk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let mj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(mj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    let mut o = [0u8; 32];
    for i in 0..8 {
        o[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    o
}

fn check_len(t: u8) -> Option<usize> {
    match t {
        0 => Some(0),
        1 => Some(4),
        4 => Some(8),
        10 => Some(32),
        _ => None,
    }
}

fn check_value(t: u8, d: &[u8]) -> Vec<u8> {
    match t {
        1 => crc::crc32(d).to_le_bytes().to_vec(),
        4 => crc64(d).to_le_bytes().to_vec(),
        10 => sha256(d).to_vec(),
        _ => Vec::new(),
    }
}

fn varint(b: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        if *p >= b.len() {
            return None;
        }
        let x = b[*p];
        *p += 1;
        v |= ((x & 0x7f) as u64) << (7 * i);
        if x & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

struct BlockHdr {
    size: usize,
    csize: Option<u64>,
    usize: Option<u64>,
    dict: usize,
}

fn parse_block_header(b: &[u8], o: usize) -> Option<BlockHdr> {
    let size = (b[o] as usize + 1) * 4;
    if o + size > b.len() || b[o] == 0 {
        return None;
    }
    let h = &b[o..o + size];
    let stored = u32::from_le_bytes(h[size - 4..].try_into().unwrap());
    if crc::crc32(&h[..size - 4]) != stored {
        return None;
    }
    let flags = h[1];
    if flags & 0x3c != 0 {
        return None;
    }
    let nf = (flags & 3) as usize + 1;
    let mut p = 2;
    let csize = if flags & 0x40 != 0 { Some(varint(h, &mut p)?) } else { None };
    let usz = if flags & 0x80 != 0 { Some(varint(h, &mut p)?) } else { None };
    let mut dict = 0;
    for i in 0..nf {
        let id = varint(h, &mut p)?;
        let ps = varint(h, &mut p)? as usize;
        if p + ps > size - 4 {
            return None;
        }
        if i + 1 == nf {
            if id != 0x21 || ps != 1 {
                return None;
            }
            dict = lzma::dict_size_from(h[p])?;
        } else {
            return None;
        }
        p += ps;
    }
    if h[p..size - 4].iter().any(|&x| x != 0) {
        return None;
    }
    Some(BlockHdr { size, csize, usize: usz, dict })
}

struct Ctx {
    buf: Vec<u8>,
    fixes: Vec<Fix>,
    notes: Vec<String>,
}

impl Ctx {
    fn patch(&mut self, ps: &[Patch], what: &str) {
        for p in ps {
            self.fixes.push(Fix { byte: p.byte, xor: p.xor, what: what.into() });
        }
        apply_patches(&mut self.buf, ps);
    }
}

fn fix_crc_region(cx: &mut Ctx, start: usize, len: usize, crc_at: usize, max_flips: u32, ok: &dyn Fn(&[u8]) -> bool, what: &str) -> bool {
    let stored = u32::from_le_bytes(cx.buf[crc_at..crc_at + 4].try_into().unwrap());
    let s = crc::crc32(&cx.buf[start..start + len]) ^ stored;
    if s == 0 {
        return true;
    }
    let mut sols = crcsolve::solve_window(start, len, s, 12, max_flips);
    let sw = s.swap_bytes();
    let _ = sw;
    if s.count_ones() <= max_flips.min(3) {
        let x = s.to_le_bytes();
        let ps: Vec<Patch> = (0..4).filter(|&k| x[k] != 0).map(|k| Patch { byte: crc_at + k, xor: x[k] }).collect();
        sols.push(crcsolve::Sol { patches: ps });
    }
    if sols.is_empty() && max_flips >= 2 {
        sols = crcsolve::solve_two(start, len, s, 64);
    }
    let good: Vec<crcsolve::Sol> = sols
        .into_iter()
        .filter(|sol| {
            let mut t = cx.buf.clone();
            apply_patches(&mut t, &sol.patches);
            ok(&t)
        })
        .collect();
    if good.is_empty() {
        return false;
    }
    let w0 = good.iter().map(|g| crcsolve::weight(&g.patches)).min().unwrap();
    let best: Vec<&crcsolve::Sol> = good.iter().filter(|g| crcsolve::weight(&g.patches) == w0).collect();
    if best.len() > 1 {
        cx.notes.push(format!("{}: {} equally small fixes match its CRC", what, best.len()));
        return false;
    }
    let ps = best[0].patches.clone();
    cx.patch(&ps, what);
    true
}

pub fn repair(data: &[u8], cfg: &Cfg) -> FileReport {
    let mut rep = FileReport::new("xz");
    rep.salvage_raw = true;
    let mut cx = Ctx { buf: data.to_vec(), fixes: Vec::new(), notes: Vec::new() };
    if cx.buf.len() < 32 {
        rep.status = Status::Failed;
        return rep;
    }
    for i in 0..6 {
        if cx.buf[i] != MAGIC[i] {
            let x = cx.buf[i] ^ MAGIC[i];
            cx.patch(&[Patch { byte: i, xor: x }], "stream header magic");
        }
    }
    let n = cx.buf.len();
    let foot = n - 12;
    for (i, &m) in [b'Y', b'Z'].iter().enumerate() {
        if cx.buf[foot + 10 + i] != m {
            let x = cx.buf[foot + 10 + i] ^ m;
            cx.patch(&[Patch { byte: foot + 10 + i, xor: x }], "stream footer magic");
        }
    }
    let flags_ok = |t: &[u8]| -> bool { t[6] == 0 && check_len(t[7]).is_some() };
    if !fix_crc_region(&mut cx, 6, 2, 8, cfg.max_flips as u32, &flags_ok, "stream header flags") {
        let hf = [cx.buf[foot + 8], cx.buf[foot + 9]];
        let st = u32::from_le_bytes(cx.buf[foot..foot + 4].try_into().unwrap());
        if crc::crc32(&cx.buf[foot + 4..foot + 10]) == st && hf[0] == 0 && check_len(hf[1]).is_some() {
            let ps: Vec<Patch> = (0..2).filter(|&k| cx.buf[6 + k] != hf[k]).map(|k| Patch { byte: 6 + k, xor: cx.buf[6 + k] ^ hf[k] }).collect();
            cx.patch(&ps, "stream header flags (copied from the footer)");
            let c = crc::crc32(&cx.buf[6..8]).to_le_bytes();
            let ps: Vec<Patch> = (0..4).filter(|&k| cx.buf[8 + k] != c[k]).map(|k| Patch { byte: 8 + k, xor: cx.buf[8 + k] ^ c[k] }).collect();
            cx.patch(&ps, "stream header CRC");
        } else {
            rep.status = Status::Failed;
            rep.notes.push("stream header flags damaged and the footer copy is damaged too".into());
            rep.fixes = cx.fixes;
            return rep;
        }
    }
    let check = cx.buf[7];
    let clen = check_len(check).unwrap_or(0);
    let hdr_flags = [cx.buf[6], cx.buf[7]];
    let foot_ok = |t: &[u8]| -> bool { t[foot + 8] == hdr_flags[0] && t[foot + 9] == hdr_flags[1] };
    if !fix_crc_region(&mut cx, foot + 4, 6, foot, cfg.max_flips as u32, &foot_ok, "stream footer") {
        cx.notes.push("stream footer CRC could not be repaired".into());
    }
    let mut p = 12usize;
    let mut records: Vec<(u64, u64)> = Vec::new();
    let mut salvage: Vec<u8> = Vec::new();
    let mut failed = false;
    loop {
        if p >= n {
            failed = true;
            break;
        }
        if cx.buf[p] == 0 {
            break;
        }
        let hsize = (cx.buf[p] as usize + 1) * 4;
        if p + hsize > n {
            failed = true;
            cx.notes.push(format!("block header at byte {} runs past the end", p));
            break;
        }
        if parse_block_header(&cx.buf, p).is_none() {
            let bp = p;
            let ok = move |t: &[u8]| -> bool { parse_block_header(t, bp).is_some() };
            if !fix_crc_region(&mut cx, p, hsize - 4, p + hsize - 4, cfg.max_flips as u32, &ok, &format!("block header at byte {}", p)) {
                cx.notes.push(format!("block header at byte {} could not be repaired or uses an unsupported filter", p));
                failed = true;
                break;
            }
        }
        let bh = parse_block_header(&cx.buf, p).unwrap();
        let ds = p + bh.size;
        let res = repair_block(&mut cx, ds, &bh, check, clen, cfg);
        match res {
            Some((comp_len, ulen, out)) => {
                let unpadded = bh.size + comp_len + clen;
                records.push((unpadded as u64, ulen as u64));
                salvage.extend_from_slice(&out);
                let mut q = ds + comp_len;
                while q % 4 != 0 {
                    q += 1;
                }
                p = q + clen;
            }
            None => {
                failed = true;
                break;
            }
        }
    }
    if !failed {
        let ip = p;
        let mut q = ip + 1;
        let cnt = varint(&cx.buf, &mut q);
        let index_ok = |t: &[u8]| -> bool {
            let mut q = ip + 1;
            if varint(t, &mut q) != Some(records.len() as u64) {
                return false;
            }
            for r in &records {
                if varint(t, &mut q) != Some(r.0) || varint(t, &mut q) != Some(r.1) {
                    return false;
                }
            }
            true
        };
        let _ = cnt;
        let mut q2 = ip + 1;
        let _ = varint(&cx.buf, &mut q2);
        for _ in 0..records.len() {
            let _ = varint(&cx.buf, &mut q2);
            let _ = varint(&cx.buf, &mut q2);
        }
        while q2 % 4 != 0 {
            q2 += 1;
        }
        if q2 + 4 <= foot {
            if !fix_crc_region(&mut cx, ip, q2 - ip, q2, cfg.max_flips as u32, &index_ok, "index") {
                if !index_ok(&cx.buf) {
                    cx.notes.push("index does not match the blocks and its CRC could not be repaired".into());
                    failed = true;
                }
            }
            let back = ((q2 + 4 - ip) / 4 - 1) as u32;
            let cur = u32::from_le_bytes(cx.buf[foot + 4..foot + 8].try_into().unwrap());
            if cur != back {
                cx.notes.push("footer backward size disagrees with the index size".into());
            }
        }
    }
    rep.fixes = cx.fixes;
    rep.notes.extend(cx.notes);
    if failed {
        rep.status = Status::Failed;
        rep.salvage = Some(salvage);
        rep.salvage_ext = "salvage".into();
        return rep;
    }
    rep.status = if rep.fixes.is_empty() { Status::Clean } else { Status::Repaired };
    rep.repaired = Some(cx.buf);
    rep
}

fn verify_block(buf: &[u8], ds: usize, bh: &BlockHdr, check: u8, clen: usize, patches: &[Patch]) -> Option<(usize, usize, Vec<u8>)> {
    let src = Src { data: buf, patches };
    let r = lzma::decode_lzma2(&src, ds, bh.dict, false);
    if r.err.is_some() {
        return None;
    }
    let comp = r.end - ds;
    if let Some(c) = bh.csize {
        if c as usize != comp {
            return None;
        }
    }
    if let Some(u) = bh.usize {
        if u as usize != r.out.len() {
            return None;
        }
    }
    let mut q = r.end;
    while q % 4 != 0 {
        if src_byte(buf, patches, q) != 0 {
            return None;
        }
        q += 1;
    }
    if q + clen > buf.len() {
        return None;
    }
    let want = check_value(check, &r.out);
    for k in 0..clen {
        if src_byte(buf, patches, q + k) != want[k] {
            return None;
        }
    }
    Some((comp, r.out.len(), r.out))
}

fn src_byte(buf: &[u8], ps: &[Patch], i: usize) -> u8 {
    let mut b = buf[i];
    for p in ps {
        if p.byte == i {
            b ^= p.xor;
        }
    }
    b
}

fn repair_block(cx: &mut Ctx, ds: usize, bh: &BlockHdr, check: u8, clen: usize, cfg: &Cfg) -> Option<(usize, usize, Vec<u8>)> {
    if let Some(v) = verify_block(&cx.buf, ds, bh, check, clen, &[]) {
        return Some(v);
    }
    let src = Src { data: &cx.buf, patches: &[] };
    let r = lzma::decode_lzma2(&src, ds, bh.dict, true);
    if r.err.is_none() {
        let mut q = r.end;
        while q % 4 != 0 {
            q += 1;
        }
        let want = check_value(check, &r.out);
        if q + clen <= cx.buf.len() {
            let have = &cx.buf[q..q + clen];
            let diff: u32 = want.iter().zip(have.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
            if diff as usize <= cfg.max_flips.min(3) {
                let ps: Vec<Patch> = (0..clen).filter(|&k| want[k] != have[k]).map(|k| Patch { byte: q + k, xor: want[k] ^ have[k] }).collect();
                cx.patch(&ps, "block check field");
                return verify_block(&cx.buf, ds, bh, check, clen, &[]);
            }
        }
        for (ci, ch) in r.chunks.iter().enumerate() {
            if ch.kind == 1 || ch.kind == 2 {
                if let Some(ps) = raw_chunk_fix(&cx.buf, ds, bh, check, clen, &r.out, ch) {
                    cx.patch(&ps, &format!("uncompressed LZMA2 chunk {}", ci));
                    return verify_block(&cx.buf, ds, bh, check, clen, &[]);
                }
            }
        }
    }
    let bad = match r.err {
        Some((p, _)) => r.chunks.iter().position(|c| c.off == p).unwrap_or(r.chunks.len().saturating_sub(1)),
        None => r.chunks.len().saturating_sub(1),
    };
    let order: Vec<usize> = if r.err.is_some() { vec![bad] } else { (0..r.chunks.len()).rev().collect() };
    for ci in order {
        if let Some(ps) = brute_chunk(&cx.buf, ds, bh, check, clen, &r, ci, cfg) {
            cx.patch(&ps, &format!("LZMA2 chunk {} data", ci));
            return verify_block(&cx.buf, ds, bh, check, clen, &[]);
        }
        if cfg.deadline.map(|d| std::time::Instant::now() > d).unwrap_or(false) {
            break;
        }
    }
    let hdrs: Vec<usize> = r.chunks.iter().map(|c| c.off).collect();
    let tail = r.err.map(|e| e.0).into_iter();
    for off in hdrs.into_iter().chain(tail).rev().take(4) {
        for k in 0..6usize {
            for b in 0..8 {
                let ps = [Patch { byte: off + k, xor: 1 << b }];
                if let Some(v) = verify_block(&cx.buf, ds, bh, check, clen, &ps) {
                    cx.patch(&ps, "LZMA2 chunk header");
                    return Some(v);
                }
            }
        }
    }
    cx.notes.push(format!("LZMA2 data in block at byte {} could not be repaired", ds));
    None
}

fn raw_chunk_fix(buf: &[u8], ds: usize, bh: &BlockHdr, check: u8, clen: usize, out: &[u8], ch: &lzma::Chunk) -> Option<Vec<Patch>> {
    if check == 1 {
        let mut q = ds;
        let r = lzma::decode_lzma2(&Src { data: buf, patches: &[] }, ds, bh.dict, false);
        q = q.max(r.end);
        while q % 4 != 0 {
            q += 1;
        }
        let stored = u32::from_le_bytes(buf[q..q + 4].try_into().ok()?);
        let s = crc::crc32(out) ^ stored;
        let n = out.len();
        let w_end = crc::x8n((n - (ch.out_start + ch.unpacked)) as i64);
        let s2 = crc::mul(s, crc::inverse(w_end));
        let sols = crcsolve::solve_window(ch.data, ch.unpacked, s2, 12, 3);
        for sol in sols {
            if verify_block(buf, ds, bh, check, clen, &sol.patches).is_some() {
                return Some(sol.patches);
            }
        }
        None
    } else {
        for i in 0..ch.unpacked {
            for b in 0..8 {
                let ps = [Patch { byte: ch.data + i, xor: 1 << b }];
                if verify_block(buf, ds, bh, check, clen, &ps).is_some() {
                    return Some(ps.to_vec());
                }
            }
            if i > 4096 {
                break;
            }
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn brute_chunk(buf: &[u8], ds: usize, bh: &BlockHdr, check: u8, clen: usize, r: &lzma::L2, ci: usize, cfg: &Cfg) -> Option<Vec<Patch>> {
    let ch = &r.chunks[ci];
    if ch.kind < 0x80 {
        return None;
    }
    let st0 = r.states[ci].clone()?;
    let dict_start = r.chunks.iter().take(ci + 1).rev().find(|c| c.kind == 1 || (c.kind >= 0x80 && c.reset == 3)).map(|c| c.out_start).unwrap_or(0);
    let prefix = &r.out[..ch.out_start];
    let mut snaps = Vec::new();
    let mut clean = prefix.to_vec();
    {
        let mut st = st0.clone();
        let src = Src { data: buf, patches: &[] };
        let _ = lzma::decode_chunk(&src, ch.data, ch.packed, ch.unpacked, &mut st, &mut clean, dict_start, bh.dict, Some((&mut snaps, 512)));
    }
    let lo = ch.data + 1;
    let hi = ch.data + ch.packed;
    let total = ((hi - lo) * 8) as u64;
    ui::say(&format!("  LZMA2 chunk {} ({} bytes packed) fails; trying each bit flip ({} candidates)", ci, ch.packed, total));
    let _live = ui::live("LZMA2 bit search", total);
    let found = std::sync::Mutex::new(None::<Vec<Patch>>);
    let next = std::sync::atomic::AtomicUsize::new(lo);
    let th = cfg.threads.max(1);
    std::thread::scope(|sc| {
        for _ in 0..th {
            sc.spawn(|| {
                let mut out: Vec<u8> = clean.clone();
                let mut dirty = out.len();
                loop {
                    if found.lock().unwrap().is_some() || cfg.deadline.map(|d| std::time::Instant::now() > d).unwrap_or(false) {
                        return;
                    }
                    let byte = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if byte >= hi {
                        return;
                    }
                    for b in 0..8 {
                        ui::ui().tested.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let ps = [Patch { byte, xor: 1 << b }];
                        let src = Src { data: buf, patches: &ps };
                        let si = snaps.partition_point(|s: &lzma::Snap| s.in_pos <= byte);
                        let ok = if si == 0 {
                            out.clear();
                            out.extend_from_slice(prefix);
                            dirty = prefix.len();
                            let mut st = st0.clone();
                            lzma::decode_chunk(&src, ch.data, ch.packed, ch.unpacked, &mut st, &mut out, dict_start, bh.dict, None).is_ok()
                        } else {
                            let s = &snaps[si - 1];
                            if dirty < s.out_len {
                                out.truncate(dirty);
                                out.extend_from_slice(&clean[dirty..s.out_len]);
                            }
                            dirty = s.out_len;
                            lzma::resume_chunk(&src, s, hi, ch.out_start + ch.unpacked, &mut out, dict_start, bh.dict).is_ok()
                        };
                        if ok && verify_block(buf, ds, bh, check, clen, &ps).is_some() {
                            *found.lock().unwrap() = Some(ps.to_vec());
                            return;
                        }
                    }
                }
            });
        }
    });
    let _ = LzErr::Data;
    found.into_inner().unwrap()
}
