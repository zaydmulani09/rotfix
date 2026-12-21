use crate::crc;
use crate::crcsolve;
use crate::deflate::{Cfg, FixedExpect, Member, Outcome};
use crate::inflate::{apply_patches, Patch};
use crate::report::{FileReport, Fix, Status};
use crate::ui;

const LSIG: [u8; 4] = [b'P', b'K', 3, 4];
const CSIG: [u8; 4] = [b'P', b'K', 1, 2];
const ESIG: [u8; 4] = [b'P', b'K', 5, 6];

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn sig_dist(b: &[u8], o: usize, sig: &[u8; 4]) -> u32 {
    if o + 4 > b.len() {
        return 99;
    }
    (0..4).map(|i| (b[o + i] ^ sig[i]).count_ones()).sum()
}

#[derive(Clone, Debug)]
struct Central {
    off: usize,
    flags: u16,
    method: u16,
    time: u16,
    date: u16,
    crc: u32,
    csize: u32,
    usize: u32,
    name: Vec<u8>,
    extra: Vec<u8>,
    local: u32,
}

fn parse_central(b: &[u8], o: usize) -> Option<(Central, usize)> {
    if o + 46 > b.len() {
        return None;
    }
    let nl = u16le(b, o + 28) as usize;
    let el = u16le(b, o + 30) as usize;
    let cl = u16le(b, o + 32) as usize;
    let end = o + 46 + nl + el + cl;
    if end > b.len() {
        return None;
    }
    Some((
        Central {
            off: o,
            flags: u16le(b, o + 8),
            method: u16le(b, o + 10),
            time: u16le(b, o + 12),
            date: u16le(b, o + 14),
            crc: u32le(b, o + 16),
            csize: u32le(b, o + 20),
            usize: u32le(b, o + 24),
            name: b[o + 46..o + 46 + nl].to_vec(),
            extra: b[o + 46 + nl..o + 46 + nl + el].to_vec(),
            local: u32le(b, o + 42),
        },
        end,
    ))
}

fn unicode_name_crc(extra: &[u8]) -> Option<u32> {
    let mut i = 0;
    while i + 4 <= extra.len() {
        let id = u16le(extra, i);
        let l = u16le(extra, i + 2) as usize;
        if i + 4 + l > extra.len() {
            return None;
        }
        if id == 0x7075 && l >= 5 {
            return Some(u32le(extra, i + 5));
        }
        i += 4 + l;
    }
    None
}

fn extra_ok(e: &[u8]) -> bool {
    let mut i = 0;
    while i < e.len() {
        if i + 4 > e.len() {
            return false;
        }
        let l = u16le(e, i + 2) as usize;
        i += 4 + l;
    }
    i == e.len()
}

fn ut_matches(t: u32, time: u16, date: u16) -> bool {
    let (tm, dt) = (time as u32, date as u32);
    let y = 1980 + (dt >> 9);
    let mo = (dt >> 5) & 15;
    let d = dt & 31;
    let (y, m) = if mo <= 2 { (y as i64 - 1, mo as i64 + 9) } else { (y as i64, mo as i64 - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let naive = days * 86400 + ((tm >> 11) as i64) * 3600 + (((tm >> 5) & 63) as i64) * 60 + ((tm & 31) as i64) * 2;
    let diff = (t as i64 - naive).abs();
    diff <= 14 * 3600 + 2 && (diff % 900 <= 2 || diff % 900 >= 898)
}

fn ut_time(e: &[u8]) -> Option<u32> {
    let mut i = 0;
    while i + 4 <= e.len() {
        let id = u16le(e, i);
        let l = u16le(e, i + 2) as usize;
        if id == 0x5455 && l >= 5 && i + 4 + l <= e.len() && e[i + 4] & 1 != 0 {
            return Some(u32le(e, i + 5));
        }
        i += 4 + l;
    }
    None
}

fn dos_ok(time: u16, date: u16) -> bool {
    let s = (time & 31) as u32;
    let m = ((time >> 5) & 63) as u32;
    let h = (time >> 11) as u32;
    let d = (date & 31) as u32;
    let mo = ((date >> 5) & 15) as u32;
    s < 30 && m < 60 && h < 24 && d >= 1 && mo >= 1 && mo <= 12
}

struct Ctx {
    buf: Vec<u8>,
    fixes: Vec<Fix>,
    notes: Vec<String>,
}

impl Ctx {
    fn set_u16(&mut self, o: usize, v: u16, what: &str) {
        let cur = u16le(&self.buf, o);
        if cur != v {
            let x = (cur ^ v).to_le_bytes();
            for k in 0..2 {
                if x[k] != 0 {
                    self.fixes.push(Fix { byte: o + k, xor: x[k], what: what.into() });
                    self.buf[o + k] ^= x[k];
                }
            }
        }
    }
    fn set_u32(&mut self, o: usize, v: u32, what: &str) {
        let cur = u32le(&self.buf, o);
        if cur != v {
            let x = (cur ^ v).to_le_bytes();
            for k in 0..4 {
                if x[k] != 0 {
                    self.fixes.push(Fix { byte: o + k, xor: x[k], what: what.into() });
                    self.buf[o + k] ^= x[k];
                }
            }
        }
    }
    fn fix_sig(&mut self, o: usize, sig: &[u8; 4], what: &str) {
        for k in 0..4 {
            if self.buf[o + k] != sig[k] {
                let x = self.buf[o + k] ^ sig[k];
                self.fixes.push(Fix { byte: o + k, xor: x, what: what.into() });
                self.buf[o + k] = sig[k];
            }
        }
    }
    fn patch(&mut self, ps: &[Patch], what: &str) {
        for p in ps {
            self.fixes.push(Fix { byte: p.byte, xor: p.xor, what: what.into() });
        }
        apply_patches(&mut self.buf, ps);
    }
}

fn find_eocd(b: &[u8]) -> Option<usize> {
    let lo = b.len().saturating_sub(65557);
    let mut best: Option<(u32, usize)> = None;
    let mut o = b.len().saturating_sub(22);
    loop {
        let dsig = sig_dist(b, o, &ESIG);
        if dsig <= 2 {
            let cl = u16le(b, o + 20) as usize;
            let consistent = o + 22 + cl == b.len();
            let score = dsig + if consistent { 0 } else { 4 };
            if best.map(|x| score < x.0).unwrap_or(true) {
                best = Some((score, o));
            }
            if score == 0 {
                break;
            }
        }
        if o == lo {
            break;
        }
        o -= 1;
    }
    best.filter(|x| x.0 <= 4).map(|x| x.1)
}

pub fn repair(data: &[u8], cfg: &Cfg) -> FileReport {
    let mut rep = FileReport::new("zip");
    let mut cx = Ctx { buf: data.to_vec(), fixes: Vec::new(), notes: Vec::new() };
    let eocd = match find_eocd(&cx.buf) {
        Some(e) => e,
        None => {
            rep.status = Status::Failed;
            rep.notes.push("end of central directory record not found".into());
            return rep;
        }
    };
    cx.fix_sig(eocd, &ESIG, "end of central directory signature");
    let mut cd_off = u32le(&cx.buf, eocd + 16) as usize;
    let cd_size = u32le(&cx.buf, eocd + 12) as usize;
    let n_ent = u16le(&cx.buf, eocd + 10) as usize;
    if cd_off + cd_size != eocd || sig_dist(&cx.buf, cd_off, &CSIG) > 2 {
        let guess = eocd.saturating_sub(cd_size);
        if sig_dist(&cx.buf, guess, &CSIG) <= 2 {
            cx.set_u32(eocd + 16, guess as u32, "central directory offset in end record");
            cd_off = guess;
        } else {
            let mut o = 0;
            let mut found = None;
            while o + 4 <= eocd {
                if cx.buf[o..o + 4] == CSIG {
                    found = Some(o);
                    break;
                }
                o += 1;
            }
            if let Some(f) = found {
                cx.set_u32(eocd + 16, f as u32, "central directory offset in end record");
                cd_off = f;
            }
        }
    }
    let mut cents: Vec<Central> = Vec::new();
    let mut o = cd_off;
    while o < eocd {
        if sig_dist(&cx.buf, o, &CSIG) > 2 {
            cx.notes.push(format!("central directory entry at byte {} unreadable", o));
            break;
        }
        cx.fix_sig(o, &CSIG, "central directory entry signature");
        let next_ok = |b: &[u8], e: usize| -> bool { e == eocd || (e < eocd && sig_dist(b, e, &CSIG) == 0) };
        {
            if !parse_central(&cx.buf, o).map(|(_, e)| next_ok(&cx.buf, e)).unwrap_or(false) {
                let mut hits = Vec::new();
                for f in [28usize, 30, 32] {
                    for bit in 0..16 {
                        let mut b2 = cx.buf.clone();
                        let v = u16le(&b2, o + f) ^ (1 << bit);
                        b2[o + f..o + f + 2].copy_from_slice(&v.to_le_bytes());
                        if let Some((c2, e2)) = parse_central(&b2, o) {
                            let lo = c2.local as usize;
                            let name_ok = f != 28 || (lo + 30 + c2.name.len() <= b2.len() && b2[lo + 30..lo + 30 + c2.name.len()] == c2.name[..]);
                            let extra_fine = f != 30 || extra_ok(&c2.extra);
                            let mut k = cents.len() + 1;
                            let mut e = e2;
                            while e < eocd && sig_dist(&b2, e, &CSIG) == 0 {
                                match parse_central(&b2, e) {
                                    Some((_, e3)) => {
                                        e = e3;
                                        k += 1;
                                    }
                                    None => break,
                                }
                            }
                            let chain_ok = e == eocd && (k == n_ent || u16le(&b2, eocd + 8) as usize != n_ent);
                            if next_ok(&b2, e2) && name_ok && extra_fine && chain_ok {
                                hits.push((f, v));
                            }
                        }
                    }
                }
                if hits.len() == 1 {
                    let (f, v) = hits[0];
                    let what = match f {
                        28 => "name length",
                        30 => "extra field length",
                        _ => "comment length",
                    };
                    cx.set_u16(o + f, v, &format!("{} in central directory entry at byte {}", what, o));
                }
            }
        }
        match parse_central(&cx.buf, o) {
            Some((c, end)) => {
                cents.push(c);
                o = end;
            }
            None => break,
        }
    }
    let cd_broken = o != eocd;
    if cd_broken {
        cx.notes.push("central directory does not end where the end record says".into());
    }
    if cents.len() != n_ent {
        cx.set_u16(eocd + 10, cents.len() as u16, "entry count in end record");
        cx.set_u16(eocd + 8, cents.len() as u16, "entry count in end record");
    }
    if cd_size != eocd - cd_off {
        cx.set_u32(eocd + 12, (eocd - cd_off) as u32, "central directory size in end record");
    }
    let mut locals: Vec<usize> = cents
        .iter()
        .map(|c| {
            let lo = c.local as usize;
            if sig_dist(&cx.buf, lo, &LSIG) <= 2 {
                return lo;
            }
            let mut hit = lo;
            for d in 0..32u32 {
                let cand = (c.local ^ (1 << d)) as usize;
                if sig_dist(&cx.buf, cand, &LSIG) == 0 && cand + 30 + c.name.len() <= cd_off && cx.buf[cand + 30..cand + 30 + c.name.len()] == c.name[..] {
                    hit = cand;
                }
            }
            hit
        })
        .collect();
    let mut sorted: Vec<usize> = locals.clone();
    sorted.sort();
    let mut failed = false;
    let mut ambiguous = false;
    if cd_broken {
        failed = true;
    }
    let mut flag_votes: std::collections::HashMap<u16, usize> = std::collections::HashMap::new();
    for c in &cents {
        *flag_votes.entry(c.flags).or_insert(0) += 1;
        let lo = c.local as usize;
        if lo + 30 <= cx.buf.len() && sig_dist(&cx.buf, lo, &LSIG) == 0 {
            *flag_votes.entry(u16le(&cx.buf, lo + 6)).or_insert(0) += 1;
        }
    }
    for (i, c) in cents.clone().iter().enumerate() {
        let name = String::from_utf8_lossy(&c.name).to_string();
        let mut lo = c.local as usize;
        if sig_dist(&cx.buf, lo, &LSIG) > 2 {
            let mut hit = None;
            for d in 0..32u32 {
                let cand = (c.local ^ (1 << d)) as usize;
                if sig_dist(&cx.buf, cand, &LSIG) == 0 && cand + 30 + c.name.len() <= cd_off && cx.buf[cand + 30..cand + 30 + c.name.len()] == c.name[..] {
                    hit = Some(cand);
                }
            }
            match hit {
                Some(h) => {
                    cx.set_u32(c.off + 42, h as u32, &format!("{}: local header offset in central directory", name));
                    lo = h;
                    locals[i] = h;
                }
                None => {
                    cx.notes.push(format!("{}: local header not found", name));
                    failed = true;
                    continue;
                }
            }
        }
        cx.fix_sig(lo, &LSIG, &format!("{}: local header signature", name));
        let lnl = u16le(&cx.buf, lo + 26) as usize;
        if lnl != c.name.len() {
            cx.set_u16(lo + 26, c.name.len() as u16, &format!("{}: name length in local header", name));
        }
        let nl = c.name.len();
        let lname = cx.buf[lo + 30..lo + 30 + nl].to_vec();
        if lname != c.name {
            let neigh = |nm: &[u8]| -> usize {
                let mut best = 0;
                for j in [i.wrapping_sub(1), i + 1] {
                    if let Some(o) = cents.get(j) {
                        let k = o.name.iter().zip(nm.iter()).take_while(|(a, b)| a == b).count();
                        best = best.max(k);
                    }
                }
                best
            };
            let (sl, sc) = (neigh(&lname), neigh(&c.name));
            let local_printable = lname.iter().all(|b| b.is_ascii_graphic() || *b == b' ');
            let cent_printable = c.name.iter().all(|b| b.is_ascii_graphic() || *b == b' ');
            let (pick_local, decided) = match unicode_name_crc(&c.extra) {
                Some(v) => (crc::crc32(&lname) == v, true),
                None => {
                    if sl != sc {
                        (sl > sc, true)
                    } else if local_printable != cent_printable {
                        (local_printable, true)
                    } else {
                        (false, false)
                    }
                }
            };
            if !decided {
                cx.notes.push(format!("{}: the two copies of the file name differ and neither can be confirmed", name));
                ambiguous = true;
            }
            if pick_local {
                for k in 0..nl {
                    if cx.buf[c.off + 46 + k] != lname[k] {
                        let x = cx.buf[c.off + 46 + k] ^ lname[k];
                        cx.fixes.push(Fix { byte: c.off + 46 + k, xor: x, what: format!("{}: file name in central directory", name) });
                        cx.buf[c.off + 46 + k] = lname[k];
                    }
                }
            } else {
                for k in 0..nl {
                    if cx.buf[lo + 30 + k] != c.name[k] {
                        let x = cx.buf[lo + 30 + k] ^ c.name[k];
                        cx.fixes.push(Fix { byte: lo + 30 + k, xor: x, what: format!("{}: file name in local header", name) });
                        cx.buf[lo + 30 + k] = c.name[k];
                    }
                }
            }
        }
        let nxt = sorted.iter().find(|&&x| x > lo).copied().unwrap_or(cd_off);
        let mut lel = u16le(&cx.buf, lo + 28) as usize;
        let ext_ok = |b: &[u8], el: usize| -> bool { lo + 30 + nl + el <= nxt && extra_ok(&b[lo + 30 + nl..lo + 30 + nl + el]) };
        if !ext_ok(&cx.buf, lel) {
            let mut alts = Vec::new();
            for d in 0..16 {
                let a = lel ^ (1 << d);
                if ext_ok(&cx.buf, a) {
                    alts.push(a);
                }
            }
            if alts.len() == 1 {
                cx.set_u16(lo + 28, alts[0] as u16, &format!("{}: extra field length in local header", name));
                lel = alts[0];
            }
        }
        {
            let lext = cx.buf[lo + 30 + nl..lo + 30 + nl + lel].to_vec();
            let find_ut = |e: &[u8]| -> Option<(usize, u32)> {
                let mut i = 0;
                while i + 4 <= e.len() {
                    let id = u16le(e, i);
                    let l = u16le(e, i + 2) as usize;
                    if id == 0x5455 && l >= 5 && i + 4 + l <= e.len() && e[i + 4] & 1 != 0 {
                        return Some((i + 5, u32le(e, i + 5)));
                    }
                    i += 4 + l;
                }
                None
            };
            if let (Some((lpos, lt)), Some((cpos, ct))) = (find_ut(&lext), find_ut(&c.extra)) {
                if lt != ct {
                    let consistent = |t: u32| -> bool { ut_matches(t, c.time, c.date) };
                    let (lc, cc) = (consistent(lt), consistent(ct));
                    if cc && !lc {
                        cx.set_u32(lo + 30 + nl + lpos, ct, &format!("{}: timestamp in local extra field", name));
                    } else if lc && !cc {
                        cx.set_u32(c.off + 46 + nl + cpos, lt, &format!("{}: timestamp in central extra field", name));
                    } else {
                        cx.notes.push(format!("{}: the two extra-field timestamps differ and neither can be confirmed", name));
                        ambiguous = true;
                    }
                }
            }
        }
        let lflags = u16le(&cx.buf, lo + 6);
        let mut flags = c.flags;
        if lflags != flags {
            let vc = flag_votes.get(&c.flags).copied().unwrap_or(0);
            let vl = flag_votes.get(&lflags).copied().unwrap_or(0);
            if (lflags & 1 == 0 && c.flags & 1 != 0) || vl > vc {
                flags = lflags;
            } else if !(c.flags & 1 == 0 && lflags & 1 != 0) && vl == vc {
                cx.notes.push(format!("{}: the two copies of the flags differ and neither can be confirmed", name));
                ambiguous = true;
            }
            if flags != c.flags {
                cx.set_u16(c.off + 8, flags, &format!("{}: flags in central directory", name));
            } else {
                cx.set_u16(lo + 6, flags, &format!("{}: flags in local header", name));
            }
        }
        let has_dd = flags & 8 != 0;
        let lmethod = u16le(&cx.buf, lo + 8);
        let method = if c.method == 0 || c.method == 8 { c.method } else { lmethod };
        if method != c.method {
            cx.set_u16(c.off + 10, method, &format!("{}: method in central directory", name));
        }
        if lmethod != method {
            cx.set_u16(lo + 8, method, &format!("{}: method in local header", name));
        }
        let (lt, ld) = (u16le(&cx.buf, lo + 10), u16le(&cx.buf, lo + 12));
        if (lt, ld) != (c.time, c.date) {
            if dos_ok(lt, ld) && !dos_ok(c.time, c.date) {
                cx.set_u16(c.off + 12, lt, &format!("{}: time in central directory", name));
                cx.set_u16(c.off + 14, ld, &format!("{}: date in central directory", name));
            } else if !dos_ok(lt, ld) {
                cx.set_u16(lo + 10, c.time, &format!("{}: time in local header", name));
                cx.set_u16(lo + 12, c.date, &format!("{}: date in local header", name));
            } else {
                let lext = cx.buf[lo + 30 + nl..lo + 30 + nl + lel].to_vec();
                let ut = ut_time(&c.extra).or_else(|| ut_time(&lext));
                let (lm, cm) = match ut {
                    Some(t) => (ut_matches(t, lt, ld), ut_matches(t, c.time, c.date)),
                    None => (false, false),
                };
                if cm && !lm {
                    cx.set_u16(lo + 10, c.time, &format!("{}: time in local header", name));
                    cx.set_u16(lo + 12, c.date, &format!("{}: date in local header", name));
                } else if lm && !cm {
                    cx.set_u16(c.off + 12, lt, &format!("{}: time in central directory", name));
                    cx.set_u16(c.off + 14, ld, &format!("{}: date in central directory", name));
                } else {
                    cx.notes.push(format!("{}: the two copies of the timestamp differ and neither can be confirmed", name));
                    ambiguous = true;
                }
            }
        }
        let ds = lo + 30 + nl + lel;
        let extent = nxt.saturating_sub(ds);
        let dd_len = if has_dd {
            if extent >= 16 && u32le(&cx.buf, nxt - 16) == 0x0807_4b50 {
                16
            } else if extent >= 12 {
                12
            } else {
                0
            }
        } else {
            0
        };
        let csize_true = (extent - dd_len) as u32;
        let (lcrc, lcs, lus) = (u32le(&cx.buf, lo + 14), u32le(&cx.buf, lo + 18), u32le(&cx.buf, lo + 22));
        let ccs = c.csize;
        let csize = if ccs == csize_true { ccs } else if lcs == csize_true || has_dd { csize_true } else { csize_true };
        if ccs != csize {
            cx.set_u32(c.off + 20, csize, &format!("{}: compressed size in central directory", name));
        }
        if !has_dd && lcs != csize {
            cx.set_u32(lo + 18, csize, &format!("{}: compressed size in local header", name));
        }
        if ds + csize as usize > cd_off {
            cx.notes.push(format!("{}: data extent runs past the central directory", name));
            failed = true;
            continue;
        }
        let body = cx.buf[ds..ds + csize as usize].to_vec();
        let mut crc_opts = vec![c.crc];
        if !has_dd && lcrc != c.crc {
            crc_opts.push(lcrc);
        }
        let mut us_opts = vec![c.usize];
        if !has_dd && lus != c.usize {
            us_opts.push(lus);
        }
        let mut done: Option<(u32, u32, Vec<Patch>)> = None;
        for &cr in &crc_opts {
            for &us in &us_opts {
                if done.is_some() {
                    continue;
                }
                if method == 0 {
                    if body.len() as u32 == us && crc::crc32(&body) == cr {
                        done = Some((cr, us, Vec::new()));
                    }
                } else {
                    let ex = FixedExpect { crc: cr, len: us as u64, end: Some(body.len()) };
                    let m = Member::new(&body, &ex, Cfg { max_flips: 0, ..cfg.clone() }, "");
                    if m.verify(&[]).is_some() {
                        done = Some((cr, us, Vec::new()));
                    }
                }
            }
        }
        if done.is_none() {
            ui::say(&format!("  {}: data does not match its CRC, searching", name));
            if method == 0 {
                let s = crc::crc32(&body) ^ c.crc;
                let nbits = body.len() as f64 * 8.0;
                let binom = |n: u64, k: u64| -> f64 { (0..k).fold(1.0, |a, i| a * (n - i) as f64 / (i + 1) as f64) };
                let mut sols = Vec::new();
                let mut risky = false;
                for w in 1..=cfg.max_flips.max(1) as u64 {
                    let patterns: f64 = (0..w).map(|k| binom(11, k)).sum();
                    if nbits * patterns / 4294967296.0 > 0.01 {
                        risky = true;
                        break;
                    }
                    sols = crcsolve::solve_window(ds, body.len(), s, 12, w as u32);
                    if !sols.is_empty() {
                        break;
                    }
                }
                if sols.is_empty() && !risky && cfg.max_flips >= 2 {
                    if nbits * nbits / 2.0 / 4294967296.0 <= 0.01 {
                        sols = crcsolve::solve_two(ds, body.len(), s, 16);
                    } else {
                        risky = true;
                    }
                }
                if sols.is_empty() && risky {
                    cx.notes.push(format!("{}: stored data too large to search further without risking a chance CRC match", name));
                }
                sols.sort_by_key(|x| crcsolve::weight(&x.patches));
                if let Some(f) = crcsolve::crc_field_fix(0, s, cfg.max_flips.min(3) as u32) {
                    let fw = f.patches.iter().map(|p| p.xor.count_ones()).sum::<u32>();
                    if sols.first().map(|x| crcsolve::weight(&x.patches) > fw).unwrap_or(true) {
                        done = Some((crc::crc32(&body), c.usize, Vec::new()));
                    }
                }
                if done.is_none() && !sols.is_empty() {
                    let w0 = crcsolve::weight(&sols[0].patches);
                    if sols.iter().filter(|x| crcsolve::weight(&x.patches) == w0).count() > 1 {
                        cx.notes.push(format!("{}: several fixes match the stored CRC", name));
                        ambiguous = true;
                    } else {
                        done = Some((c.crc, c.usize, sols[0].patches.clone()));
                    }
                }
            } else {
                for &cr in &crc_opts {
                    for &us in &us_opts {
                        if done.is_some() {
                            continue;
                        }
                        let ex = FixedExpect { crc: cr, len: us as u64, end: Some(body.len()) };
                        let label = format!("{}: ", name);
                        let m = Member::new(&body, &ex, cfg.clone(), &label);
                        match m.solve() {
                            Outcome::Clean { .. } => done = Some((cr, us, Vec::new())),
                            Outcome::Fixed { sol, .. } => {
                                let ps: Vec<Patch> = sol.patches.iter().map(|p| Patch { byte: p.byte + ds, xor: p.xor }).collect();
                                done = Some((cr, us, ps));
                            }
                            Outcome::Ambiguous { .. } => {
                                cx.notes.push(format!("{}: several fixes pass every check", name));
                                ambiguous = true;
                            }
                            Outcome::Failed { .. } => {}
                        }
                    }
                }
                if done.is_none() && !ambiguous {
                    let d = crate::inflate::decode(&body, 0, &[], &crate::inflate::DecodeOpts { record: false, max_out: cfg.max_out });
                    if d.err.is_none() {
                        let real = crc::crc32(&d.out);
                        if (real ^ c.crc).count_ones() <= 3 && d.out.len() as u32 == c.usize {
                            done = Some((real, c.usize, Vec::new()));
                        }
                    }
                }
            }
        }
        match done {
            Some((cr, us, ps)) => {
                cx.patch(&ps, &format!("{}: compressed data", name));
                if cr != c.crc {
                    cx.set_u32(c.off + 16, cr, &format!("{}: CRC in central directory", name));
                }
                if us != c.usize {
                    cx.set_u32(c.off + 24, us, &format!("{}: size in central directory", name));
                }
                if !has_dd {
                    cx.set_u32(lo + 14, cr, &format!("{}: CRC in local header", name));
                    cx.set_u32(lo + 22, us, &format!("{}: size in local header", name));
                }
            }
            None => {
                if !ambiguous {
                    cx.notes.push(format!("{}: could not repair the data", name));
                }
                failed = true;
            }
        }
    }
    rep.fixes = cx.fixes;
    rep.notes.extend(cx.notes);
    if failed || ambiguous {
        rep.status = if ambiguous && !failed { Status::Ambiguous } else { Status::Failed };
        rep.salvage = Some(cx.buf);
        rep.salvage_ext = "salvage".into();
        return rep;
    }
    rep.status = if rep.fixes.is_empty() { Status::Clean } else { Status::Repaired };
    rep.repaired = Some(cx.buf);
    rep
}
