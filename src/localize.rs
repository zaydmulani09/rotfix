use crate::base::Base;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    None,
    TarHeader(usize),
    Clean(usize),
    Maximal(usize),
}

pub fn nonmax_tokens(base: &Base, far3: bool) -> Vec<usize> {
    let toks = &base.dec.toks;
    let out = &base.dec.out;
    let n = out.len();
    let mut v = Vec::new();
    for i in 0..toks.len() {
        let x = toks.val[i];
        if crate::inflate::tok_kind(x) != crate::inflate::KIND_COPY {
            continue;
        }
        let q = toks.out[i] as usize;
        let l = crate::inflate::copy_len(x) as usize;
        let d = crate::inflate::copy_dist(x) as usize;
        if (l < 258 && q + l < n && out[q + l] == out[q + l - d]) || d > 32506 || (far3 && l == 3 && d > 4096) {
            v.push(i);
        }
    }
    v
}

pub fn uses_too_far(base: &Base) -> bool {
    let toks = &base.dec.toks;
    let mut c = 0usize;
    let mut f = 0usize;
    for &x in &toks.val {
        if crate::inflate::tok_kind(x) == crate::inflate::KIND_COPY {
            c += 1;
            if crate::inflate::copy_len(x) == 3 && crate::inflate::copy_dist(x) > 4096 {
                f += 1;
            }
        }
    }
    c > 1000 && f * 2000 < c
}

fn maximal_score(base: &Base, data: &[u8], c: &crate::scan::Cand, until: usize, far3: bool) -> Option<u32> {
    let j = c.resync as usize;
    if c.tok as usize > until + 3 {
        return None;
    }
    let quick = maximal_range(base, data, c, (j + 48).min(until.max(j) + 1024), far3)?;
    if quick > 0 {
        return Some(quick + 1000);
    }
    maximal_range(base, data, c, until.max(j) + 1024, far3)
}

fn maximal_range(base: &Base, data: &[u8], c: &crate::scan::Cand, last: usize, far3: bool) -> Option<u32> {
    let toks = &base.dec.toks;
    let t = c.tok as usize;
    let j = c.resync as usize;
    let a = toks.out[t] as usize;
    let last = last.min(toks.len());
    if last <= j {
        return Some(0);
    }
    let end_old = if last < toks.len() { toks.out[last] as usize } else { base.n as usize };
    let want_i = end_old as i64 + c.delta - a as i64 + 1;
    if want_i <= 0 {
        return None;
    }
    let newb = crate::scan::local_decode(base, data, t, &c.patches, want_i as usize)?;
    let at = |p: i64| -> Option<u8> {
        if p < a as i64 {
            if p < 0 {
                None
            } else {
                Some(base.dec.out[p as usize])
            }
        } else {
            newb.get((p - a as i64) as usize).copied()
        }
    };
    let mut bad = 0u32;
    for i in t.saturating_sub(8)..t {
        let x = toks.val[i];
        if crate::inflate::tok_kind(x) != crate::inflate::KIND_COPY {
            continue;
        }
        let q = toks.out[i] as i64;
        let l = crate::inflate::copy_len(x) as i64;
        let d = crate::inflate::copy_dist(x) as i64;
        if l < 258 && q + l >= a as i64 {
            if let (Some(x1), Some(x2)) = (at(q + l), at(q + l - d)) {
                if x1 == x2 {
                    bad += 1;
                }
            }
        }
    }
    for i in j..last {
        let x = toks.val[i];
        if crate::inflate::tok_kind(x) != crate::inflate::KIND_COPY {
            continue;
        }
        let q = toks.out[i] as i64 + c.delta;
        let l = crate::inflate::copy_len(x) as i64;
        let d = crate::inflate::copy_dist(x) as i64;
        if far3 && l == 3 && d > 4096 {
            bad += 1;
            continue;
        }
        if l < 258 {
            if let (Some(x1), Some(x2)) = (at(q + l), at(q + l - d)) {
                if x1 == x2 {
                    bad += 1;
                }
            }
        }
    }
    Some(bad)
}

#[derive(Clone, Copy, Debug)]
pub struct Window {
    pub lo: u64,
    pub hi: u64,
    pub need_delta: Option<i64>,
    pub why: &'static str,
    pub check: Check,
}

pub fn passes(check: Check, base: &Base, data: &[u8], c: &crate::scan::Cand) -> Option<u32> {
    let t = c.tok as usize;
    let a = base.dec.toks.out[t] as usize;
    match check {
        Check::None => None,
        Check::Maximal(until) => maximal_score(base, data, c, until, base.far3),
        Check::TarHeader(h) => {
            if h < a {
                return None;
            }
            match crate::scan::local_decode(base, data, t, &c.patches, h + 512 - a) {
                Some(v) if v.len() == h + 512 - a && tar_header_ok(&v[h - a..]) => Some(v[..h - a].iter().filter(|&&b| b != 0 && is_ctrl(b)).count() as u32),
                _ => None,
            }
        }
        Check::Clean(q) => {
            let qn = q as i64 + c.delta;
            if qn < a as i64 {
                return None;
            }
            let want = (qn as usize - a) + 64;
            match crate::scan::local_decode(base, data, t, &c.patches, want) {
                Some(v) if !v.iter().any(|&b| is_ctrl(b)) => Some(0),
                _ => None,
            }
        }
    }
}

fn octal(f: &[u8]) -> Option<u64> {
    if !f.is_empty() && f[0] & 0x80 != 0 {
        let mut v = 0u64;
        for &b in &f[1..] {
            v = v.checked_mul(256)?.checked_add(b as u64)?;
        }
        return Some(v);
    }
    let mut v = 0u64;
    let mut seen = false;
    for &b in f {
        match b {
            b'0'..=b'7' => {
                v = v.checked_mul(8)? + (b - b'0') as u64;
                seen = true;
            }
            b' ' | 0 => {
                if seen {
                    break;
                }
            }
            _ => return None,
        }
    }
    Some(v)
}

pub fn tar_header_ok(h: &[u8]) -> bool {
    if h.len() < 512 || h[0] == 0 {
        return false;
    }
    let stored = match octal(&h[148..156]) {
        Some(v) => v,
        None => return false,
    };
    let mut sum = 0u64;
    for (i, &b) in h[..512].iter().enumerate() {
        sum += if (148..156).contains(&i) { 32 } else { b as u64 };
    }
    sum == stored
}

pub fn tar_size(h: &[u8]) -> Option<u64> {
    octal(&h[124..136])
}

pub fn looks_like_tar(out: &[u8]) -> bool {
    out.len() >= 1024 && tar_header_ok(&out[..512])
}

fn find_header(out: &[u8], center: usize, radius: usize, floor: usize) -> Option<usize> {
    let lo = center.saturating_sub(radius).max(floor);
    let hi = (center + radius).min(out.len().saturating_sub(512));
    let mut best: Option<usize> = None;
    for q in lo..=hi {
        if q + 512 > out.len() {
            break;
        }
        if &out[q + 257..q + 262] != b"ustar" {
            continue;
        }
        if tar_header_ok(&out[q..q + 512]) {
            let d = (q as i64 - center as i64).unsigned_abs() as usize;
            if best.map(|b| d < (b as i64 - center as i64).unsigned_abs() as usize).unwrap_or(true) {
                best = Some(q);
            }
        }
    }
    best
}

fn next_header(out: &[u8], from: usize, limit: usize) -> Option<usize> {
    let end = (from + limit).min(out.len().saturating_sub(512));
    let mut q = from;
    while q <= end {
        if q + 512 > out.len() {
            break;
        }
        if &out[q + 257..q + 262] == b"ustar" && tar_header_ok(&out[q..q + 512]) {
            return Some(q);
        }
        q += 1;
    }
    None
}

pub struct TarIssue {
    pub from: usize,
    pub to: usize,
    pub shift: Option<i64>,
}

pub fn tar_issues(out: &[u8]) -> (Vec<TarIssue>, Vec<(usize, usize)>) {
    let mut issues = Vec::new();
    let mut members = Vec::new();
    let n = out.len();
    let mut pos = 0usize;
    let mut last_good = 0usize;
    let mut guard = 0;
    while pos + 512 <= n && guard < 10_000_000 {
        guard += 1;
        let h = &out[pos..pos + 512];
        if h.iter().all(|&b| b == 0) {
            break;
        }
        if tar_header_ok(h) {
            last_good = pos;
            let size = tar_size(h).unwrap_or(0) as usize;
            let typ = h[156];
            let size = if matches!(typ, b'1' | b'2' | b'3' | b'4' | b'5' | b'6') { 0 } else { size };
            let body = pos + 512;
            members.push((body, (body + size).min(n)));
            pos = body + (size + 511) / 512 * 512;
            continue;
        }
        if let Some(q) = find_header(out, pos, 4096, last_good + 512) {
            issues.push(TarIssue { from: last_good, to: q.max(pos) + 512, shift: Some(q as i64 - pos as i64) });
            pos = q;
            continue;
        }
        match next_header(out, pos + 1, 64 << 20) {
            Some(q) => {
                issues.push(TarIssue { from: last_good, to: (pos + 512).min(n), shift: None });
                pos = q;
            }
            None => {
                issues.push(TarIssue { from: last_good, to: (pos + 512).min(n), shift: None });
                break;
            }
        }
    }
    (issues, members)
}

fn is_ctrl(b: u8) -> bool {
    b < 0x09 || (0x0e..0x20).contains(&b) || b == 0x7f
}

pub fn text_anomalies(out: &[u8], ranges: &[(usize, usize)]) -> Vec<usize> {
    let mut v = Vec::new();
    for &(s, e) in ranges {
        if e <= s || e - s < 64 {
            continue;
        }
        let seg = &out[s..e];
        let bad = seg.iter().filter(|&&b| is_ctrl(b)).count();
        if bad == 0 || bad > 16 || bad * 200 > seg.len() {
            continue;
        }
        let hi = seg.iter().filter(|&&b| b >= 0x80).count();
        if hi * 20 > seg.len() {
            continue;
        }
        for (i, &b) in seg.iter().enumerate() {
            if is_ctrl(b) {
                v.push(s + i);
            }
        }
    }
    v
}

pub fn windows(base: &Base, max_bits: u64) -> Vec<Window> {
    let out = &base.dec.out;
    let toks = &base.dec.toks;
    if toks.is_empty() {
        return Vec::new();
    }
    let mut w = Vec::new();
    let bit_of = |o: usize| -> u64 {
        let t = toks.find_by_out(o as u64);
        toks.bit[t] as u64
    };
    let bit_after = |o: usize| -> u64 {
        let t = toks.find_by_out(o as u64);
        if t + 4 < toks.len() {
            toks.bit[t + 4] as u64
        } else {
            base.dec.end_bit
        }
    };
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    if looks_like_tar(out) {
        let (issues, members) = tar_issues(out);
        for is in &issues {
            let lo = bit_of(is.from);
            let hi = bit_after(is.to.min(out.len()).saturating_sub(1)).max(lo + 1);
            if hi - lo <= max_bits {
                w.push(Window { lo, hi, need_delta: is.shift.map(|s| -s), why: "tar header out of place", check: Check::TarHeader(is.to.saturating_sub(512)) });
            }
        }
        ranges = members;
    } else {
        let mut s = 0;
        while s < out.len() {
            let e = (s + 4096).min(out.len());
            ranges.push((s, e));
            s = e;
        }
    }
    let far3 = base.far3;
    let nm = nonmax_tokens(base, far3);
    let mut prev: Option<usize> = None;
    let mut clusters = 0;
    for &v in &nm {
        let gap_ok = prev.map(|p| v > p + 32768).unwrap_or(true);
        prev = Some(v);
        if !gap_ok {
            continue;
        }
        clusters += 1;
        if clusters > 4 {
            break;
        }
        let t0 = v.saturating_sub(2048);
        let lo = toks.bit[t0] as u64;
        let hi = if v + 4 < toks.len() { toks.bit[v + 4] as u64 } else { base.dec.end_bit };
        w.push(Window { lo, hi, need_delta: None, why: "match that the encoder would have extended", check: Check::Maximal(v) });
    }
    let an = text_anomalies(out, &ranges);
    let mut seen = std::collections::HashSet::new();
    let have_struct = !w.is_empty();
    for &q in an.iter().take(if have_struct { 0 } else { 8 }) {
        let mut pos = q;
        for _ in 0..6 {
            let t = toks.find_by_out(pos as u64);
            if !seen.insert(t) {
                break;
            }
            let t0 = t.saturating_sub(48);
            let lo = toks.bit[t0] as u64;
            let hi = if t + 2 < toks.len() { toks.bit[t + 2] as u64 } else { base.dec.end_bit };
            w.push(Window { lo, hi, need_delta: None, why: "unexpected control byte in text", check: Check::Clean(q) });
            let v = toks.val[t];
            if crate::inflate::tok_kind(v) == crate::inflate::KIND_COPY {
                pos -= crate::inflate::copy_dist(v) as usize;
            } else {
                break;
            }
        }
    }
    w
}

pub fn dec_stats(dec: &crate::inflate::Decoded) -> (usize, usize, bool) {
    let toks = &dec.toks;
    let out = &dec.out;
    let n = out.len();
    let mut copies = 0usize;
    let mut f3 = 0usize;
    for &x in &toks.val {
        if crate::inflate::tok_kind(x) == crate::inflate::KIND_COPY {
            copies += 1;
            if crate::inflate::copy_len(x) == 3 && crate::inflate::copy_dist(x) > 4096 {
                f3 += 1;
            }
        }
    }
    let far3 = copies > 1000 && f3 * 2000 < copies;
    let mut bad = 0usize;
    for i in 0..toks.len() {
        let x = toks.val[i];
        if crate::inflate::tok_kind(x) != crate::inflate::KIND_COPY {
            continue;
        }
        let q = toks.out[i] as usize;
        let l = crate::inflate::copy_len(x) as usize;
        let d = crate::inflate::copy_dist(x) as usize;
        if (l < 258 && q + l < n && out[q + l] == out[q + l - d]) || d > 32506 || (far3 && l == 3 && d > 4096) {
            bad += 1;
        }
    }
    (copies, bad, far3)
}

pub fn closer_matches(dec: &crate::inflate::Decoded, chain: usize) -> usize {
    let toks = &dec.toks;
    let out = &dec.out;
    let n = out.len();
    if n < 3 {
        return 0;
    }
    let h = |p: usize| -> usize { ((out[p] as usize) << 10 ^ (out[p + 1] as usize) << 5 ^ out[p + 2] as usize) & 0x7fff };
    let mut head = vec![u32::MAX; 1 << 15];
    let mut prev = vec![u32::MAX; n];
    let mut ins = 0usize;
    let mut bad = 0usize;
    for i in 0..toks.len() {
        let x = toks.val[i];
        let q = toks.out[i] as usize;
        while ins < q && ins + 2 < n {
            let k = h(ins);
            prev[ins] = head[k];
            head[k] = ins as u32;
            ins += 1;
        }
        if crate::inflate::tok_kind(x) != crate::inflate::KIND_COPY || q + 2 >= n {
            continue;
        }
        let l = crate::inflate::copy_len(x) as usize;
        let d = crate::inflate::copy_dist(x) as usize;
        if d > q {
            continue;
        }
        let mut p = head[h(q)];
        let mut steps = 0;
        while p != u32::MAX && steps < chain {
            let pp = p as usize;
            if q - pp >= d {
                break;
            }
            let mut m = 0;
            while m < l && q + m < n && out[pp + m] == out[q + m] {
                m += 1;
            }
            if m >= l {
                bad += 1;
                break;
            }
            p = prev[pp];
            steps += 1;
        }
    }
    bad
}
