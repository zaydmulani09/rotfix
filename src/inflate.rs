use std::sync::OnceLock;

pub const FAST: u32 = 10;
const FAST_MASK: u64 = (1 << FAST) - 1;
const INVALID: u16 = 0xffff;

pub static LEN_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
pub static LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
pub static DIST_BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
pub static DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
static CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Patch {
    pub byte: usize,
    pub xor: u8,
}

pub fn bit_patch(bit: u64) -> Patch {
    Patch { byte: (bit >> 3) as usize, xor: 1u8 << (bit & 7) }
}

pub fn merge_patches(ps: &[Patch]) -> Vec<Patch> {
    let mut v: Vec<Patch> = Vec::new();
    for p in ps {
        if let Some(q) = v.iter_mut().find(|q| q.byte == p.byte) {
            q.xor ^= p.xor;
        } else {
            v.push(*p);
        }
    }
    v.retain(|p| p.xor != 0);
    v.sort_by_key(|p| p.byte);
    v
}

pub fn apply_patches(data: &mut [u8], ps: &[Patch]) {
    for p in ps {
        if p.byte < data.len() {
            data[p.byte] ^= p.xor;
        }
    }
}

pub fn patch_max_bit(ps: &[Patch]) -> u64 {
    ps.iter().map(|p| p.byte as u64 * 8 + 7 - p.xor.leading_zeros() as u64).max().unwrap_or(0)
}

pub fn patch_min_bit(ps: &[Patch]) -> u64 {
    ps.iter().map(|p| p.byte as u64 * 8 + p.xor.trailing_zeros() as u64).min().unwrap_or(u64::MAX)
}

#[derive(Clone, Copy)]
pub struct Reader<'a> {
    pub data: &'a [u8],
    pub patches: &'a [Patch],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8], patches: &'a [Patch]) -> Self {
        Reader { data, patches }
    }
    #[inline(always)]
    pub fn peek(&self, pos: u64) -> u64 {
        let b = (pos >> 3) as usize;
        let mut w = if b + 8 <= self.data.len() {
            u64::from_le_bytes(self.data[b..b + 8].try_into().unwrap())
        } else {
            let mut buf = [0u8; 8];
            if b < self.data.len() {
                let n = self.data.len() - b;
                buf[..n].copy_from_slice(&self.data[b..]);
            }
            u64::from_le_bytes(buf)
        };
        for p in self.patches {
            if p.byte >= b && p.byte < b + 8 {
                w ^= (p.xor as u64) << (8 * (p.byte - b));
            }
        }
        w >> (pos & 7)
    }
    #[inline(always)]
    pub fn bits(&self, pos: u64, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        (self.peek(pos) & ((1u64 << n) - 1)) as u32
    }
    pub fn len_bits(&self) -> u64 {
        self.data.len() as u64 * 8
    }
}

#[derive(Clone)]
pub struct Huff {
    pub fast: Box<[u16; 1 << FAST]>,
    pub count: [u16; 16],
    pub symbols: Vec<u16>,
    pub max: u8,
}

impl Huff {
    pub fn build(lens: &[u8], allow_single: bool, allow_empty: bool) -> Option<Huff> {
        let mut count = [0u16; 16];
        for &l in lens {
            count[l as usize] += 1;
        }
        count[0] = 0;
        let mut max = 0u8;
        for l in 1..16 {
            if count[l] > 0 {
                max = l as u8;
            }
        }
        if max == 0 && !allow_empty {
            return None;
        }
        let mut left: i32 = 1;
        for l in 1..16 {
            left <<= 1;
            left -= count[l] as i32;
            if left < 0 {
                return None;
            }
        }
        if left > 0 && max != 0 && !(allow_single && max == 1) {
            return None;
        }
        let mut offs = [0u16; 16];
        for l in 1..15 {
            offs[l + 1] = offs[l] + count[l];
        }
        let mut symbols = vec![0u16; lens.len()];
        for (s, &l) in lens.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = s as u16;
                offs[l as usize] += 1;
            }
        }
        let mut fast = Box::new([INVALID; 1 << FAST]);
        let mut code: u32 = 0;
        let mut idx = 0usize;
        for l in 1..16u32 {
            for _ in 0..count[l as usize] {
                let sym = symbols[idx];
                idx += 1;
                if l <= FAST {
                    let rev = code.reverse_bits() >> (32 - l);
                    let entry = sym | ((l as u16) << 9);
                    let mut k = rev as usize;
                    while k < (1 << FAST) {
                        fast[k] = entry;
                        k += 1 << l;
                    }
                } else {
                    let rev = (code >> (l - FAST)).reverse_bits() >> (32 - FAST);
                    fast[rev as usize] = 0;
                }
                code += 1;
            }
            code <<= 1;
        }
        Some(Huff { fast, count, symbols, max })
    }

    #[inline(always)]
    pub fn decode(&self, w: u64) -> Option<(u16, u32)> {
        let e = self.fast[(w & FAST_MASK) as usize];
        if e != 0 && e != INVALID {
            return Some((e & 511, (e >> 9) as u32));
        }
        if e == INVALID {
            return None;
        }
        self.slow(w)
    }

    fn slow(&self, w: u64) -> Option<(u16, u32)> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for l in 1..16u32 {
            code |= ((w >> (l - 1)) & 1) as i32;
            let c = self.count[l as usize] as i32;
            if code - c < first {
                return Some((self.symbols[(index + (code - first)) as usize], l));
            }
            index += c;
            first += c;
            first <<= 1;
            code <<= 1;
        }
        None
    }
}

pub struct FixedTables {
    pub lit: Huff,
    pub dist: Huff,
    pub lens: [u8; 320],
}

static FIXED: OnceLock<FixedTables> = OnceLock::new();

pub fn fixed() -> &'static FixedTables {
    FIXED.get_or_init(|| {
        let mut lens = [0u8; 320];
        for i in 0..144 {
            lens[i] = 8;
        }
        for i in 144..256 {
            lens[i] = 9;
        }
        for i in 256..280 {
            lens[i] = 7;
        }
        for i in 280..288 {
            lens[i] = 8;
        }
        for i in 288..320 {
            lens[i] = 5;
        }
        let lit = Huff::build(&lens[..288], false, false).unwrap();
        let dist = Huff::build(&lens[288..320], false, false).unwrap();
        FixedTables { lit, dist, lens }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrKind {
    BadBlockType,
    StoredLen,
    BadCodeLens,
    BadLitLen,
    BadDist,
    DistTooFar,
    Overrun,
    TooLarge,
}

#[derive(Clone, Copy, Debug)]
pub struct DecodeErr {
    pub bit: u64,
    pub kind: ErrKind,
}

pub enum Header {
    Stored { len: u32, data_start: u64 },
    Huff { lit: Huff, dist: Huff, lens: Box<[u8; 320]>, data_start: u64, fixed: bool },
}

pub fn parse_header(r: &Reader, pos: u64) -> Result<(bool, Header), DecodeErr> {
    let lim = r.len_bits();
    if pos + 3 > lim {
        return Err(DecodeErr { bit: pos, kind: ErrKind::Overrun });
    }
    let h = r.bits(pos, 3);
    let last = h & 1 == 1;
    let btype = h >> 1;
    let mut p = pos + 3;
    match btype {
        0 => {
            p = (p + 7) & !7;
            if p + 32 > lim {
                return Err(DecodeErr { bit: p, kind: ErrKind::Overrun });
            }
            let len = r.bits(p, 16);
            let nlen = r.bits(p + 16, 16);
            if len != (!nlen & 0xffff) {
                return Err(DecodeErr { bit: p, kind: ErrKind::StoredLen });
            }
            Ok((last, Header::Stored { len, data_start: p + 32 }))
        }
        1 => {
            let f = fixed();
            Ok((last, Header::Huff { lit: f.lit.clone(), dist: f.dist.clone(), lens: Box::new(f.lens), data_start: p, fixed: true }))
        }
        2 => {
            let hlit = r.bits(p, 5) as usize + 257;
            let hdist = r.bits(p + 5, 5) as usize + 1;
            let hclen = r.bits(p + 10, 4) as usize + 4;
            p += 14;
            if hlit > 286 || hdist > 30 {
                return Err(DecodeErr { bit: p, kind: ErrKind::BadCodeLens });
            }
            let mut cl = [0u8; 19];
            for i in 0..hclen {
                cl[CL_ORDER[i]] = r.bits(p, 3) as u8;
                p += 3;
            }
            let clh = match Huff::build(&cl, false, false) {
                Some(h) => h,
                None => return Err(DecodeErr { bit: p, kind: ErrKind::BadCodeLens }),
            };
            let mut lens = [0u8; 320];
            let mut tmp = [0u8; 320];
            let total = hlit + hdist;
            let mut i = 0;
            while i < total {
                if p > lim {
                    return Err(DecodeErr { bit: p, kind: ErrKind::Overrun });
                }
                let w = r.peek(p);
                let (sym, l) = match clh.decode(w) {
                    Some(x) => x,
                    None => return Err(DecodeErr { bit: p, kind: ErrKind::BadCodeLens }),
                };
                p += l as u64;
                match sym {
                    0..=15 => {
                        tmp[i] = sym as u8;
                        i += 1;
                    }
                    16 => {
                        if i == 0 {
                            return Err(DecodeErr { bit: p, kind: ErrKind::BadCodeLens });
                        }
                        let rep = 3 + r.bits(p, 2) as usize;
                        p += 2;
                        if i + rep > total {
                            return Err(DecodeErr { bit: p, kind: ErrKind::BadCodeLens });
                        }
                        let v = tmp[i - 1];
                        for _ in 0..rep {
                            tmp[i] = v;
                            i += 1;
                        }
                    }
                    17 | 18 => {
                        let (nb, base) = if sym == 17 { (3, 3) } else { (7, 11) };
                        let rep = base + r.bits(p, nb) as usize;
                        p += nb as u64;
                        if i + rep > total {
                            return Err(DecodeErr { bit: p, kind: ErrKind::BadCodeLens });
                        }
                        for _ in 0..rep {
                            tmp[i] = 0;
                            i += 1;
                        }
                    }
                    _ => return Err(DecodeErr { bit: p, kind: ErrKind::BadCodeLens }),
                }
            }
            lens[..hlit].copy_from_slice(&tmp[..hlit]);
            lens[288..288 + hdist].copy_from_slice(&tmp[hlit..total]);
            if lens[256] == 0 {
                return Err(DecodeErr { bit: p, kind: ErrKind::BadCodeLens });
            }
            let lit = match Huff::build(&lens[..288], true, false) {
                Some(h) => h,
                None => return Err(DecodeErr { bit: p, kind: ErrKind::BadCodeLens }),
            };
            let dist = match Huff::build(&lens[288..320], true, true) {
                Some(h) => h,
                None => return Err(DecodeErr { bit: p, kind: ErrKind::BadCodeLens }),
            };
            Ok((last, Header::Huff { lit, dist, lens: Box::new(lens), data_start: p, fixed: false }))
        }
        _ => Err(DecodeErr { bit: pos, kind: ErrKind::BadBlockType }),
    }
}

pub fn tables_from_lens(lens: &[u8; 320]) -> (Huff, Huff) {
    (Huff::build(&lens[..288], true, false).unwrap(), Huff::build(&lens[288..320], true, true).unwrap())
}

#[derive(Clone, Debug)]
pub struct BlockInfo {
    pub start: u64,
    pub data_start: u64,
    pub eob: u64,
    pub end: u64,
    pub btype: u8,
    pub last: bool,
    pub tok_start: u32,
    pub tok_end: u32,
    pub out_start: u64,
    pub out_end: u64,
    pub lens: Option<Box<[u8; 320]>>,
}

pub const KIND_LIT: u32 = 0;
pub const KIND_COPY: u32 = 1;
pub const KIND_RAW: u32 = 2;

#[inline]
pub fn tok_kind(v: u32) -> u32 {
    v >> 30
}
#[inline]
pub fn copy_len(v: u32) -> u32 {
    (v >> 16) & 0x3ff
}
#[inline]
pub fn copy_dist(v: u32) -> u32 {
    v & 0xffff
}
#[inline]
pub fn raw_len(v: u32) -> u32 {
    v & 0x3fff_ffff
}

#[derive(Default)]
pub struct Tokens {
    pub bit: Vec<u32>,
    pub out: Vec<u32>,
    pub val: Vec<u32>,
}

impl Tokens {
    pub fn len(&self) -> usize {
        self.bit.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bit.is_empty()
    }
    #[inline]
    fn push(&mut self, bit: u64, out: usize, val: u32) {
        self.bit.push(bit as u32);
        self.out.push(out as u32);
        self.val.push(val);
    }
    pub fn tok_len(&self, i: usize) -> u32 {
        let v = self.val[i];
        match tok_kind(v) {
            KIND_LIT => 1,
            KIND_COPY => copy_len(v),
            _ => raw_len(v),
        }
    }
    pub fn find_by_out(&self, pos: u64) -> usize {
        let p = pos as u32;
        match self.out.binary_search(&p) {
            Ok(mut i) => {
                while i + 1 < self.out.len() && self.out[i + 1] == p {
                    i += 1;
                }
                i
            }
            Err(i) => i.saturating_sub(1),
        }
    }
    pub fn find_by_bit(&self, bit: u64) -> usize {
        let p = bit as u32;
        match self.bit.binary_search(&p) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        }
    }
}

pub struct Decoded {
    pub out: Vec<u8>,
    pub toks: Tokens,
    pub blocks: Vec<BlockInfo>,
    pub end_bit: u64,
    pub err: Option<DecodeErr>,
}

pub struct DecodeOpts {
    pub record: bool,
    pub max_out: usize,
}

pub fn decode(data: &[u8], start_bit: u64, patches: &[Patch], opts: &DecodeOpts) -> Decoded {
    let r = Reader::new(data, patches);
    let lim = r.len_bits();
    let mut out: Vec<u8> = Vec::new();
    let mut toks = Tokens::default();
    let mut blocks: Vec<BlockInfo> = Vec::new();
    let mut pos = start_bit;
    if lim > (u32::MAX as u64) {
        return Decoded { out, toks, blocks, end_bit: pos, err: Some(DecodeErr { bit: pos, kind: ErrKind::TooLarge }) };
    }
    let rec = opts.record;
    let mut cnt: usize = 0;
    loop {
        let bstart = pos;
        let (last, hdr) = match parse_header(&r, pos) {
            Ok(x) => x,
            Err(e) => return Decoded { out, toks, blocks, end_bit: pos, err: Some(e) },
        };
        let tok_start = cnt as u32;
        let out_start = out.len() as u64;
        match hdr {
            Header::Stored { len, data_start } => {
                if data_start + len as u64 * 8 > lim {
                    blocks.push(BlockInfo { start: bstart, data_start, eob: u64::MAX, end: u64::MAX, btype: 0, last, tok_start, tok_end: tok_start, out_start, out_end: out_start, lens: None });
                    return Decoded { out, toks, blocks, end_bit: pos, err: Some(DecodeErr { bit: lim, kind: ErrKind::Overrun }) };
                }
                let b = (data_start >> 3) as usize;
                let n = len as usize;
                if n > 0 {
                    cnt += 1;
                    if rec {
                        toks.push(data_start, out.len(), (KIND_RAW << 30) | len);
                    }
                }
                let s = out.len();
                out.extend_from_slice(&data[b..b + n]);
                for p in patches {
                    if p.byte >= b && p.byte < b + n {
                        out[s + p.byte - b] ^= p.xor;
                    }
                }
                pos = data_start + len as u64 * 8;
                blocks.push(BlockInfo { start: bstart, data_start, eob: pos, end: pos, btype: 0, last, tok_start, tok_end: cnt as u32, out_start, out_end: out.len() as u64, lens: None });
                if out.len() > opts.max_out {
                    return Decoded { out, toks, blocks, end_bit: pos, err: Some(DecodeErr { bit: pos, kind: ErrKind::TooLarge }) };
                }
            }
            Header::Huff { lit, dist, lens, data_start, fixed } => {
                pos = data_start;
                blocks.push(BlockInfo {
                    start: bstart,
                    data_start,
                    eob: u64::MAX,
                    end: u64::MAX,
                    btype: if fixed { 1 } else { 2 },
                    last,
                    tok_start,
                    tok_end: tok_start,
                    out_start,
                    out_end: out_start,
                    lens: if fixed { None } else { Some(lens) },
                });
                let bi = blocks.len() - 1;
                loop {
                    if pos >= lim {
                        blocks[bi].tok_end = cnt as u32;
                        blocks[bi].out_end = out.len() as u64;
                        return Decoded { out, toks, blocks, end_bit: pos, err: Some(DecodeErr { bit: pos, kind: ErrKind::Overrun }) };
                    }
                    let w = r.peek(pos);
                    let (sym, l) = match lit.decode(w) {
                        Some(x) => x,
                        None => {
                            blocks[bi].tok_end = cnt as u32;
                            blocks[bi].out_end = out.len() as u64;
                            return Decoded { out, toks, blocks, end_bit: pos, err: Some(DecodeErr { bit: pos, kind: ErrKind::BadLitLen }) };
                        }
                    };
                    if sym < 256 {
                        cnt += 1;
                        if rec {
                            toks.push(pos, out.len(), sym as u32);
                        }
                        out.push(sym as u8);
                        pos += l as u64;
                        continue;
                    }
                    if sym == 256 {
                        blocks[bi].eob = pos;
                        pos += l as u64;
                        blocks[bi].end = pos;
                        break;
                    }
                    let li = (sym - 257) as usize;
                    if li >= 29 {
                        blocks[bi].tok_end = cnt as u32;
                        blocks[bi].out_end = out.len() as u64;
                        return Decoded { out, toks, blocks, end_bit: pos, err: Some(DecodeErr { bit: pos, kind: ErrKind::BadLitLen }) };
                    }
                    let tstart = pos;
                    let mut w2 = w >> l;
                    let mut used = l;
                    let eb = LEN_EXTRA[li] as u32;
                    let len = LEN_BASE[li] as u32 + (w2 & ((1 << eb) - 1)) as u32;
                    w2 >>= eb;
                    used += eb;
                    let (ds, dl) = match dist.decode(w2) {
                        Some(x) => x,
                        None => {
                            blocks[bi].tok_end = cnt as u32;
                            blocks[bi].out_end = out.len() as u64;
                            return Decoded { out, toks, blocks, end_bit: tstart, err: Some(DecodeErr { bit: pos + used as u64, kind: ErrKind::BadDist }) };
                        }
                    };
                    if ds >= 30 {
                        blocks[bi].tok_end = cnt as u32;
                        blocks[bi].out_end = out.len() as u64;
                        return Decoded { out, toks, blocks, end_bit: tstart, err: Some(DecodeErr { bit: pos + used as u64, kind: ErrKind::BadDist }) };
                    }
                    w2 >>= dl;
                    used += dl;
                    let db = DIST_EXTRA[ds as usize] as u32;
                    let d = DIST_BASE[ds as usize] as u32 + (w2 & ((1 << db) - 1)) as u32;
                    used += db;
                    if d as usize > out.len() {
                        blocks[bi].tok_end = cnt as u32;
                        blocks[bi].out_end = out.len() as u64;
                        return Decoded { out, toks, blocks, end_bit: tstart, err: Some(DecodeErr { bit: pos + used as u64, kind: ErrKind::DistTooFar }) };
                    }
                    cnt += 1;
                    if rec {
                        toks.push(tstart, out.len(), (KIND_COPY << 30) | (len << 16) | d);
                    }
                    let s = out.len() - d as usize;
                    if d >= len {
                        out.extend_from_within(s..s + len as usize);
                    } else {
                        for k in 0..len as usize {
                            let b = out[s + k];
                            out.push(b);
                        }
                    }
                    pos += used as u64;
                    if out.len() > opts.max_out {
                        blocks[bi].tok_end = cnt as u32;
                        blocks[bi].out_end = out.len() as u64;
                        return Decoded { out, toks, blocks, end_bit: pos, err: Some(DecodeErr { bit: pos, kind: ErrKind::TooLarge }) };
                    }
                }
                blocks[bi].tok_end = cnt as u32;
                blocks[bi].out_end = out.len() as u64;
            }
        }
        if last {
            return Decoded { out, toks, blocks, end_bit: pos, err: None };
        }
    }
}

pub struct ProbeCtx<'a> {
    pub data: &'a [u8],
    pub old: &'a [u8],
    pub toks: &'a Tokens,
    pub blk: &'a BlockInfo,
    pub lit: &'a Huff,
    pub dist: &'a Huff,
    pub fail_bit: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    Resync { tok: u32, out: u64, ntok: u32 },
    PassedFail { pos: u64 },
    Fail,
    NoSync,
}

impl<'a> ProbeCtx<'a> {
    pub fn run(&self, t: usize, patches: &[Patch], max_syms: usize, scratch: &mut Vec<u8>) -> Probe {
        scratch.clear();
        let r = Reader::new(self.data, patches);
        let pmax = patch_max_bit(patches);
        let a = self.toks.out[t] as usize;
        let mut pos = self.toks.bit[t] as u64;
        let mut j = t + 1;
        let tend = self.blk.tok_end as usize;
        let eob = self.blk.eob;
        let lim = r.len_bits();
        let mut ntok: u32 = 0;
        for _ in 0..max_syms {
            if pos > self.fail_bit {
                return Probe::PassedFail { pos };
            }
            if ntok > 0 && pos > pmax {
                while j < tend && (self.toks.bit[j] as u64) < pos {
                    j += 1;
                }
                if j < tend && self.toks.bit[j] as u64 == pos {
                    return Probe::Resync { tok: j as u32, out: self.toks.out[j] as u64, ntok };
                }
                if pos == eob {
                    return Probe::Resync { tok: tend as u32, out: self.blk.out_end, ntok };
                }
            }
            if pos > eob || pos >= lim {
                return Probe::Fail;
            }
            let w = r.peek(pos);
            let (sym, l) = match self.lit.decode(w) {
                Some(x) => x,
                None => return Probe::Fail,
            };
            if sym < 256 {
                scratch.push(sym as u8);
                pos += l as u64;
                ntok += 1;
                continue;
            }
            if sym == 256 {
                return Probe::Fail;
            }
            let li = (sym - 257) as usize;
            if li >= 29 {
                return Probe::Fail;
            }
            let mut w2 = w >> l;
            let mut used = l;
            let eb = LEN_EXTRA[li] as u32;
            let len = LEN_BASE[li] as usize + (w2 & ((1 << eb) - 1)) as usize;
            w2 >>= eb;
            used += eb;
            let (ds, dl) = match self.dist.decode(w2) {
                Some(x) => x,
                None => return Probe::Fail,
            };
            if ds >= 30 {
                return Probe::Fail;
            }
            w2 >>= dl;
            used += dl;
            let db = DIST_EXTRA[ds as usize] as u32;
            let d = DIST_BASE[ds as usize] as usize + (w2 & ((1 << db) - 1)) as usize;
            used += db;
            let np = a + scratch.len();
            if d > np {
                return Probe::Fail;
            }
            for _ in 0..len {
                let src = a + scratch.len() - d;
                let b = if src < a { self.old[src] } else { scratch[src - a] };
                scratch.push(b);
            }
            pos += used as u64;
            ntok += 1;
        }
        Probe::NoSync
    }
    pub fn parse(&self, t: usize, patches: &[Patch], max_syms: usize) -> (Probe, usize) {
        let mut produced = 0usize;
        let r = Reader::new(self.data, patches);
        let pmax = patch_max_bit(patches);
        let a = self.toks.out[t] as usize;
        let mut pos = self.toks.bit[t] as u64;
        let mut j = t + 1;
        let tend = self.blk.tok_end as usize;
        let eob = self.blk.eob;
        let lim = r.len_bits();
        let mut ntok: u32 = 0;
        for _ in 0..max_syms {
            if pos > self.fail_bit {
                return (Probe::PassedFail { pos }, produced);
            }
            if ntok > 0 && pos > pmax {
                while j < tend && (self.toks.bit[j] as u64) < pos {
                    j += 1;
                }
                if j < tend && self.toks.bit[j] as u64 == pos {
                    return (Probe::Resync { tok: j as u32, out: self.toks.out[j] as u64, ntok }, produced);
                }
                if pos == eob {
                    return (Probe::Resync { tok: tend as u32, out: self.blk.out_end, ntok }, produced);
                }
            }
            if pos > eob || pos >= lim {
                return (Probe::Fail, produced);
            }
            let w = r.peek(pos);
            let (sym, l) = match self.lit.decode(w) {
                Some(x) => x,
                None => return (Probe::Fail, produced),
            };
            if sym < 256 {
                produced += 1;
                pos += l as u64;
                ntok += 1;
                continue;
            }
            if sym == 256 {
                return (Probe::Fail, produced);
            }
            let li = (sym - 257) as usize;
            if li >= 29 {
                return (Probe::Fail, produced);
            }
            let mut w2 = w >> l;
            let mut used = l;
            let eb = LEN_EXTRA[li] as u32;
            let len = LEN_BASE[li] as usize + (w2 & ((1 << eb) - 1)) as usize;
            w2 >>= eb;
            used += eb;
            let (ds, dl) = match self.dist.decode(w2) {
                Some(x) => x,
                None => return (Probe::Fail, produced),
            };
            if ds >= 30 {
                return (Probe::Fail, produced);
            }
            w2 >>= dl;
            used += dl;
            let db = DIST_EXTRA[ds as usize] as u32;
            let d = DIST_BASE[ds as usize] as usize + (w2 & ((1 << db) - 1)) as usize;
            used += db;
            let np = a + produced;
            if d > np {
                return (Probe::Fail, produced);
            }
            produced += len;
            pos += used as u64;
            ntok += 1;
        }
        (Probe::NoSync, produced)
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_and_stored() {
        let stored = [0x01u8, 0x03, 0x00, 0xfc, 0xff, b'a', b'b', b'c'];
        let d = decode(&stored, 0, &[], &DecodeOpts { record: true, max_out: 1 << 30 });
        assert!(d.err.is_none());
        assert_eq!(d.out, b"abc");
    }
}
