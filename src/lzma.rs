use crate::inflate::Patch;

const NUM_STATES: usize = 12;
const POS_STATES_MAX: usize = 16;
const END_POS_MODEL: usize = 14;
const FULL_DISTANCES: usize = 128;
const ALIGN_BITS: usize = 4;
const LEN_LOW: usize = 8;
const LEN_MID: usize = 8;
const LEN_HIGH: usize = 256;

const IS_MATCH: usize = 0;
const IS_REP: usize = IS_MATCH + NUM_STATES * POS_STATES_MAX;
const IS_REP_G0: usize = IS_REP + NUM_STATES;
const IS_REP_G1: usize = IS_REP_G0 + NUM_STATES;
const IS_REP_G2: usize = IS_REP_G1 + NUM_STATES;
const IS_REP0_LONG: usize = IS_REP_G2 + NUM_STATES;
const POS_SLOT: usize = IS_REP0_LONG + NUM_STATES * POS_STATES_MAX;
const SPEC_POS: usize = POS_SLOT + 4 * 64;
const ALIGN: usize = SPEC_POS + FULL_DISTANCES - END_POS_MODEL;
const LEN_CODER: usize = ALIGN + (1 << ALIGN_BITS);
const LEN_SIZE: usize = 2 + POS_STATES_MAX * LEN_LOW + POS_STATES_MAX * LEN_MID + LEN_HIGH;
const REP_LEN_CODER: usize = LEN_CODER + LEN_SIZE;
const LITERAL: usize = REP_LEN_CODER + LEN_SIZE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Props {
    pub lc: u32,
    pub lp: u32,
    pub pb: u32,
}

impl Props {
    pub fn from_byte(b: u8) -> Option<Props> {
        if b >= 225 {
            return None;
        }
        let b = b as u32;
        let p = Props { lc: b % 9, lp: (b / 9) % 5, pb: b / 45 };
        if p.lc + p.lp > 4 {
            return None;
        }
        Some(p)
    }
}

#[derive(Clone)]
pub struct State {
    pub probs: Vec<u16>,
    pub state: usize,
    pub reps: [u32; 4],
    pub props: Props,
}

impl State {
    pub fn new(props: Props) -> State {
        let n = LITERAL + (0x300usize << (props.lc + props.lp));
        State { probs: vec![1024; n], state: 0, reps: [0; 4], props }
    }
    pub fn reset(&mut self) {
        for p in self.probs.iter_mut() {
            *p = 1024;
        }
        self.state = 0;
        self.reps = [0; 4];
    }
}

pub struct Src<'a> {
    pub data: &'a [u8],
    pub patches: &'a [Patch],
}

impl<'a> Src<'a> {
    #[inline(always)]
    fn byte(&self, i: usize) -> u8 {
        let mut b = if i < self.data.len() { self.data[i] } else { 0 };
        for p in self.patches {
            if p.byte == i {
                b ^= p.xor;
            }
        }
        b
    }
}

struct Rc {
    range: u32,
    code: u32,
    pos: usize,
    end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzErr {
    Data,
    Overrun,
    Dist,
    Size,
    Finish,
}

pub struct Snap {
    pub in_pos: usize,
    pub out_len: usize,
    pub range: u32,
    pub code: u32,
    pub st: State,
}

pub fn decode_chunk(src: &Src, start: usize, packed: usize, unpacked: usize, st: &mut State, out: &mut Vec<u8>, dict_start: usize, dict_size: usize, snaps: Option<(&mut Vec<Snap>, usize)>) -> Result<(), LzErr> {
    if packed < 5 || src.byte(start) != 0 {
        return Err(LzErr::Data);
    }
    let mut rc = Rc { range: 0xffff_ffff, code: 0, pos: start + 1, end: start + packed };
    for _ in 0..4 {
        rc.code = (rc.code << 8) | src.byte(rc.pos) as u32;
        rc.pos += 1;
    }
    decode_from(src, &mut rc, st, out, out.len() + unpacked, dict_start, dict_size, snaps)
}

pub fn resume_chunk(src: &Src, snap: &Snap, end: usize, target_out: usize, out: &mut Vec<u8>, dict_start: usize, dict_size: usize) -> Result<State, LzErr> {
    let mut st = snap.st.clone();
    let mut rc = Rc { range: snap.range, code: snap.code, pos: snap.in_pos, end };
    out.truncate(snap.out_len);
    decode_from(src, &mut rc, &mut st, out, target_out, dict_start, dict_size, None)?;
    Ok(st)
}

#[inline(always)]
fn norm(src: &Src, rc: &mut Rc) -> Result<(), LzErr> {
    if rc.range < (1 << 24) {
        if rc.pos >= rc.end {
            return Err(LzErr::Overrun);
        }
        rc.range <<= 8;
        rc.code = (rc.code << 8) | src.byte(rc.pos) as u32;
        rc.pos += 1;
    }
    Ok(())
}

#[inline(always)]
fn bit(src: &Src, rc: &mut Rc, p: &mut u16) -> Result<u32, LzErr> {
    norm(src, rc)?;
    let bound = (rc.range >> 11) * (*p as u32);
    if rc.code < bound {
        rc.range = bound;
        *p += (2048 - *p) >> 5;
        Ok(0)
    } else {
        rc.range -= bound;
        rc.code -= bound;
        *p -= *p >> 5;
        Ok(1)
    }
}

#[inline(always)]
fn direct(src: &Src, rc: &mut Rc, n: u32) -> Result<u32, LzErr> {
    let mut r = 0u32;
    for _ in 0..n {
        norm(src, rc)?;
        rc.range >>= 1;
        let t = if rc.code >= rc.range { 1 } else { 0 };
        if t == 1 {
            rc.code -= rc.range;
        }
        r = (r << 1) | t;
    }
    Ok(r)
}

fn tree(src: &Src, rc: &mut Rc, probs: &mut [u16], base: usize, bits: u32) -> Result<u32, LzErr> {
    let mut m = 1usize;
    for _ in 0..bits {
        m = (m << 1) | bit(src, rc, &mut probs[base + m])? as usize;
    }
    Ok((m - (1 << bits)) as u32)
}

fn rtree(src: &Src, rc: &mut Rc, probs: &mut [u16], base: usize, bits: u32) -> Result<u32, LzErr> {
    let mut m = 1usize;
    let mut r = 0u32;
    for i in 0..bits {
        let b = bit(src, rc, &mut probs[base + m])?;
        m = (m << 1) | b as usize;
        r |= b << i;
    }
    Ok(r)
}

fn len(src: &Src, rc: &mut Rc, probs: &mut [u16], base: usize, ps: usize) -> Result<u32, LzErr> {
    if bit(src, rc, &mut probs[base])? == 0 {
        return Ok(tree(src, rc, probs, base + 2 + ps * LEN_LOW, 3)?);
    }
    if bit(src, rc, &mut probs[base + 1])? == 0 {
        return Ok(8 + tree(src, rc, probs, base + 2 + POS_STATES_MAX * LEN_LOW + ps * LEN_MID, 3)?);
    }
    Ok(16 + tree(src, rc, probs, base + 2 + POS_STATES_MAX * (LEN_LOW + LEN_MID), 8)?)
}

#[allow(clippy::too_many_arguments)]
fn decode_from(src: &Src, rc: &mut Rc, st: &mut State, out: &mut Vec<u8>, target: usize, dict_start: usize, dict_size: usize, mut snaps: Option<(&mut Vec<Snap>, usize)>) -> Result<(), LzErr> {
    let lc = st.props.lc;
    let lp_mask = (1usize << st.props.lp) - 1;
    let pb_mask = (1usize << st.props.pb) - 1;
    let mut next_snap = snaps.as_ref().map(|s| rc.pos + s.1).unwrap_or(usize::MAX);
    while out.len() < target {
        if rc.pos >= next_snap {
            if let Some((v, every)) = snaps.as_mut() {
                v.push(Snap { in_pos: rc.pos, out_len: out.len(), range: rc.range, code: rc.code, st: st.clone() });
                next_snap = rc.pos + *every;
            }
        }
        let pos = out.len() - dict_start;
        let ps = pos & pb_mask;
        let s = st.state;
        let probs = &mut st.probs;
        if bit(src, rc, &mut probs[IS_MATCH + (s << 4) + ps])? == 0 {
            let prev = if out.len() > dict_start { out[out.len() - 1] as usize } else { 0 };
            let lit_state = ((pos & lp_mask) << lc) + (prev >> (8 - lc));
            let base = LITERAL + 0x300 * lit_state;
            let mut sym = 1usize;
            if s >= 7 {
                let rep0 = st.reps[0] as usize + 1;
                if rep0 > pos {
                    return Err(LzErr::Dist);
                }
                let mut mb = out[out.len() - rep0] as usize;
                while sym < 0x100 {
                    let mbit = (mb >> 7) & 1;
                    mb <<= 1;
                    let b = bit(src, rc, &mut probs[base + ((1 + mbit) << 8) + sym])? as usize;
                    sym = (sym << 1) | b;
                    if mbit != b {
                        break;
                    }
                }
            }
            while sym < 0x100 {
                sym = (sym << 1) | bit(src, rc, &mut probs[base + sym])? as usize;
            }
            out.push((sym - 0x100) as u8);
            st.state = if s < 4 { 0 } else if s < 10 { s - 3 } else { s - 6 };
            continue;
        }
        let l;
        if bit(src, rc, &mut probs[IS_REP + s])? == 1 {
            if pos == 0 {
                return Err(LzErr::Data);
            }
            if bit(src, rc, &mut probs[IS_REP_G0 + s])? == 0 {
                if bit(src, rc, &mut probs[IS_REP0_LONG + (s << 4) + ps])? == 0 {
                    let rep0 = st.reps[0] as usize + 1;
                    if rep0 > pos {
                        return Err(LzErr::Dist);
                    }
                    let b = out[out.len() - rep0];
                    out.push(b);
                    st.state = if s < 7 { 9 } else { 11 };
                    continue;
                }
            } else {
                let d;
                if bit(src, rc, &mut probs[IS_REP_G1 + s])? == 0 {
                    d = st.reps[1];
                } else {
                    if bit(src, rc, &mut probs[IS_REP_G2 + s])? == 0 {
                        d = st.reps[2];
                    } else {
                        d = st.reps[3];
                        st.reps[3] = st.reps[2];
                    }
                    st.reps[2] = st.reps[1];
                }
                st.reps[1] = st.reps[0];
                st.reps[0] = d;
            }
            l = len(src, rc, &mut st.probs, REP_LEN_CODER, ps)?;
            st.state = if s < 7 { 8 } else { 11 };
        } else {
            st.reps[3] = st.reps[2];
            st.reps[2] = st.reps[1];
            st.reps[1] = st.reps[0];
            l = len(src, rc, &mut st.probs, LEN_CODER, ps)?;
            st.state = if s < 7 { 7 } else { 10 };
            let ls = (l.min(3)) as usize;
            let slot = tree(src, rc, &mut st.probs, POS_SLOT + ls * 64, 6)?;
            let dist;
            if slot < 4 {
                dist = slot;
            } else {
                let nd = (slot >> 1) - 1;
                let mut d = (2 | (slot & 1)) << nd;
                if (slot as usize) < END_POS_MODEL {
                    d += rtree(src, rc, &mut st.probs, SPEC_POS + d as usize - slot as usize - 1, nd)?;
                } else {
                    d += direct(src, rc, nd - ALIGN_BITS as u32)? << ALIGN_BITS;
                    d += rtree(src, rc, &mut st.probs, ALIGN - 1, ALIGN_BITS as u32)?;
                }
                dist = d;
            }
            if dist == 0xffff_ffff {
                return Err(LzErr::Data);
            }
            st.reps[0] = dist;
        }
        let rep0 = st.reps[0] as usize + 1;
        if rep0 > pos || rep0 > dict_size {
            return Err(LzErr::Dist);
        }
        let n = (l as usize + 2).min(target - out.len());
        if (l as usize + 2) > target - out.len() + 0 && out.len() + (l as usize + 2) > target {
            return Err(LzErr::Size);
        }
        let s0 = out.len() - rep0;
        for k in 0..n {
            let b = out[s0 + k];
            out.push(b);
        }
    }
    if rc.pos != rc.end {
        norm(src, rc)?;
        if rc.pos != rc.end {
            return Err(LzErr::Finish);
        }
    }
    if rc.code != 0 {
        return Err(LzErr::Finish);
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct Chunk {
    pub off: usize,
    pub data: usize,
    pub kind: u8,
    pub reset: u8,
    pub packed: usize,
    pub unpacked: usize,
    pub out_start: usize,
}

pub struct L2 {
    pub chunks: Vec<Chunk>,
    pub states: Vec<Option<State>>,
    pub out: Vec<u8>,
    pub end: usize,
    pub err: Option<(usize, LzErr)>,
}

pub fn decode_lzma2(src: &Src, start: usize, dict_size: usize, keep_states: bool) -> L2 {
    let mut out: Vec<u8> = Vec::new();
    let mut chunks = Vec::new();
    let mut states = Vec::new();
    let mut st: Option<State> = None;
    let mut p = start;
    let mut dict_start = 0usize;
    let mut need_dict_reset = true;
    loop {
        let c = src.byte(p);
        if p >= src.data.len() {
            return L2 { chunks, states, out, end: p, err: Some((p, LzErr::Overrun)) };
        }
        if c == 0 {
            return L2 { chunks, states, out, end: p + 1, err: None };
        }
        if c == 1 || c == 2 {
            if c == 2 && need_dict_reset {
                return L2 { chunks, states, out, end: p, err: Some((p, LzErr::Data)) };
            }
            if c == 1 {
                dict_start = out.len();
                need_dict_reset = false;
            }
            let n = ((src.byte(p + 1) as usize) << 8 | src.byte(p + 2) as usize) + 1;
            if p + 3 + n > src.data.len() {
                return L2 { chunks, states, out, end: p, err: Some((p, LzErr::Overrun)) };
            }
            chunks.push(Chunk { off: p, data: p + 3, kind: c, reset: 0, packed: n, unpacked: n, out_start: out.len() });
            states.push(None);
            for k in 0..n {
                out.push(src.byte(p + 3 + k));
            }
            p += 3 + n;
            continue;
        }
        if c < 0x80 {
            return L2 { chunks, states, out, end: p, err: Some((p, LzErr::Data)) };
        }
        let reset = (c >> 5) & 3;
        let unpacked = ((((c & 0x1f) as usize) << 16) | (src.byte(p + 1) as usize) << 8 | src.byte(p + 2) as usize) + 1;
        let packed = ((src.byte(p + 3) as usize) << 8 | src.byte(p + 4) as usize) + 1;
        let mut q = p + 5;
        if reset == 3 {
            dict_start = out.len();
            need_dict_reset = false;
        } else if need_dict_reset {
            return L2 { chunks, states, out, end: p, err: Some((p, LzErr::Data)) };
        }
        if reset >= 2 {
            let props = match Props::from_byte(src.byte(q)) {
                Some(x) => x,
                None => return L2 { chunks, states, out, end: p, err: Some((p, LzErr::Data)) },
            };
            q += 1;
            st = Some(State::new(props));
        } else if reset == 1 {
            match st.as_mut() {
                Some(s) => s.reset(),
                None => return L2 { chunks, states, out, end: p, err: Some((p, LzErr::Data)) },
            }
        }
        let s = match st.as_mut() {
            Some(s) => s,
            None => return L2 { chunks, states, out, end: p, err: Some((p, LzErr::Data)) },
        };
        if q + packed > src.data.len() {
            return L2 { chunks, states, out, end: p, err: Some((p, LzErr::Overrun)) };
        }
        let ch = Chunk { off: p, data: q, kind: c, reset, packed, unpacked, out_start: out.len() };
        states.push(if keep_states { Some(s.clone()) } else { None });
        chunks.push(ch);
        if let Err(e) = decode_chunk(src, q, packed, unpacked, s, &mut out, dict_start, dict_size, None) {
            return L2 { chunks, states, out, end: p, err: Some((p, e)) };
        }
        p = q + packed;
    }
}

pub fn dict_size_from(b: u8) -> Option<usize> {
    if b > 40 {
        return None;
    }
    if b == 40 {
        return Some(u32::MAX as usize);
    }
    Some(((2 | (b as usize & 1)) << (b as usize / 2 + 11)) as usize)
}
