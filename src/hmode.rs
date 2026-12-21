use crate::inflate::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HOut {
    Reject,
    Survive(u64),
    NeedFull,
}

pub struct HCtx<'a> {
    pub data: &'a [u8],
    pub dec: &'a Decoded,
    pub fail_bit: u64,
    pub fail_kind: ErrKind,
    pub max_past: u64,
}

impl<'a> HCtx<'a> {
    pub fn block_start_set(&self, pos: u64) -> bool {
        self.dec.blocks.binary_search_by_key(&pos, |b| b.start).is_ok()
    }

    pub fn probe(&self, bi: usize, start_pos: u64, a: usize, first_tok: usize, patches: &[Patch], scratch: &mut Vec<u8>) -> HOut {
        let r = Reader::new(self.data, patches);
        let lim = r.len_bits();
        let pmax = patch_max_bit(patches);
        let blk = &self.dec.blocks[bi];
        let (mut lit, mut dist) = match blk.btype {
            1 => (fixed().lit.clone(), fixed().dist.clone()),
            2 => match &blk.lens {
                Some(l) => tables_from_lens(l),
                None => return HOut::Reject,
            },
            _ => return HOut::Reject,
        };
        let mut is_last = blk.last;
        let toks = &self.dec.toks;
        let tend = blk.tok_end as usize;
        let mut j = first_tok;
        let mut in_start = true;
        let mut pos = start_pos;
        let mut ntok = 0usize;
        let old = &self.dec.out;
        scratch.clear();
        let stop = self.fail_bit.saturating_add(self.max_past);
        loop {
            if pos >= stop {
                return HOut::Survive(pos);
            }
            if pos >= lim {
                return if pos > self.fail_bit { HOut::Survive(pos) } else { HOut::Reject };
            }
            if in_start && ntok > 0 && pos > pmax && pos < self.fail_bit {
                while j < tend && (toks.bit[j] as u64) < pos {
                    j += 1;
                }
                if j < tend && toks.bit[j] as u64 == pos {
                    let delta = (a + scratch.len()) as i64 - toks.out[j] as i64;
                    return if self.fail_kind == ErrKind::DistTooFar && delta != 0 { HOut::NeedFull } else { HOut::Reject };
                }
                if pos == blk.eob {
                    return HOut::Reject;
                }
            }
            let w = r.peek(pos);
            let (sym, l) = match lit.decode(w) {
                Some(x) => x,
                None => return if pos > self.fail_bit { HOut::Survive(pos) } else { HOut::Reject },
            };
            if sym < 256 {
                scratch.push(sym as u8);
                pos += l as u64;
                ntok += 1;
                continue;
            }
            if sym == 256 {
                pos += l as u64;
                if is_last {
                    return HOut::NeedFull;
                }
                if pos < self.fail_bit && pos > pmax && self.block_start_set(pos) {
                    return HOut::Reject;
                }
                let hp = pos;
                match parse_header(&r, hp) {
                    Ok((last, hdr)) => {
                        is_last = last;
                        in_start = false;
                        match hdr {
                            Header::Stored { len, data_start } => {
                                let b = (data_start >> 3) as usize;
                                if b + len as usize > self.data.len() {
                                    return if pos > self.fail_bit { HOut::Survive(pos) } else { HOut::Reject };
                                }
                                for k in 0..len as usize {
                                    scratch.push((r.peek((b + k) as u64 * 8) & 0xff) as u8);
                                }
                                pos = data_start + len as u64 * 8;
                                if is_last {
                                    return HOut::NeedFull;
                                }
                                let mut guard = 0;
                                loop {
                                    guard += 1;
                                    if guard > 64 {
                                        return HOut::NeedFull;
                                    }
                                    match parse_header(&r, pos) {
                                        Ok((l2, Header::Stored { len, data_start })) => {
                                            let b = (data_start >> 3) as usize;
                                            if b + len as usize > self.data.len() {
                                                return if pos > self.fail_bit { HOut::Survive(pos) } else { HOut::Reject };
                                            }
                                            for k in 0..len as usize {
                                                scratch.push((r.peek((b + k) as u64 * 8) & 0xff) as u8);
                                            }
                                            pos = data_start + len as u64 * 8;
                                            is_last = l2;
                                            if is_last {
                                                return HOut::NeedFull;
                                            }
                                        }
                                        Ok((l2, Header::Huff { lit: l, dist: d, data_start, .. })) => {
                                            lit = l;
                                            dist = d;
                                            pos = data_start;
                                            is_last = l2;
                                            break;
                                        }
                                        Err(_) => return if pos > self.fail_bit { HOut::Survive(pos) } else { HOut::Reject },
                                    }
                                }
                            }
                            Header::Huff { lit: l, dist: d, data_start, .. } => {
                                lit = l;
                                dist = d;
                                pos = data_start;
                            }
                        }
                        continue;
                    }
                    Err(_) => return if pos > self.fail_bit { HOut::Survive(pos) } else { HOut::Reject },
                }
            }
            let li = (sym - 257) as usize;
            if li >= 29 {
                return if pos > self.fail_bit { HOut::Survive(pos) } else { HOut::Reject };
            }
            let mut w2 = w >> l;
            let mut used = l;
            let eb = LEN_EXTRA[li] as u32;
            let len = LEN_BASE[li] as usize + (w2 & ((1 << eb) - 1)) as usize;
            w2 >>= eb;
            used += eb;
            let (ds, dl) = match dist.decode(w2) {
                Some(x) => x,
                None => return if pos > self.fail_bit { HOut::Survive(pos) } else { HOut::Reject },
            };
            if ds >= 30 {
                return if pos > self.fail_bit { HOut::Survive(pos) } else { HOut::Reject };
            }
            w2 >>= dl;
            used += dl;
            let db = DIST_EXTRA[ds as usize] as u32;
            let d = DIST_BASE[ds as usize] as usize + (w2 & ((1 << db) - 1)) as usize;
            used += db;
            if d > a + scratch.len() {
                return if pos > self.fail_bit { HOut::Survive(pos) } else { HOut::Reject };
            }
            for _ in 0..len {
                let src = a + scratch.len() - d;
                let b = if src < a { old[src] } else { scratch[src - a] };
                scratch.push(b);
            }
            if scratch.len() > 1 << 24 {
                return HOut::NeedFull;
            }
            pos += used as u64;
            ntok += 1;
        }
    }
}
