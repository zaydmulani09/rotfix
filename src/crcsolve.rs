use crate::crc;
use crate::inflate::Patch;
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sol {
    pub patches: Vec<Patch>,
}

pub fn weight(ps: &[Patch]) -> u32 {
    ps.iter().map(|p| p.xor.count_ones()).sum()
}

fn bit_effects_table() -> HashMap<u32, u8> {
    let mut m = HashMap::new();
    for x in 1..256u32 {
        m.insert(crc::byte_effect(x as u8), x as u8);
    }
    m
}

pub fn syndrome(msg: &[u8], stored: u32) -> u32 {
    crc::crc32(msg) ^ stored
}

pub fn solve_window(msg_off: usize, m: usize, s: u32, max_span_bits: u32, max_weight: u32) -> Vec<Sol> {
    let mut out = Vec::new();
    if s == 0 || m == 0 {
        return out;
    }
    let inv32 = crc::x8n(-4);
    let xi8 = crc::x8n(-1);
    let mut u = s;
    for k in 0..m {
        let j = m - 1 - k;
        let p = crc::mul(u, inv32);
        let rp = p.reverse_bits();
        let _ = rp;
        let bytes = p.to_le_bytes();
        let w: u32 = bytes.iter().map(|b| b.count_ones()).sum();
        if w <= max_weight {
            let mut lo = 32u32;
            let mut hi = 0u32;
            for (bi, b) in bytes.iter().enumerate() {
                for bit in 0..8 {
                    if b & (1 << bit) != 0 {
                        let pos = bi as u32 * 8 + bit;
                        lo = lo.min(pos);
                        hi = hi.max(pos);
                    }
                }
            }
            if hi >= lo && hi - lo < max_span_bits {
                let start = j as i64 - 3;
                let mut ps = Vec::new();
                let mut ok = true;
                for (bi, b) in bytes.iter().enumerate() {
                    if *b != 0 {
                        let pos = start + bi as i64;
                        if pos < 0 {
                            ok = false;
                            break;
                        }
                        ps.push(Patch { byte: msg_off + pos as usize, xor: *b });
                    }
                }
                if ok {
                    let sol = Sol { patches: ps };
                    if !out.contains(&sol) {
                        out.push(sol);
                    }
                }
            }
        }
        u = crc::mul(u, xi8);
    }
    out
}

pub fn solve_two(msg_off: usize, m: usize, s: u32, limit: usize) -> Vec<Sol> {
    let mut out = Vec::new();
    if m == 0 || m > (1 << 22) {
        return out;
    }
    let mut tab: HashMap<u32, u32> = HashMap::with_capacity(m * 8);
    let x8 = crc::x8n(1);
    let mut w = crc::ONE;
    let be: Vec<u32> = (0..8).map(crc::bit_effect).collect();
    for k in 0..m {
        let j = (m - 1 - k) as u32;
        for b in 0..8u32 {
            tab.insert(crc::mul(be[b as usize], w), j * 8 + b);
        }
        w = crc::mul(w, x8);
    }
    for (&e, &pos) in tab.iter() {
        if let Some(&p2) = tab.get(&(e ^ s)) {
            if p2 > pos {
                let ps = vec![Patch { byte: msg_off + (pos / 8) as usize, xor: 1 << (pos % 8) }, Patch { byte: msg_off + (p2 / 8) as usize, xor: 1 << (p2 % 8) }];
                out.push(Sol { patches: crate::inflate::merge_patches(&ps) });
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    let _ = bit_effects_table;
    out
}

pub fn crc_field_fix(field_off: usize, s: u32, max_weight: u32) -> Option<Sol> {
    if s != 0 && s.count_ones() <= max_weight {
        let b = s.to_be_bytes();
        let mut ps = Vec::new();
        for i in 0..4 {
            if b[i] != 0 {
                ps.push(Patch { byte: field_off + i, xor: b[i] });
            }
        }
        Some(Sol { patches: ps })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_single_and_double() {
        let mut msg: Vec<u8> = (0..5000u32).map(|i| (i * 7 + 3) as u8).collect();
        let stored = crc::crc32(&msg);
        msg[1234] ^= 0x10;
        let s = syndrome(&msg, stored);
        let sols = solve_window(0, msg.len(), s, 8, 3);
        assert!(sols.iter().any(|x| x.patches == vec![Patch { byte: 1234, xor: 0x10 }]));
        msg[1234] ^= 0x10;
        msg[10] ^= 1;
        msg[4000] ^= 0x80;
        let s = syndrome(&msg, stored);
        let sols = solve_two(0, msg.len(), s, 100);
        assert!(sols.iter().any(|x| x.patches == vec![Patch { byte: 10, xor: 1 }, Patch { byte: 4000, xor: 0x80 }]));
    }
}
