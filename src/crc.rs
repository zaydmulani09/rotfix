use std::sync::OnceLock;

pub const POLY: u32 = 0xedb8_8320;
pub const ONE: u32 = 0x8000_0000;
pub const ORDER: u64 = 0xffff_ffff;

pub struct Tables {
    pub t: [[u32; 256]; 8],
    pub x8: [u32; 4096],
    pub xinv8: [u32; 4096],
}

static TABLES: OnceLock<Box<Tables>> = OnceLock::new();

pub fn tables() -> &'static Tables {
    TABLES.get_or_init(|| {
        let mut t = [[0u32; 256]; 8];
        for i in 0..256u32 {
            let mut c = i;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            }
            t[0][i as usize] = c;
        }
        for i in 0..256 {
            for k in 1..8 {
                let p = t[k - 1][i];
                t[k][i] = (p >> 8) ^ t[0][(p & 0xff) as usize];
            }
        }
        let mut tb = Box::new(Tables { t, x8: [0; 4096], xinv8: [0; 4096] });
        let x8 = slow_mul(ONE >> 8, ONE);
        let xi8 = slow_pow(ONE >> 1, ORDER - 8);
        let mut a = ONE;
        let mut b = ONE;
        for i in 0..4096 {
            tb.x8[i] = a;
            tb.xinv8[i] = b;
            a = slow_mul(a, x8);
            b = slow_mul(b, xi8);
        }
        tb
    })
}

fn slow_mul(a: u32, mut b: u32) -> u32 {
    let mut m = ONE;
    let mut p = 0u32;
    loop {
        if a & m != 0 {
            p ^= b;
            if a & (m - 1) == 0 {
                break;
            }
        }
        m >>= 1;
        if m == 0 {
            break;
        }
        b = if b & 1 != 0 { (b >> 1) ^ POLY } else { b >> 1 };
    }
    p
}

fn slow_pow(mut a: u32, mut e: u64) -> u32 {
    let mut r = ONE;
    while e > 0 {
        if e & 1 != 0 {
            r = slow_mul(r, a);
        }
        a = slow_mul(a, a);
        e >>= 1;
    }
    r
}

#[inline]
pub fn zero4(v: u32) -> u32 {
    let t = &tables().t;
    t[3][(v & 0xff) as usize] ^ t[2][((v >> 8) & 0xff) as usize] ^ t[1][((v >> 16) & 0xff) as usize] ^ t[0][(v >> 24) as usize]
}

#[inline]
pub fn zero1(v: u32) -> u32 {
    (v >> 8) ^ tables().t[0][(v & 0xff) as usize]
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq", enable = "sse2")]
unsafe fn clmul(a: u32, b: u32) -> u64 {
    use std::arch::x86_64::*;
    let x = _mm_cvtsi64_si128(a as i64);
    let y = _mm_cvtsi64_si128(b as i64);
    let r = _mm_clmulepi64_si128(x, y, 0);
    _mm_cvtsi128_si64(r) as u64
}

static HAS_CLMUL: OnceLock<bool> = OnceLock::new();

#[inline]
fn has_clmul() -> bool {
    *HAS_CLMUL.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            std::is_x86_feature_detected!("pclmulqdq")
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    })
}

#[inline]
pub fn mul(a: u32, b: u32) -> u32 {
    if a == 0 || b == 0 {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if has_clmul() {
            let p = unsafe { clmul(a, b) } << 1;
            return ((p >> 32) as u32) ^ zero4(p as u32);
        }
    }
    slow_mul(a, b)
}

pub fn pow(mut a: u32, mut e: u64) -> u32 {
    let mut r = ONE;
    while e > 0 {
        if e & 1 != 0 {
            r = mul(r, a);
        }
        a = mul(a, a);
        e >>= 1;
    }
    r
}

pub fn xpow(e: i64) -> u32 {
    let k = e.rem_euclid(ORDER as i64) as u64;
    pow(ONE >> 1, k)
}

pub fn x8n(n: i64) -> u32 {
    if (0..4096).contains(&n) {
        return tables().x8[n as usize];
    }
    if n < 0 && n > -4096 {
        return tables().xinv8[(-n) as usize];
    }
    xpow(8 * n)
}

pub fn inverse(a: u32) -> u32 {
    pow(a, ORDER - 1)
}

pub fn update_raw(mut c: u32, data: &[u8]) -> u32 {
    let t = &tables().t;
    let mut chunks = data.chunks_exact(8);
    for ch in &mut chunks {
        let lo = c ^ u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
        let hi = u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]);
        c = t[7][(lo & 0xff) as usize]
            ^ t[6][((lo >> 8) & 0xff) as usize]
            ^ t[5][((lo >> 16) & 0xff) as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][(hi & 0xff) as usize]
            ^ t[2][((hi >> 8) & 0xff) as usize]
            ^ t[1][((hi >> 16) & 0xff) as usize]
            ^ t[0][(hi >> 24) as usize];
    }
    for &b in chunks.remainder() {
        c = (c >> 8) ^ t[0][((c ^ b as u32) & 0xff) as usize];
    }
    c
}

pub fn crc32(data: &[u8]) -> u32 {
    !update_raw(!0, data)
}

pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    !update_raw(!crc, data)
}

pub fn raw(data: &[u8]) -> u32 {
    update_raw(0, data)
}

pub fn len_const_exact(n: u64) -> u32 {
    let e = ((n as u128 * 8) % ORDER as u128) as u64;
    mul(pow(ONE >> 1, e), 0xffff_ffff) ^ 0xffff_ffff
}

pub fn raw_from_crc(crc: u32, n: u64) -> u32 {
    crc ^ len_const_exact(n)
}

pub fn combine(crc1: u32, crc2: u32, len2: u64) -> u32 {
    let e = ((len2 as u128 * 8) % ORDER as u128) as u64;
    mul(pow(ONE >> 1, e), crc1) ^ crc2
}

#[inline]
pub fn byte_effect(v: u8) -> u32 {
    tables().t[0][v as usize]
}

#[inline]
pub fn bit_effect(bit_in_byte: u32) -> u32 {
    tables().t[0][1usize << bit_in_byte]
}

pub fn popcount_ok(v: u32, k: u32) -> bool {
    v.count_ones() <= k
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mul_matches_slow() {
        let mut s = 12345u32;
        for _ in 0..2000 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            let a = s;
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            let b = s;
            assert_eq!(mul(a, b), slow_mul(a, b));
        }
    }
    #[test]
    fn crc_known() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
    #[test]
    fn linearity() {
        let a = b"hello world, this is a crc test".to_vec();
        let mut b = a.clone();
        b[5] ^= 0x10;
        let d = crc32(&a) ^ crc32(&b);
        let w = x8n((a.len() - 1 - 5) as i64);
        assert_eq!(d, mul(byte_effect(0x10), w));
        let n = a.len() as u64;
        assert_eq!(raw(&a), raw_from_crc(crc32(&a), n));
        assert_eq!(x8n(-3), xpow(-24));
        assert_eq!(mul(x8n(5), x8n(-5)), ONE);
        assert_eq!(combine(crc32(&a[..10]), crc32(&a[10..]), (n - 10)), crc32(&a));
        assert_eq!(mul(inverse(0x1234_5678), 0x1234_5678), ONE);
    }
}
