use rotfix::inflate::*;
fn main() {
    for f in std::env::args().skip(1) {
        let d = std::fs::read(&f).unwrap();
        let h = rotfix::gzip::parse_header(&d, 0).unwrap();
        let dec = decode(&d[h.len..], 0, &[], &DecodeOpts { record: true, max_out: 1 << 34 });
        let out = &dec.out;
        let n = out.len();
        let (mut far3, mut maxd, mut nonmax, mut copies) = (0, 0, 0, 0);
        for i in 0..dec.toks.len() {
            let v = dec.toks.val[i];
            if tok_kind(v) != KIND_COPY { continue; }
            copies += 1;
            let q = dec.toks.out[i] as usize;
            let l = copy_len(v) as usize;
            let dd = copy_dist(v) as usize;
            if l == 3 && dd > 4096 { far3 += 1; }
            if dd > 32506 { maxd += 1; }
            if l < 258 && q + l < n && out[q + l] == out[q + l - dd] { nonmax += 1; }
        }
        println!("{} copies {} far3 {} maxd {} nonmax {}", f, copies, far3, maxd, nonmax);
    }
}
