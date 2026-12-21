use rotfix::inflate::*;
fn main() {
    for f in std::env::args().skip(1) {
        let d = std::fs::read(&f).unwrap();
        let h = rotfix::gzip::parse_header(&d, 0).unwrap();
        let dec = decode(&d[h.len..], 0, &[], &DecodeOpts { record: true, max_out: 1 << 34 });
        let c: Vec<u32> = dec.blocks.iter().map(|b| b.tok_end - b.tok_start).collect();
        println!("{} {:?}", f, &c);
    }
}
