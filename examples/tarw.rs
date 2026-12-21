use rotfix::inflate::*;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let d = std::fs::read(&a[1]).unwrap();
    let h = rotfix::gzip::parse_header(&d, 0).unwrap();
    let dec = decode(&d[h.len..], 0, &[], &DecodeOpts { record: true, max_out: 1 << 34 });
    for b in a[2..].iter() {
        let bit: u64 = b.parse::<u64>().unwrap() - h.len as u64 * 8;
        let t = dec.toks.find_by_bit(bit);
        println!("bit {} -> tok {} out {}", bit, t, dec.toks.out[t]);
    }
    let (is, mem) = rotfix::localize::tar_issues(&dec.out);
    println!("members {}", mem.len());
    for i in is { println!("issue {}..{} shift {:?}", i.from, i.to, i.shift); }
}
