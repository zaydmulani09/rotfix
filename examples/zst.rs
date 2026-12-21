fn main() {
    for f in std::env::args().skip(1) {
        let d = std::fs::read(&f).unwrap();
        let src = rotfix::zstd::Src { data: &d, patches: &[] };
        let mut out = Vec::new();
        let fr = rotfix::zstd::decode_frame(&src, 0, &mut out, false).unwrap();
        println!("{} blocks {} out {} err {:?} end {} of {}", f, fr.blocks.len(), out.len(), fr.err, fr.end, d.len());
    }
}
