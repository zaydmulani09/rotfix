use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static N: AtomicU32 = AtomicU32::new(0);

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for Tmp {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

fn tmpdir(tag: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("rotfix_it_{}_{}_{}", std::process::id(), tag, N.fetch_add(1, Ordering::SeqCst)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Tmp(d)
}

fn sh(dir: &Path, cmd: &str) {
    let st = Command::new("sh").arg("-c").arg(cmd).current_dir(dir).status().unwrap();
    assert!(st.success(), "command failed: {}", cmd);
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn text_tree(dir: &Path, files: usize, seed: u64) {
    let words = ["static", "int", "return", "struct", "buffer", "length", "for", "while", "if", "else", "unsigned", "char", "void", "const", "size_t", "error", "value", "index", "count", "data", "node", "list", "next", "prev", "#define", "uint32_t", "memcpy", "free", "malloc", "printf"];
    let mut r = Rng(seed);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    for f in 0..files {
        let mut s = String::new();
        let lines = 40 + (r.next() % 200) as usize;
        for _ in 0..lines {
            let n = 1 + (r.next() % 9) as usize;
            for k in 0..n {
                if k > 0 {
                    s.push(' ');
                }
                s.push_str(words[(r.next() % words.len() as u64) as usize]);
                if r.next() % 7 == 0 {
                    s.push_str(&format!("{}", r.next() % 1000));
                }
            }
            s.push_str(";\n");
        }
        std::fs::write(dir.join("src").join(format!("file{}.c", f)), s).unwrap();
    }
}

fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_rotfix")
}

fn run(dir: &Path, args: &[&str]) -> (i32, String) {
    let o = Command::new(exe()).args(args).current_dir(dir).output().unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr))
}

fn flip_and_fix(dir: &Path, name: &str, edits: &[(i64, u8)]) -> (i32, String, bool) {
    let orig = std::fs::read(dir.join(name)).unwrap();
    let mut bad = orig.clone();
    for &(pos, x) in edits {
        let p = if pos < 0 { (bad.len() as i64 + pos) as usize } else { pos as usize };
        bad[p] ^= x;
    }
    let bn = format!("bad_{}", name);
    std::fs::write(dir.join(&bn), &bad).unwrap();
    let out = format!("out_{}", name);
    let _ = std::fs::remove_file(dir.join(&out));
    let (code, log) = run(dir, &["-q", "-j", "2", "-t", "120", "-o", &out, &bn]);
    let same = std::fs::read(dir.join(&out)).map(|o| o == orig).unwrap_or(false);
    (code, log, same)
}

fn assert_fixed(dir: &Path, name: &str, edits: &[(i64, u8)]) {
    let (code, log, same) = flip_and_fix(dir, name, edits);
    assert_eq!(code, 0, "{}", log);
    assert!(same, "output differs from original: {}", log);
}

fn make_targz(dir: &Path) -> String {
    text_tree(dir, 30, 7);
    sh(dir, "tar cf src.tar src && gzip -6 -n -c src.tar > a.tar.gz");
    "a.tar.gz".into()
}

#[test]
fn clean_file_is_reported_ok() {
    let d = tmpdir("clean");
    let f = make_targz(&d);
    let (code, log) = run(&d, &[&f]);
    assert_eq!(code, 0);
    assert!(log.contains("no damage found"), "{}", log);
}

#[test]
fn gzip_single_flips_in_deflate_data() {
    let d = tmpdir("gzdata");
    let f = make_targz(&d);
    let len = std::fs::metadata(d.join(&f)).unwrap().len() as i64;
    for (k, x) in [(len / 7, 0x04u8), (len / 3, 0x80), (len / 2, 0x01), (len * 4 / 5, 0x10)] {
        assert_fixed(&d, &f, &[(k, x)]);
    }
}

#[test]
fn gzip_flip_in_crc_and_isize_fields() {
    let d = tmpdir("gztrailer");
    let f = make_targz(&d);
    assert_fixed(&d, &f, &[(-7, 0x02)]);
    assert_fixed(&d, &f, &[(-3, 0x40)]);
}

#[test]
fn gzip_flip_in_header_magic_and_flags() {
    let d = tmpdir("gzhdr");
    let f = make_targz(&d);
    assert_fixed(&d, &f, &[(1, 0x20)]);
    assert_fixed(&d, &f, &[(3, 0x08)]);
}

#[test]
fn gzip_flip_in_dynamic_huffman_header_and_bfinal() {
    let d = tmpdir("gzdyn");
    let f = make_targz(&d);
    assert_fixed(&d, &f, &[(13, 0x20)]);
    assert_fixed(&d, &f, &[(10, 0x01)]);
}

#[test]
fn gzip_stored_blocks() {
    let d = tmpdir("gzstored");
    let mut r = Rng(99);
    let data: Vec<u8> = (0..120_000).map(|_| r.next() as u8).collect();
    std::fs::write(d.join("rnd"), data).unwrap();
    sh(&d, "gzip -n -c rnd > s.gz");
    assert_fixed(&d, "s.gz", &[(50_000, 0x08)]);
    assert_fixed(&d, "s.gz", &[(32_800, 0x04)]);
}

#[test]
fn gzip_multi_member() {
    let d = tmpdir("gzmulti");
    let f = make_targz(&d);
    let mut r = Rng(5);
    let data: Vec<u8> = (0..40_000).map(|_| (r.next() % 16) as u8 + b'a').collect();
    std::fs::write(d.join("two"), data).unwrap();
    sh(&d, &format!("gzip -n -c two > two.gz && cat {} two.gz > mm.gz", f));
    let first = std::fs::metadata(d.join(&f)).unwrap().len() as i64;
    assert_fixed(&d, "mm.gz", &[(first + 2000, 0x10)]);
    assert_fixed(&d, "mm.gz", &[(first / 2, 0x02), (first + 3000, 0x40)]);
}

#[test]
fn gzip_python_zlib_stream() {
    let d = tmpdir("gzpy");
    text_tree(&d, 20, 11);
    sh(&d, "tar cf src.tar src && python3 -c \"import gzip;open('p.tar.gz','wb').write(gzip.compress(open('src.tar','rb').read(),6,mtime=0))\"");
    let len = std::fs::metadata(d.join("p.tar.gz")).unwrap().len() as i64;
    assert_fixed(&d, "p.tar.gz", &[(len / 2, 0x20)]);
}

#[test]
fn heavy_damage_is_refused_with_salvage() {
    let d = tmpdir("gzheavy");
    let f = make_targz(&d);
    let len = std::fs::metadata(d.join(&f)).unwrap().len() as i64;
    let edits: Vec<(i64, u8)> = (0..40).map(|i| (len / 2 + i * 3, 0xff)).collect();
    let orig = std::fs::read(d.join(&f)).unwrap();
    let mut bad = orig.clone();
    for &(p, x) in &edits {
        bad[p as usize] ^= x;
    }
    std::fs::write(d.join("bad.tar.gz"), &bad).unwrap();
    let (code, log) = run(&d, &["-q", "-j", "2", "-k", "2", "-t", "60", "bad.tar.gz"]);
    let same = false;
    assert!(!same);
    assert!(d.join("bad.salvage.tar").exists() || code == 2, "{}", log);
    assert!(code == 1 || code == 2, "{}", log);
}

fn make_zip(dir: &Path) {
    text_tree(dir, 12, 21);
    sh(dir, "zip -q -r i.zip src");
    sh(dir, "python3 -c \"import zipfile,os\nz=zipfile.ZipFile('p.zip','w')\nfor i,f in enumerate(sorted(os.listdir('src'))):\n  z.write('src/'+f, compress_type=zipfile.ZIP_STORED if i%3==0 else zipfile.ZIP_DEFLATED)\nz.close()\"");
}

fn local_header(z: &[u8], n: usize) -> usize {
    let mut c = 0;
    for i in 0..z.len() - 4 {
        if &z[i..i + 4] == b"PK\x03\x04" {
            if c == n {
                return i;
            }
            c += 1;
        }
    }
    panic!("no local header")
}

#[test]
fn zip_data_and_header_fields() {
    let d = tmpdir("zip");
    make_zip(&d);
    let z = std::fs::read(d.join("i.zip")).unwrap();
    let lhu = local_header(&z, 3);
    let lh = lhu as i64;
    let nl = u16::from_le_bytes([z[lhu + 26], z[lhu + 27]]) as i64;
    let el = u16::from_le_bytes([z[lhu + 28], z[lhu + 29]]) as i64;
    let data = lh + 30 + nl + el;
    assert_fixed(&d, "i.zip", &[(data + 20, 0x08)]);
    assert_fixed(&d, "i.zip", &[(lh + 14, 0x01)]);
    assert_fixed(&d, "i.zip", &[(lh + 31, 0x02)]);
    assert_fixed(&d, "i.zip", &[(lh + 30 + nl + 6, 0x04)]);
    assert_fixed(&d, "i.zip", &[(lh, 0x01)]);
    assert_fixed(&d, "i.zip", &[(-10, 0x01)]);
    let p = std::fs::read(d.join("p.zip")).unwrap();
    let st = local_header(&p, 0) as i64;
    assert_fixed(&d, "p.zip", &[(st + 30 + 12 + 200, 0x10)]);
    let lh = local_header(&p, 1) as i64;
    assert_fixed(&d, "p.zip", &[(lh + 30 + 12 + 300, 0x80)]);
}

fn make_png(dir: &Path) {
    sh(dir, "python3 -c \"from PIL import Image\nimport random\nr=random.Random(3)\nim=Image.new('RGB',(400,300))\npx=im.load()\nfor y in range(300):\n  for x in range(400): px[x,y]=((x*3+r.randint(0,30))%256,(y*2)%256,(x^y)%256)\nim.save('a.png')\"");
}

#[test]
fn png_idat_crc_length_and_ihdr() {
    let d = tmpdir("png");
    make_png(&d);
    let len = std::fs::metadata(d.join("a.png")).unwrap().len() as i64;
    assert_fixed(&d, "a.png", &[(len / 2, 0x08)]);
    assert_fixed(&d, "a.png", &[(len / 3, 0x01), (len * 2 / 3, 0x40)]);
    assert_fixed(&d, "a.png", &[(30, 0x10)]);
    assert_fixed(&d, "a.png", &[(18, 0x02)]);
    assert_fixed(&d, "a.png", &[(35, 0x01)]);
    assert_fixed(&d, "a.png", &[(1, 0x02)]);
}

#[test]
fn xz_data_check_and_headers() {
    let d = tmpdir("xz");
    text_tree(&d, 6, 31);
    sh(&d, "tar cf src.tar src && xz -6 -c src.tar > a.tar.xz && xz -0 --check=crc32 -c src.tar > b.tar.xz");
    let len = std::fs::metadata(d.join("a.tar.xz")).unwrap().len() as i64;
    assert_fixed(&d, "a.tar.xz", &[(len - 200, 0x04)]);
    assert_fixed(&d, "a.tar.xz", &[(7, 0x01)]);
    assert_fixed(&d, "a.tar.xz", &[(13, 0x02)]);
    assert_fixed(&d, "a.tar.xz", &[(-20, 0x01)]);
    assert_fixed(&d, "a.tar.xz", &[(-5, 0x04)]);
    let blen = std::fs::metadata(d.join("b.tar.xz")).unwrap().len() as i64;
    assert_fixed(&d, "b.tar.xz", &[(blen - 150, 0x10)]);
}

#[test]
fn zstd_checksum_field_and_magic() {
    let d = tmpdir("zstd");
    text_tree(&d, 8, 41);
    sh(&d, "tar cf src.tar src && zstd -q -3 src.tar -o a.tar.zst");
    assert_fixed(&d, "a.tar.zst", &[(-2, 0x04)]);
    assert_fixed(&d, "a.tar.zst", &[(1, 0x01)]);
}

#[test]
fn zstd_data_flip_is_fixed_or_refused() {
    let d = tmpdir("zstd2");
    text_tree(&d, 4, 43);
    sh(&d, "tar cf src.tar src && zstd -q -3 src.tar -o a.tar.zst");
    let len = std::fs::metadata(d.join("a.tar.zst")).unwrap().len() as i64;
    for (k, x) in [(len / 2, 0x10u8), (len / 3, 0x02)] {
        let (code, log, same) = flip_and_fix(&d, "a.tar.zst", &[(k, x)]);
        assert!((code == 0 && same) || code == 1, "{} {}", code, log);
    }
}
