use rotfix::deflate::Cfg;
use rotfix::report::{FileReport, Status};
use rotfix::ui;
use std::path::{Path, PathBuf};
use std::process::exit;

const USAGE: &str = "rotfix: repair bit-rotted compressed files using the checksums already inside them

usage: rotfix [options] FILE

options:
  -o, --output PATH   write the repaired file here (default: FILE with .fixed before the extension)
  -n, --dry-run       find the fix but do not write anything
  -k, --max-flips N   largest number of flipped bits to search for (default 4)
  -b, --burst N       also try bursts up to N bits long in the whole-file scan (default 1)
  -j, --threads N     worker threads (default: all cores)
  -f, --format F      force the format: gzip, zip, png, xz, zstd, bzip2
  -t, --time-limit S  stop searching after S seconds (default 900)
  -q, --quiet         no progress output
      --no-salvage    do not write a salvage file when repair fails
  -h, --help          this text

exit status: 0 clean or repaired, 1 unrepairable, 2 ambiguous, 3 usage or I/O error";

fn default_out(p: &Path, tag: &str) -> PathBuf {
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let lower = name.to_lowercase();
    let multi = [".tar.gz", ".tar.xz", ".tar.zst", ".tar.bz2"];
    let mut stem = name.clone();
    let mut ext = String::new();
    if let Some(m) = multi.iter().find(|m| lower.ends_with(*m)) {
        stem = name[..name.len() - m.len()].to_string();
        ext = name[name.len() - m.len()..].to_string();
    } else if let Some(i) = name.rfind('.') {
        if i > 0 {
            stem = name[..i].to_string();
            ext = name[i..].to_string();
        }
    }
    p.with_file_name(format!("{}.{}{}", stem, tag, ext))
}

fn raw_salvage_name(p: &Path) -> PathBuf {
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let lower = name.to_lowercase();
    for (ext, rep) in [(".tar.gz", ".salvage.tar"), (".tgz", ".salvage.tar"), (".tar.xz", ".salvage.tar"), (".tar.zst", ".salvage.tar"), (".gz", ".salvage"), (".xz", ".salvage"), (".zst", ".salvage")] {
        if lower.ends_with(ext) {
            return p.with_file_name(format!("{}{}", &name[..name.len() - ext.len()], rep));
        }
    }
    p.with_file_name(format!("{}.salvage", name))
}

pub fn detect(data: &[u8], path: &Path) -> Option<&'static str> {
    let ext = path.to_string_lossy().to_lowercase();
    let near = |sig: &[u8]| -> bool {
        if data.len() < sig.len() {
            return false;
        }
        let d: u32 = sig.iter().zip(data.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
        d <= 2
    };
    if near(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        return Some("png");
    }
    if near(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        return Some("xz");
    }
    if near(&[0x28, 0xb5, 0x2f, 0xfd]) && !ext.ends_with(".gz") {
        return Some("zstd");
    }
    if near(&[b'B', b'Z', b'h']) && data.len() > 3 && (b'1'..=b'9').contains(&data[3]) {
        return Some("bzip2");
    }
    if near(&[0x1f, 0x8b, 0x08]) {
        return Some("gzip");
    }
    if near(b"PK\x03\x04") || ext.ends_with(".zip") || ext.ends_with(".jar") || ext.ends_with(".docx") {
        return Some("zip");
    }
    if ext.ends_with(".gz") || ext.ends_with(".tgz") {
        return Some("gzip");
    }
    if ext.ends_with(".png") {
        return Some("png");
    }
    if ext.ends_with(".xz") {
        return Some("xz");
    }
    if ext.ends_with(".zst") {
        return Some("zstd");
    }
    if ext.ends_with(".bz2") {
        return Some("bzip2");
    }
    None
}

pub fn run(format: &str, data: &[u8], cfg: &Cfg) -> FileReport {
    match format {
        "gzip" => rotfix::gzip::repair(data, cfg),
        "png" => rotfix::png::repair(data, cfg),
        "zip" => rotfix::zip::repair(data, cfg),
        "xz" => rotfix::xz::repair(data, cfg),
        "zstd" => rotfix::zstd::repair(data, cfg),
        _ => {
            let mut r = FileReport::new(format);
            r.status = Status::Failed;
            r.notes.push(format!("format {} is detected but repair is not implemented (bzip2recover can split out the intact blocks)", format));
            r
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut file: Option<String> = None;
    let mut out: Option<String> = None;
    let mut dry = false;
    let mut salvage = true;
    let mut fmt: Option<String> = None;
    let mut cfg = Cfg { threads: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4), ..Cfg::default() };
    let mut i = 0;
    let need = |i: usize| -> String {
        match args.get(i + 1) {
            Some(v) => v.clone(),
            None => {
                eprintln!("missing value for {}", args[i]);
                exit(3)
            }
        }
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => {
                println!("{}", USAGE);
                return;
            }
            "-o" | "--output" => {
                out = Some(need(i));
                i += 1;
            }
            "-n" | "--dry-run" => dry = true,
            "-q" | "--quiet" => ui::ui().quiet.store(true, std::sync::atomic::Ordering::Relaxed),
            "--no-salvage" => salvage = false,
            "-k" | "--max-flips" => {
                cfg.max_flips = need(i).parse().unwrap_or_else(|_| exit(3));
                i += 1;
            }
            "-b" | "--burst" => {
                cfg.burst = need(i).parse().unwrap_or_else(|_| exit(3));
                i += 1;
            }
            "-j" | "--threads" => {
                cfg.threads = need(i).parse().unwrap_or_else(|_| exit(3));
                i += 1;
            }
            "-t" | "--time-limit" => {
                let secs: u64 = need(i).parse().unwrap_or_else(|_| exit(3));
                cfg.deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(secs));
                i += 1;
            }
            "-f" | "--format" => {
                fmt = Some(need(i));
                i += 1;
            }
            _ if a.starts_with('-') && a.len() > 1 => {
                eprintln!("unknown option {}\n\n{}", a, USAGE);
                exit(3);
            }
            _ => {
                if file.is_some() {
                    eprintln!("only one file at a time");
                    exit(3);
                }
                file = Some(a.to_string());
            }
        }
        i += 1;
    }
    if cfg.deadline.is_none() {
        cfg.deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(900));
    }
    ui::set_deadline(cfg.deadline.unwrap());
    let file = match file {
        Some(f) => f,
        None => {
            eprintln!("{}", USAGE);
            exit(3);
        }
    };
    let path = PathBuf::from(&file);
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rotfix: {}: {}", file, e);
            exit(3);
        }
    };
    let format = match fmt.as_deref().or_else(|| detect(&data, &path)) {
        Some(f) => f.to_string(),
        None => {
            eprintln!("rotfix: {}: unknown format (use --format)", file);
            exit(3);
        }
    };
    ui::say(&format!("rotfix: {} ({}, {} bytes)", file, format, data.len()));
    let rep = run(&format, &data, &cfg);
    for f in &rep.fixes {
        ui::say(&format!("  fix: byte {} bit(s) {:#04x} in {}", f.byte, f.xor, f.what));
    }
    for n in &rep.notes {
        ui::say(&format!("  note: {}", n));
    }
    let secs = ui::elapsed();
    match rep.status {
        Status::Clean => {
            println!("{}: OK, no damage found ({:.2}s)", file, secs);
        }
        Status::Repaired => {
            let nbits: u32 = rep.fixes.iter().map(|f| f.xor.count_ones()).sum();
            let dest = out.map(PathBuf::from).unwrap_or_else(|| default_out(&path, "fixed"));
            if dry {
                println!("{}: repairable, {} bit(s) to flip ({:.2}s), dry run so nothing written", file, nbits, secs);
            } else {
                if let Err(e) = std::fs::write(&dest, rep.repaired.as_ref().unwrap()) {
                    eprintln!("rotfix: {}: {}", dest.display(), e);
                    exit(3);
                }
                println!("{}: repaired {} bit(s) in {:.2}s, verified, wrote {}", file, nbits, secs, dest.display());
            }
        }
        Status::Ambiguous | Status::Failed => {
            let what = if rep.status == Status::Ambiguous { "ambiguous, not repaired" } else { "not repairable" };
            println!("{}: {} ({:.2}s)", file, what, secs);
            if salvage && !dry {
                if let Some(s) = &rep.salvage {
                    if !s.is_empty() {
                        let dest = if rep.salvage_raw { raw_salvage_name(&path) } else { default_out(&path, &rep.salvage_ext) };
                        if std::fs::write(&dest, s).is_ok() {
                            println!("  wrote the first {} bytes of output, up to the first damage that could be located, to {}", s.len(), dest.display());
                        }
                    }
                }
            }
            exit(if rep.status == Status::Ambiguous { 2 } else { 1 });
        }
    }
}
