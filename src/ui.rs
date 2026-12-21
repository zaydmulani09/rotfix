use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub struct Ui {
    pub quiet: AtomicBool,
    pub tty: bool,
    start: Instant,
    phase: Mutex<String>,
    pub tested: Arc<AtomicU64>,
    pub total: Arc<AtomicU64>,
    pub hits: Arc<AtomicU64>,
    pub compared: AtomicU64,
    live: AtomicBool,
}

static UI: OnceLock<Ui> = OnceLock::new();

pub fn ui() -> &'static Ui {
    UI.get_or_init(|| Ui {
        quiet: AtomicBool::new(false),
        tty: std::io::stderr().is_terminal(),
        start: Instant::now(),
        phase: Mutex::new(String::new()),
        tested: Arc::new(AtomicU64::new(0)),
        total: Arc::new(AtomicU64::new(0)),
        hits: Arc::new(AtomicU64::new(0)),
        compared: AtomicU64::new(0),
        live: AtomicBool::new(false),
    })
}

pub fn human(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}G", n as f64 / 1e9)
    } else if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1e6)
    } else if n >= 10_000 {
        format!("{:.1}k", n as f64 / 1e3)
    } else {
        format!("{}", n)
    }
}

pub fn elapsed() -> f64 {
    ui().start.elapsed().as_secs_f64()
}

pub fn say(msg: &str) {
    let u = ui();
    if u.quiet.load(Ordering::Relaxed) {
        return;
    }
    let mut e = std::io::stderr().lock();
    if u.tty && u.live.load(Ordering::Relaxed) {
        let _ = write!(e, "\r\x1b[2K");
    }
    let _ = writeln!(e, "{}", msg);
}

pub struct Live {
    stop: Arc<AtomicBool>,
    h: Option<std::thread::JoinHandle<()>>,
}

pub fn live(phase: &str, total: u64) -> Live {
    let u = ui();
    *u.phase.lock().unwrap() = phase.to_string();
    u.tested.store(0, Ordering::Relaxed);
    u.total.store(total, Ordering::Relaxed);
    u.hits.store(0, Ordering::Relaxed);
    let stop = Arc::new(AtomicBool::new(false));
    if u.quiet.load(Ordering::Relaxed) || !u.tty {
        return Live { stop, h: None };
    }
    u.live.store(true, Ordering::Relaxed);
    let s2 = stop.clone();
    let h = std::thread::spawn(move || {
        let u = ui();
        let t0 = Instant::now();
        let spin = ['|', '/', '-', '\\'];
        let mut k = 0usize;
        while !s2.load(Ordering::Relaxed) {
            let done = u.tested.load(Ordering::Relaxed);
            let tot = u.total.load(Ordering::Relaxed).max(1);
            let dt = t0.elapsed().as_secs_f64().max(1e-3);
            let rate = done as f64 / dt;
            let frac = (done as f64 / tot as f64).min(1.0);
            let width = 24usize;
            let fill = (frac * width as f64) as usize;
            let bar: String = "#".repeat(fill) + &".".repeat(width - fill);
            let ph = u.phase.lock().unwrap().clone();
            let line = format!(
                "\r\x1b[2K{} {} [{}] {:>5.1}%  {}/{} candidates  {}/s  matches {}",
                spin[k % 4],
                ph,
                bar,
                frac * 100.0,
                human(done),
                human(tot),
                human(rate as u64),
                u.hits.load(Ordering::Relaxed)
            );
            k += 1;
            {
                let mut e = std::io::stderr().lock();
                let _ = write!(e, "{}", line);
                let _ = e.flush();
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        let mut e = std::io::stderr().lock();
        let _ = write!(e, "\r\x1b[2K");
        let _ = e.flush();
    });
    Live { stop, h: Some(h) }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.h.take() {
            let _ = h.join();
        }
        ui().live.store(false, Ordering::Relaxed);
    }
}

pub fn debug(msg: &str) {
    static ON: OnceLock<bool> = OnceLock::new();
    if *ON.get_or_init(|| std::env::var("ROTFIX_DEBUG").is_ok()) {
        eprintln!("[{:8.3}] {}", elapsed(), msg);
    }
}

static DEADLINE: OnceLock<Instant> = OnceLock::new();

pub fn set_deadline(t: Instant) {
    let _ = DEADLINE.set(t);
}

pub fn expired() -> bool {
    DEADLINE.get().map(|d| Instant::now() > *d).unwrap_or(false)
}
