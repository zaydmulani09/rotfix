#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Clean,
    Repaired,
    Ambiguous,
    Failed,
}

#[derive(Clone, Debug)]
pub struct Fix {
    pub byte: usize,
    pub xor: u8,
    pub what: String,
}

pub struct FileReport {
    pub format: String,
    pub status: Status,
    pub fixes: Vec<Fix>,
    pub notes: Vec<String>,
    pub repaired: Option<Vec<u8>>,
    pub salvage: Option<Vec<u8>>,
    pub salvage_ext: String,
    pub salvage_raw: bool,
    pub risk: f64,
}

impl FileReport {
    pub fn new(format: &str) -> Self {
        FileReport { format: format.into(), status: Status::Clean, fixes: Vec::new(), notes: Vec::new(), repaired: None, salvage: None, salvage_ext: "salvage".into(), salvage_raw: false, risk: 0.0 }
    }
}
