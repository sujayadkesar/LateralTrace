//! Timeline input: format detection, streaming readers (CSV dynamic / l2tcsv,
//! json_line, .plaso SQLite storage, native .evtx event logs) and the parallel
//! analysis pipeline.

use crate::evtx::{self, Evtx};
use crate::evtxfile;
use crate::model::*;
use crate::rules::{Engine, Out};
use crate::sqlite;
use crate::util::*;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fmt {
    Dynamic,
    L2t,
    Jsonl,
    Plaso,
    /// Windows event logs read natively: one .evtx file, or a folder of them.
    Evtx,
    /// a disk image (E01, raw, VHD, VMDK ...)
    Image,
    /// files collected from one computer, or a single artifact file
    Triage,
}

impl Fmt {
    pub fn name(self) -> &'static str {
        match self {
            Fmt::Dynamic => "psort dynamic CSV",
            Fmt::L2t => "psort l2tcsv",
            Fmt::Jsonl => "psort json_line",
            Fmt::Plaso => "plaso storage (.plaso)",
            Fmt::Evtx => "Windows event logs (native EVTX)",
            Fmt::Image => "disk image",
            Fmt::Triage => "collected files of one computer",
        }
    }
}

/// Shared progress / cancellation state (read by GUI and CLI).
#[derive(Default)]
pub struct Progress {
    pub bytes_done: AtomicU64,
    pub bytes_total: AtomicU64,
    pub rows: AtomicU64,
    pub findings: AtomicU64,
    pub cancel: AtomicBool,
    pub stage: Mutex<String>,
    pub log: Mutex<Vec<String>>,
}

impl Progress {
    pub fn set_stage(&self, s: &str) {
        *self.stage.lock().unwrap() = s.to_string();
    }
    pub fn log(&self, s: impl Into<String>) {
        self.log.lock().unwrap().push(s.into());
    }
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// Record view handed to the rule engine
// ---------------------------------------------------------------------------

pub struct Layout {
    pub headers: Vec<String>,
    pub l2t: bool,
    idx: HashMap<String, usize>,
}

impl Layout {
    fn new(headers: Vec<String>, l2t: bool) -> Layout {
        let mut idx = HashMap::new();
        for (i, h) in headers.iter().enumerate() {
            idx.entry(h.trim().to_ascii_lowercase()).or_insert(i);
        }
        Layout { headers, l2t, idx }
    }
    pub fn col(&self, name: &str) -> Option<usize> {
        self.idx.get(name).copied()
    }
}

pub enum RawSrc<'a> {
    Csv(&'a csv::ByteRecord, &'a Layout),
    Json(&'a Map<String, Value>),
    Plaso(&'a Map<String, Value>, i64, i64),
    /// natively read event record and the path of its .evtx file
    Evtx(&'a evtxfile::Record, &'a str),
    /// fact read natively from an artifact
    Native(&'a crate::art::NRec),
}

pub struct Rec<'a> {
    pub file: u32,
    pub row: u64,
    pub line: u64,
    pub ts: i64,
    pub ts_desc: String,
    pub parser: String,
    pub data_type: String,
    pub source_long: String,
    pub display_name: String,
    pub message: String,
    pub hostname: String,
    pub username: String,
    pub evtx: Option<Evtx>,
    pub raw_src: RawSrc<'a>,
}

pub fn json_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

impl<'a> Rec<'a> {
    /// Original fields, for the evidence panel.
    pub fn raw(&self) -> Vec<(String, String)> {
        match &self.raw_src {
            RawSrc::Csv(r, l) => {
                let mut v = Vec::with_capacity(l.headers.len());
                for (i, h) in l.headers.iter().enumerate() {
                    if let Some(f) = r.get(i) {
                        if !f.is_empty() {
                            v.push((h.clone(), String::from_utf8_lossy(f).into_owned()));
                        }
                    }
                }
                v
            }
            RawSrc::Json(m) => m.iter().filter(|(k, v)| !v.is_null() && !k.starts_with("__")).map(|(k, v)| (k.clone(), json_str(v))).collect(),
            RawSrc::Plaso(m, ev_id, data_id) => {
                let mut v = vec![
                    ("event._identifier".to_string(), ev_id.to_string()),
                    ("event_data._identifier".to_string(), data_id.to_string()),
                    ("timestamp".to_string(), fmt_ts_full(self.ts)),
                    ("timestamp_desc".to_string(), self.ts_desc.clone()),
                ];
                for (k, val) in m.iter() {
                    if val.is_null() || k.starts_with("__") || k == "_event_values_hash" {
                        continue;
                    }
                    if val.is_object() && val.get("__type__").and_then(|t| t.as_str()) == Some("DateTimeValues") {
                        continue;
                    }
                    v.push((k.clone(), json_str(val)));
                }
                v
            }
            RawSrc::Evtx(r, path) => {
                let mut v = vec![
                    ("source_file".to_string(), path.to_string()),
                    ("event_record_id".to_string(), r.id.to_string()),
                ];
                if r.created != 0 {
                    v.push(("time_created".to_string(), evtxfile::filetime_iso(r.created)));
                }
                v.push(("written_time".to_string(), evtxfile::filetime_iso(r.written)));
                if r.recovered {
                    v.push(("recovered".to_string(), "true (carved from unused space in the log)".to_string()));
                }
                if let Some(e) = &self.evtx {
                    v.push(("event_identifier".to_string(), e.eid.to_string()));
                    v.push(("source_name".to_string(), e.provider.clone()));
                    v.push(("channel".to_string(), e.channel.clone()));
                    v.push(("computer_name".to_string(), e.computer.clone()));
                    for (k, val) in &e.xml_fields {
                        v.push((k.clone(), val.clone()));
                    }
                }
                v.push(("xml_string".to_string(), r.xml.clone()));
                v
            }
            RawSrc::Native(r) => {
                let mut v = vec![("source_file".to_string(), self.display_name.clone())];
                if r.line > 0 {
                    v.push(("entry".to_string(), r.line.to_string()));
                }
                if r.ts != NO_TS {
                    v.push(("timestamp".to_string(), fmt_ts_full(r.ts)));
                    v.push(("timestamp_desc".to_string(), r.desc.to_string()));
                }
                if !r.user.is_empty() {
                    v.push(("username".to_string(), r.user.clone()));
                }
                v.push(("data_type".to_string(), r.dt.to_string()));
                v.push(("message".to_string(), r.msg.clone()));
                v.extend(r.attrs.iter().map(|(k, x)| (k.to_string(), x.clone())));
                v
            }
        }
    }

    /// Structured attribute (JSON/plaso) or extra CSV column.
    pub fn attr(&self, k: &str) -> Option<String> {
        match &self.raw_src {
            RawSrc::Json(m) | RawSrc::Plaso(m, _, _) => m.get(k).filter(|v| !v.is_null()).map(json_str),
            RawSrc::Csv(r, l) => l.col(k).and_then(|i| r.get(i)).filter(|b| !b.is_empty()).map(|b| String::from_utf8_lossy(b).into_owned()),
            RawSrc::Evtx(..) => None,
            RawSrc::Native(r) => r.attrs.iter().find(|a| a.0 == k).map(|a| a.1.clone()),
        }
    }

    pub fn evidence(&self) -> Evidence {
        let mut log_source;
        if let Some(e) = &self.evtx {
            let file = self.display_name.rsplit(|c| c == '/' || c == '\\').next().unwrap_or("").trim_end_matches(" (deleted)").replace("%4", "/");
            log_source = if !file.is_empty() { file } else if !e.channel.is_empty() { e.channel.clone() } else { "EVTX".into() };
            log_source.push_str(&format!(" | {} | EventID {}", e.provider, e.eid));
            if !e.record.is_empty() {
                log_source.push_str(&format!(" | record {}", e.record));
            }
            if !e.computer.is_empty() {
                log_source.push_str(&format!(" | computer {}", e.computer));
            }
        } else {
            let mut parts = Vec::new();
            if !self.source_long.is_empty() {
                parts.push(self.source_long.clone());
            }
            if !self.data_type.is_empty() {
                parts.push(self.data_type.clone());
            }
            if !self.parser.is_empty() {
                parts.push(format!("parser {}", self.parser));
            }
            log_source = parts.join(" | ");
        }
        Evidence {
            file: self.file,
            row: self.row,
            line: self.line,
            log_source,
            artifact: self.display_name.clone(),
            parser: self.parser.clone(),
            ts_desc: self.ts_desc.clone(),
            raw: self.raw(),
            rec_time: match &self.raw_src {
                RawSrc::Evtx(r, _) => evtxfile::filetime_us(r.created),
                _ if self.evtx.is_some() => self.attr("xml_string").and_then(|x| crate::evtx::time_created(&x)).unwrap_or(0),
                _ => 0,
            },
            fact: match &self.raw_src {
                RawSrc::Native(r) => {
                    use std::hash::{Hash, Hasher};
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    (r.dt, r.ts, r.desc, &r.user, &r.msg).hash(&mut h);
                    h.finish() | 1
                }
                _ => 0,
            },
        }
    }

    #[allow(dead_code)]
    pub fn is_evtx(&self) -> bool {
        self.evtx.is_some()
    }
}

// ---------------------------------------------------------------------------
// Format detection
// ---------------------------------------------------------------------------

pub fn detect(path: &Path) -> Result<Fmt, String> {
    if path.is_dir() {
        return if is_system_root(path) || has_loose_artifacts(path) {
            Ok(Fmt::Triage)
        } else if evtx_paths(path).is_empty() {
            Err("folder holds no .evtx event logs and no Windows artifacts".into())
        } else {
            Ok(Fmt::Evtx)
        };
    }
    match crate::disk::sniff(path) {
        Some(Ok(_)) => return Ok(Fmt::Image),
        Some(Err(e)) => return Err(e),
        None => {}
    }
    let mut f = File::open(path).map_err(|e| format!("cannot open: {}", e))?;
    let mut head = vec![0u8; 8192];
    let n = f.read(&mut head).map_err(|e| e.to_string())?;
    head.truncate(n);
    if head.starts_with(b"SQLite format 3\0") {
        return Ok(if path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("ActivitiesCache.db")) { Fmt::Triage } else { Fmt::Plaso });
    }
    if evtxfile::is_evtx(&head) {
        return Ok(Fmt::Evtx);
    }
    if is_artifact_file(path) {
        return Ok(Fmt::Triage);
    }
    let text = String::from_utf8_lossy(&head);
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with('{') {
        let plaso = ["\"__container_type__\"", "\"data_type\"", "\"timestamp\""].iter().any(|k| t.contains(k));
        return if plaso { Ok(Fmt::Jsonl) } else { Err("a JSON file, but not plaso's json_line output".into()) };
    }
    let first = t.lines().next().unwrap_or("").to_ascii_lowercase();
    if first.starts_with("date,time,timezone,macb") {
        return Ok(Fmt::L2t);
    }
    if first.contains("datetime") || first.contains("timestamp") || first.contains("message") || first.contains(",desc,") {
        return Ok(Fmt::Dynamic);
    }
    Err("unrecognised input (expected a disk image, a collected folder or artifact file, a Windows .evtx event log, or plaso output: .plaso, json_line, dynamic or l2tcsv CSV)".into())
}

fn is_evtx_name(p: &Path) -> bool {
    p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("evtx")).unwrap_or(false)
}

/// The .evtx files of an EVTX input: the file itself, or the logs directly inside a folder.
pub fn evtx_paths(path: &Path) -> Vec<PathBuf> {
    if !path.is_dir() {
        return vec![path.to_path_buf()];
    }
    let mut v: Vec<PathBuf> = std::fs::read_dir(path).map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file() && is_evtx_name(p)).collect()).unwrap_or_default();
    v.sort_by_key(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default());
    v
}

/// Does a folder hold a Windows system drive: `Windows\\System32` or `Users\\<name>\\NTUSER.DAT`?
/// Collectors name it `C`, `C%3A`, ... and copy only the files they were asked for.
pub fn is_system_root(d: &Path) -> bool {
    let sub = |d: &Path, n: &[&str]| -> Vec<PathBuf> {
        std::fs::read_dir(d).map(|r| r.flatten().filter(|e| n.is_empty() || n.iter().any(|x| e.file_name().eq_ignore_ascii_case(x))).map(|e| e.path()).filter(|p| p.is_dir()).collect()).unwrap_or_default()
    };
    if sub(d, &["Windows"]).iter().any(|w| !sub(w, &["System32", "Prefetch", "AppCompat"]).is_empty()) {
        return true;
    }
    sub(d, &["Users", "Documents and Settings"]).iter().any(|u| sub(u, &[]).iter().any(|p| p.join("NTUSER.DAT").is_file() || p.join("AppData").join("Roaming").join("Microsoft").join("Windows").is_dir()))
}

/// Artifact files lying in a folder without their original folder structure.
fn has_loose_artifacts(d: &Path) -> bool {
    std::fs::read_dir(d).map(|r| r.flatten().any(|e| e.file_type().is_ok_and(|t| t.is_file()) && is_artifact_file(&e.path()))).unwrap_or(false)
}

/// A single file worth reading on its own (event logs and images are recognised elsewhere).
pub fn is_artifact_file(p: &Path) -> bool {
    use crate::art::{classify, hunt, Kind};
    let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    match classify(&name) {
        Some(Kind::Evtx | Kind::Lnk | Kind::ConnFile | Kind::KnownHosts | Kind::AuthKeys) => false,
        // these names are used for other things too: look inside
        Some(Kind::System | Kind::Software | Kind::Sam | Kind::Prefetch | Kind::Ual | Kind::RdpCache) => hunt::sniff_artifact(p).is_some(),
        Some(_) => true,
        None => !name.contains('.') && hunt::sniff_artifact(p).is_some() || name.ends_with(".mdb") && hunt::sniff_artifact(p).is_some() || name.ends_with(".hve") || name.ends_with("ntuser.dat") || name.starts_with("ntuser") && name.ends_with(".dat"),
    }
}

/// Bytes an input will read (a folder of event logs counts its .evtx files).
pub fn input_size(path: &Path) -> u64 {
    if path.is_dir() && detect(path) == Ok(Fmt::Triage) {
        // an estimate from the largest files; the exact work is known after the search
        fn sum(d: &Path, depth: usize, left: &mut u32) -> u64 {
            let Ok(r) = std::fs::read_dir(d) else { return 0 };
            let mut n = 0;
            for e in r.flatten() {
                if *left == 0 || depth > 40 {
                    break;
                }
                *left -= 1;
                let Ok(t) = e.file_type() else { continue };
                n += if t.is_dir() { sum(&e.path(), depth + 1, left) } else { e.metadata().map(|m| m.len()).unwrap_or(0) };
            }
            n
        }
        return sum(path, 0, &mut 200_000);
    }
    if path.is_file() {
        if let Some(Ok(k)) = crate::disk::sniff(path) {
            return crate::disk::stored_size(path, k);
        }
    }
    if path.is_dir() {
        evtx_paths(path).iter().map(|p| file_size(p)).sum()
    } else {
        file_size(path)
    }
}

/// Expand folders into supported inputs. A folder that holds a computer's system drive
/// (a collection, a mounted volume) is one input, and so is a folder that directly holds
/// .evtx event logs or loose artifact files. Disk images, plaso storage files and
/// timelines are found by their content.
pub fn expand_inputs(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn walk(p: &Path, out: &mut Vec<PathBuf>, depth: usize) {
        if depth > 12 {
            return;
        }
        if is_system_root(p) {
            out.push(p.to_path_buf());
            return;
        }
        if let Ok(rd) = std::fs::read_dir(p) {
            let mut ents: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            ents.sort();
            let (mut has_evtx, mut loose) = (false, false);
            for e in ents {
                if e.is_dir() {
                    walk(&e, out, depth + 1);
                } else if is_evtx_name(&e) {
                    has_evtx = true;
                } else {
                    let ext = e.extension().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
                    if ["csv", "jsonl", "json", "plaso"].contains(&ext.as_str()) {
                        if detect(&e).is_ok() {
                            out.push(e);
                        }
                    } else if let Some(r) = crate::disk::sniff(&e) {
                        if let Ok(k) = r {
                            if !crate::disk::is_later_segment(&e, k) {
                                out.push(e);
                            }
                        }
                    } else if !loose {
                        loose = is_artifact_file(&e);
                    }
                }
            }
            if has_evtx || loose {
                out.push(p.to_path_buf());
            }
        }
    }
    for p in paths {
        if p.is_dir() {
            walk(p, &mut out, 0);
        } else {
            out.push(crate::disk::first_segment(p).unwrap_or_else(|| p.clone()));
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|p| seen.insert(p.canonicalize().unwrap_or(p.clone())));
    // a folder of loose artifacts is read with everything below it
    let whole: Vec<PathBuf> = out.iter().filter(|p| p.is_dir() && detect(p) == Ok(Fmt::Triage)).cloned().collect();
    out.retain(|p| !(p.is_dir() && whole.iter().any(|w| p != w && p.starts_with(w))));
    out
}

/// Host name guess from a Plaso Studio style file name `<case>_<evidence>_dynamic.csv`.
pub fn host_from_filename(path: &Path) -> String {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
    let mut s = stem.as_str();
    for suf in ["_dynamic", "_l2tcsv", "_json_line", "_jsonl", "_timeline", "_psort", ".plaso"] {
        if let Some(x) = s.strip_suffix(suf) {
            s = x;
        }
    }
    let last = s.rsplit('_').next().unwrap_or(s);
    norm_host(last)
}

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------

struct PlasoItem {
    data_id: i64,
    blob: Vec<u8>,
    compressed: bool,
    events: Vec<(i64, i64, Arc<str>)>,
}

enum Batch {
    Csv(Vec<(csv::ByteRecord, u64, u64)>),
    Json(Vec<(Vec<u8>, u64)>),
    Plaso(Vec<PlasoItem>),
    /// raw 64 KiB EVTX chunks with the path of their file
    /// (log path, 1-based position of the log in the input's sorted list, chunk)
    Evtx(Vec<(Arc<str>, u32, Vec<u8>)>),
    /// parts of an event log on an image or in a folder: the worker reads them itself
    Chunks(Arc<LogJob>, Vec<u64>),
    /// one artifact file: position in the list
    Art(Arc<HuntJob>, usize),
}

struct LogJob {
    file: evtxfile::EvtxFile,
    name: Arc<str>,
    no: u32,
    size: u64,
    prog_share: f64,
}

struct HuntJob {
    items: Vec<crate::art::hunt::Item>,
    ctx: crate::art::Ctx,
    /// evidence line number of the first item (after the event logs)
    base: u64,
    prog_share: f64,
}

const BATCH: usize = 4096;

pub fn process_file(file_idx: u32, path: &Path, engine: &Arc<Engine>, prog: &Arc<Progress>, threads: usize) -> (FileInfo, Out) {
    let start = Instant::now();
    let mut info = FileInfo { path: path.display().to_string(), size: input_size(path), min_ts: NO_TS, max_ts: NO_TS, ..Default::default() };
    let fmt = match detect(path) {
        Ok(f) => f,
        Err(e) => {
            info.format = "unsupported".into();
            info.errors = 1;
            info.first_error = e.clone();
            info.warnings.push(e);
            prog.bytes_done.fetch_add(info.size, Ordering::Relaxed);
            return (info, Out::default());
        }
    };
    info.format = fmt.name().into();

    let (tx, rx) = sync_channel::<Batch>(threads * 3);
    let rx = Arc::new(Mutex::new(rx));
    let layout: Arc<Mutex<Option<Arc<Layout>>>> = Arc::new(Mutex::new(None));

    // Reader runs on this thread after spawning workers; layout is published first for CSV.
    let mut csv_reader = None;
    if fmt == Fmt::Dynamic || fmt == Fmt::L2t {
        match open_csv(path) {
            Ok((rdr, lay)) => {
                *layout.lock().unwrap() = Some(Arc::new(lay));
                csv_reader = Some(rdr);
            }
            Err(e) => {
                info.errors += 1;
                info.first_error = e.clone();
                info.warnings.push(e);
                return (info, Out::default());
            }
        }
    }
    let lay = layout.lock().unwrap().clone();

    let mut handles = Vec::new();
    for _ in 0..threads.max(1) {
        let rx = rx.clone();
        let engine = engine.clone();
        let lay = lay.clone();
        let prog = prog.clone();
        handles.push(std::thread::spawn(move || worker(file_idx, rx, engine, lay, prog)));
    }

    info.native = matches!(fmt, Fmt::Image | Fmt::Triage);
    let mut hunted: Option<Hunted> = None;
    let read_res: Result<u64, String> = match fmt {
        Fmt::Dynamic | Fmt::L2t => read_csv(csv_reader.take().unwrap(), &tx, prog),
        Fmt::Jsonl => read_jsonl(path, &tx, prog),
        Fmt::Plaso => read_plaso(path, &tx, prog, &mut info),
        Fmt::Evtx => read_evtx(path, &tx, prog, &mut info),
        Fmt::Image | Fmt::Triage => read_hunt(path, fmt, &tx, prog, &mut info, threads).map(|h| {
            hunted = Some(h);
            0
        }),
    };
    drop(tx);
    let mut out = Out::default();
    for h in handles {
        match h.join() {
            Ok(o) => out.merge(o),
            Err(_) => {
                info.errors += 1;
                info.warnings.push("a worker thread panicked; some rows may be missing".into());
            }
        }
    }
    if fmt == Fmt::Evtx {
        let files = evtx_paths(path);
        info.format = if path.is_dir() { format!("Windows event logs (native EVTX, {} files)", files.len()) } else { Fmt::Evtx.name().to_string() };
        let l: Vec<_> = files.iter().map(|f| (f.display().to_string(), f.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(), file_size(f))).collect();
        evtx_summary(&l, &mut info, &out);
    }
    match read_res {
        Ok(_) if matches!(fmt, Fmt::Evtx | Fmt::Image | Fmt::Triage) => info.rows = out.rows,
        Ok(rows) => info.rows = rows,
        Err(e) => {
            info.errors += 1;
            if info.first_error.is_empty() {
                info.first_error = e.clone();
            }
            if out.rows == 0 && info.lost.is_empty() {
                info.lost.push(format!("nothing could be read from it: {}", e));
            } else {
                info.warnings.push(format!("read stopped early: {}", e));
            }
            info.rows = out.rows;
        }
    }
    info.candidates = out.candidates;
    info.errors += out.errors;
    if info.first_error.is_empty() {
        info.first_error = out.first_error.clone();
    }
    info.min_ts = out.min_ts;
    info.max_ts = out.max_ts;
    for (zone, z) in &out.l2t_zones {
        info.warnings.push(if z.converted {
            format!("dates and times in this l2tcsv are in time zone {} (its timezone column); {} rows were converted to UTC ({})", zone, z.rows, z.how)
        } else {
            format!(
                "dates and times in this l2tcsv are in time zone {} (its timezone column), which could not be converted to UTC: {}. {} rows keep the time as written and can be off by that zone's offset; export l2tcsv in UTC (psort's default) or use json_line or dynamic CSV",
                zone, z.how, z.rows
            )
        });
    }
    if out.ts_outliers > 0 {
        info.warnings.push(format!(
            "{} row(s) carry an implausible timestamp (before 1995 or more than a year ahead, e.g. 1601/1970/9999 defaults); they are excluded from the time span",
            out.ts_outliers
        ));
    }
    info.findings = out.findings.len() as u64;
    // dominant evtx computer = host of this timeline
    let mut hc: Vec<(&String, &u64)> = out.host_counts.iter().collect();
    hc.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    if let Some((h, n)) = hc.first() {
        info.host = (*h).clone();
        info.host_source = format!("most frequent event-log Computer field ({} records)", n);
        if hc.len() > 1 {
            info.warnings.push(format!(
                "{} distinct event-log computer names in this input ({}); records without one are attributed to {}",
                hc.len(),
                hc.iter().take(6).map(|(h, _)| h.as_str()).collect::<Vec<_>>().join(", "),
                h
            ));
        }
    } else if let Some((h, n)) = {
        let mut sc: Vec<(&String, &u64)> = out.sys_host_counts.iter().collect();
        sc.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        sc.first().map(|(h, n)| ((*h).clone(), **n))
    } {
        info.host = h;
        info.host_source = format!("most frequent plaso hostname value ({} rows)", n);
        if out.sys_host_counts.len() > 1 {
            info.warnings.push(format!("{} distinct plaso hostname values in this file; the most frequent one is used", out.sys_host_counts.len()));
        }
    } else {
        let h = host_from_filename(path);
        if !h.is_empty() {
            info.host = h;
            info.host_source = "derived from file name".into();
        } else {
            info.host = "UNKNOWN-HOST".into();
            info.host_source = "no host information available".into();
        }
    }
    if fmt == Fmt::Evtx {
        evtx_hive(path, file_idx, &mut info, &mut out);
    }
    if let Some(h) = hunted {
        hunt_summary(h, file_idx, &mut info, &mut out);
    }
    info.seconds = start.elapsed().as_secs_f64();
    (info, out)
}

fn worker(file_idx: u32, rx: Arc<Mutex<Receiver<Batch>>>, engine: Arc<Engine>, lay: Option<Arc<Layout>>, prog: Arc<Progress>) -> Out {
    let mut out = Out::default();
    loop {
        let b = {
            let g = rx.lock().unwrap();
            g.recv()
        };
        let Ok(b) = b else { break };
        if prog.cancelled() {
            continue;
        }
        let before = out.findings.len();
        match b {
            Batch::Csv(rows) => {
                let lay = lay.as_ref().unwrap();
                for (rec, row, line) in &rows {
                    out.rows += 1;
                    if !engine.prefilter_text(rec.as_slice()) {
                        out.see_ts(csv_ts(rec, lay));
                        out.see_host(csv_get(rec, lay, if lay.l2t { "host" } else { "hostname" }), 1);
                        continue;
                    }
                    out.candidates += 1;
                    let r = csv_rec(file_idx, rec, *row, *line, lay);
                    engine.analyze(&r, &mut out);
                }
            }
            Batch::Json(lines) => {
                for (line, ln) in &lines {
                    out.rows += 1;
                    if !engine.prefilter_json(line) {
                        out.see_ts(json_ts(line));
                        out.see_host(json_str_field(line, b"\"hostname\": \""), 1);
                        continue;
                    }
                    out.candidates += 1;
                    match serde_json::from_slice::<Value>(line) {
                        Ok(Value::Object(m)) => {
                            let r = json_rec(file_idx, &m, *ln, *ln, RawSrc::Json(&m), None, None);
                            engine.analyze(&r, &mut out);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            out.errors += 1;
                            if out.first_error.is_empty() {
                                out.first_error = format!("line {}: invalid JSON ({})", ln, e);
                            }
                        }
                    }
                }
            }
            Batch::Plaso(items) => {
                for it in &items {
                    out.rows += it.events.len() as u64;
                    for (_, ts, _) in &it.events {
                        out.see_ts(*ts);
                    }
                    let data = if it.compressed {
                        match miniz_oxide::inflate::decompress_to_vec_zlib(&it.blob) {
                            Ok(d) => d,
                            Err(_) => {
                                out.errors += 1;
                                if out.first_error.is_empty() {
                                    out.first_error = format!("event_data {}: zlib decompression failed", it.data_id);
                                }
                                continue;
                            }
                        }
                    } else {
                        it.blob.clone()
                    };
                    if !engine.prefilter_json(&data) {
                        out.see_host(json_str_field(&data, b"\"hostname\": \""), it.events.len() as u64);
                        continue;
                    }
                    out.candidates += it.events.len() as u64;
                    let m = match serde_json::from_slice::<Value>(&data) {
                        Ok(Value::Object(m)) => m,
                        _ => {
                            out.errors += 1;
                            continue;
                        }
                    };
                    for (ev_id, ts, desc) in &it.events {
                        let r = json_rec(file_idx, &m, *ev_id as u64, it.data_id as u64, RawSrc::Plaso(&m, *ev_id, it.data_id), Some(*ts), Some(desc));
                        engine.analyze(&r, &mut out);
                    }
                }
            }
            Batch::Evtx(chunks) => {
                for (path, log_no, data) in &chunks {
                    evtx_chunk(file_idx, path, *log_no, data, &engine, &prog, &mut out);
                }
            }
            Batch::Chunks(job, list) => {
                let mut buf = Vec::new();
                for i in list {
                    let mark = crate::disk::damage_mark();
                    let r = if i < job.file.chunks { job.file.read_chunk(i, &mut buf) } else { job.file.read_partial(&mut buf) };
                    if r.is_ok() {
                        evtx_chunk(file_idx, &job.name, job.no, &buf, &engine, &prog, &mut out);
                    }
                    if crate::disk::damage_mark() != mark {
                        out.evtx_logs.entry(job.name.to_string()).or_insert_with(|| LogPart::new(&job.name)).unreadable += 1;
                    }
                    prog.bytes_done.fetch_add((evtxfile::CHUNK_SIZE as f64 * job.prog_share) as u64, Ordering::Relaxed);
                }
            }
            Batch::Art(job, i) => art_item(file_idx, &job, i, &engine, &prog, &mut out),
        }
        let added = out.findings.len() - before;
        if added > 0 {
            prog.findings.fetch_add(added as u64, Ordering::Relaxed);
        }
    }
    out.l2t_zones = crate::tz::take_stats();
    out
}

/// Parse one 64 KiB chunk of an event log and run the rules on its records.
fn evtx_chunk(file_idx: u32, path: &Arc<str>, log_no: u32, data: &[u8], engine: &Engine, prog: &Progress, out: &mut Out) {
    let co = evtxfile::parse_chunk(data, true);
    prog.rows.fetch_add(co.records.len() as u64, Ordering::Relaxed);
    let mut st = LogPart::new(path);
    st.errors = co.errors as u64;
    st.bad_chunks = co.bad_header as u64;
    st.first_error = co.first_error.clone();
    let mut live: Vec<_> = co.records.iter().filter(|r| !r.recovered).collect();
    live.sort_by_key(|r| r.id);
    // one entry per run of consecutive record numbers, so a missing record shows exactly
    for run in live.chunk_by(|a, b| b.id <= a.id + 1) {
        let (a, b) = (run[0], run[run.len() - 1]);
        st.ids.push((a.id, b.id, run.len() as u32, evtxfile::filetime_us(a.written), evtxfile::filetime_us(b.written)));
    }
    for r in &co.records {
        out.rows += 1;
        st.records += 1;
        st.recovered += r.recovered as u64;
        let ts = evtxfile::filetime_us(if r.created != 0 { r.created } else { r.written });
        out.see_ts(ts);
        if crate::rules::plausible_ts(ts) {
            st.min_ts = st.min_ts.min(ts);
            st.max_ts = st.max_ts.max(ts);
        }
        if !engine.prefilter_text(r.xml.as_bytes()) {
            let c = norm_host(xml_text(&r.xml, "Computer"));
            if !c.is_empty() {
                *out.host_counts.entry(c).or_insert(0) += 1;
            }
            continue;
        }
        let e = evtx::from_native(&r.xml);
        if e.eid == 0 {
            continue;
        }
        out.candidates += 1;
        let rec = Rec {
            file: file_idx,
            // native evidence is cited as "<log> record <id>": row = EventRecordID,
            // line = the log's position in FileInfo.logs (1-based)
            row: r.id,
            line: log_no as u64,
            ts,
            ts_desc: "Creation Time".into(),
            parser: "winevtx (LateralTrace native EVTX reader)".into(),
            data_type: "windows:evtx:record".into(),
            source_long: "WinEVTX".into(),
            display_name: path.to_string(),
            message: String::new(),
            hostname: String::new(),
            username: String::new(),
            evtx: Some(e),
            raw_src: RawSrc::Evtx(r, path),
        };
        engine.analyze(&rec, out);
    }
    out.evtx_logs.entry(path.to_string()).or_insert_with(|| LogPart::new(path)).merge(&st);
}

// ----- images and collected folders -----

/// Read one artifact file and run the rules on what it says. A file that trips a parser
/// costs that file, not the analysis.
fn art_item(file_idx: u32, job: &HuntJob, i: usize, engine: &Engine, prog: &Progress, out: &mut Out) {
    let it = &job.items[i];
    let mut recs = Vec::new();
    let mark = crate::disk::damage_mark();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crate::art::hunt::read_item(it, &job.ctx, &|| prog.cancelled(), &mut recs)));
    let damaged = crate::disk::damage_mark() != mark;
    let st = out.arts.entry(it.kind).or_default();
    st.files += 1;
    st.bytes += it.size;
    st.records += recs.len() as u64;
    match res {
        Ok(Ok(note)) => {
            if !note.is_empty() {
                out.art_notes.push((i, note, false));
            }
        }
        Ok(Err(e)) => {
            // a deleted file whose space was reused is not an error; neither is a user file in
            // a restore point, where Windows preserves system files only
            if it.state > 0 {
                out.art_notes.push((i, format!("not usable ({})", e), false));
            } else if !it.deleted {
                st.failed += 1;
                out.art_notes.push((i, e, true));
            }
        }
        Err(_) => {
            st.failed += 1;
            out.art_notes.push((i, "its content is damaged in a way this version cannot handle; it was skipped".into(), true));
        }
    }
    if damaged {
        out.art_notes.push((i, "part of it lies in an unreadable area of the image; it was read as far as possible".into(), true));
    }
    for r in &recs {
        if crate::rules::plausible_ts(r.ts) {
            let st = out.arts.entry(it.kind).or_default();
            st.first = crate::rules::min_ts(st.first, r.ts);
            st.last = crate::rules::max_ts(st.last, r.ts);
        }
    }
    prog.rows.fetch_add(recs.len() as u64, Ordering::Relaxed);
    out.rows += recs.len() as u64;
    out.candidates += recs.len() as u64;
    let owner = if matches!(it.kind, crate::art::Kind::NtUser | crate::art::Kind::UsrClass | crate::art::Kind::Timeline) { crate::art::files::user_in(&it.path) } else { String::new() };
    for r in &recs {
        let rec = Rec {
            file: file_idx,
            row: r.line,
            line: job.base + i as u64,
            ts: r.ts,
            ts_desc: r.desc.into(),
            parser: "LateralTrace".into(),
            data_type: r.dt.into(),
            source_long: it.kind.label().into(),
            display_name: it.path.clone(),
            message: r.msg.clone(),
            hostname: String::new(),
            // records of a user's own hive do not repeat whose it is
            username: if r.user.is_empty() { owner.clone() } else { r.user.clone() },
            evtx: None,
            raw_src: RawSrc::Native(r),
        };
        engine.analyze(&rec, out);
    }
    prog.bytes_done.fetch_add((it.size as f64 * job.prog_share) as u64, Ordering::Relaxed);
}

/// What is needed after the workers are done.
struct Hunted {
    job: Arc<HuntJob>,
    logs: Vec<(String, String, u64)>,
    format: String,
    facts: Vec<(String, String)>,
    notes: Vec<String>,
    health: Vec<Arc<crate::disk::Health>>,
}

fn read_hunt(path: &Path, fmt: Fmt, tx: &std::sync::mpsc::SyncSender<Batch>, prog: &Progress, info: &mut FileInfo, threads: usize) -> Result<Hunted, String> {
    use crate::art::{hunt, Kind};
    let start = prog.bytes_done.load(Ordering::Relaxed);
    // the search takes a fifth of the bar, reading what was found the rest
    let budget = info.size / 5;
    let mut f = if fmt == Fmt::Image { hunt::image(path, prog, threads, budget)? } else { hunt::folder(path, prog, threads, budget)? };
    if !f.fatal.is_empty() {
        info.format = f.format.clone();
        info.facts = f.facts;
        info.warnings.extend(f.notes);
        return Err(f.fatal);
    }
    prog.set_stage("Reading accounts and configuration");
    hunt::context(&mut f);
    if let Some(z) = hunt::main_hive(&f.items, Kind::System).and_then(|i| hunt::open_hive(i).ok()).and_then(|h| crate::regf::system_net(&h)).and_then(|n| n.time_zone) {
        f.ctx.zone = crate::tz::olson(&z.0, z.1);
    }
    let (logs, items): (Vec<_>, Vec<_>) = f.items.into_iter().partition(|i| i.kind == Kind::Evtx);
    let work: u64 = logs.iter().chain(&items).map(|i| i.size).sum::<u64>().max(1);
    let share = info.size.saturating_sub(budget) as f64 / work as f64;
    prog.bytes_done.store(start + budget, Ordering::Relaxed);
    let job = Arc::new(HuntJob { base: logs.len() as u64 + 1, items, ctx: f.ctx, prog_share: share });
    let gone = || Err("analysis workers stopped".to_string());

    // artifacts first: they are small and say most when the logs were cleared
    prog.set_stage(&format!("Reading {} artifact files", job.items.len()));
    let mut order: Vec<usize> = (0..job.items.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(job.items[i].size.min(1 << 40)));
    for i in order {
        if prog.cancelled() {
            return Err("cancelled".into());
        }
        if tx.send(Batch::Art(job.clone(), i)).is_err() {
            return gone();
        }
    }
    // Event logs: chunks a newer state of the same log already had are skipped by the
    // chunk header, which carries record numbers and checksums.
    let mut seen: HashMap<String, std::collections::HashSet<[u8; 120]>> = HashMap::new();
    let mut names = Vec::new();
    // shadow copy -> its logs whose contents Windows did not keep
    let mut lost: std::collections::BTreeMap<String, u64> = Default::default();
    for (k, l) in logs.iter().enumerate() {
        if prog.cancelled() {
            return Err("cancelled".into());
        }
        let fname = l.path.rsplit('\\').next().unwrap_or("").to_string();
        prog.set_stage(&format!("Reading event logs {}/{}: {}", k + 1, logs.len(), fname));
        names.push((l.path.clone(), l.path.clone(), l.size));
        let file = match l.place.open().and_then(evtxfile::EvtxFile::from_src) {
            Ok(x) => x,
            Err(e) => {
                if l.state > 0 && !l.deleted {
                    let copy = l.path.split_once(": ").map(|x| x.0).unwrap_or("Shadow copy").to_string();
                    *lost.entry(copy).or_default() += 1;
                } else if !l.deleted {
                    info.errors += 1;
                    info.warnings.push(format!("{}: skipped, {}", l.path, e));
                }
                continue;
            }
        };
        let low = l.path.to_lowercase();
        let same = low.trim_end_matches(" (deleted)").rsplit('\\').next().unwrap_or("").to_string();
        let set = seen.entry(same).or_default();
        let n = file.chunks + u64::from(file.partial >= 512);
        if file.partial >= 512 && !l.deleted {
            info.warnings.push(format!("{}: the file ends inside chunk {} ({} of 65536 bytes): the copy is truncated; records in that chunk were read as far as they are complete", l.path, file.chunks, file.partial));
        }
        let job = Arc::new(LogJob { file, name: Arc::from(l.path.as_str()), no: k as u32 + 1, size: l.size, prog_share: share });
        let _ = job.size;
        let mut list = Vec::with_capacity(16);
        for i in 0..n {
            if let Some(h) = job.file.chunk_key(i) {
                if !seen_insert(set, h) {
                    prog.bytes_done.fetch_add((evtxfile::CHUNK_SIZE as f64 * share) as u64, Ordering::Relaxed);
                    continue;
                }
            }
            list.push(i);
            if list.len() == 16 && tx.send(Batch::Chunks(job.clone(), std::mem::take(&mut list))).is_err() {
                return gone();
            }
        }
        if !list.is_empty() && tx.send(Batch::Chunks(job.clone(), list)).is_err() {
            return gone();
        }
    }
    for (c, n) in lost {
        info.warnings.push(format!("{}: {} event log(s) hold no readable contents. Windows 8 and later leave files that are not part of the system out of restore points made on client versions; the other states of these logs were read", c, n));
    }
    Ok(Hunted { job, logs: names, format: f.format, facts: f.facts, notes: f.notes, health: f.health })
}

fn seen_insert(set: &mut std::collections::HashSet<[u8; 120]>, k: [u8; 120]) -> bool {
    set.insert(k)
}

/// Statistics, remarks and the computer's identity, after the workers are done.
fn hunt_summary(h: Hunted, file_idx: u32, info: &mut FileInfo, out: &mut Out) {
    use crate::art::{hunt, Kind};
    info.native = true;
    info.format = h.format;
    info.facts = h.facts;
    evtx_summary(&h.logs, info, out);
    info.warnings.extend(h.notes);
    for l in &h.logs {
        if let Some(n) = out.evtx_logs.get(&l.0).map(|p| p.unreadable).filter(|n| *n > 0) {
            info.warnings.push(format!("{}: {} chunk(s) lie in an unreadable area of the image", l.0, n));
            info.errors += n;
        }
    }
    for x in &h.health {
        let bad = x.bad_bytes.load(Ordering::Relaxed);
        info.lost.extend(x.losses());
        if bad > 0 {
            info.lost.push(format!("{} in {} area(s) of the image could not be read (damaged, missing or failed its checksum) and counted as zeros; what lies there is missing from this report", human_bytes(bad), x.bad_areas.load(Ordering::Relaxed)));
        }
        info.warnings.extend(x.notes());
    }
    // remarks on files, failures first; a flood of equal ones is counted
    out.art_notes.sort();
    let mut by: std::collections::BTreeMap<(bool, String), Vec<usize>> = Default::default();
    for (i, t, bad) in std::mem::take(&mut out.art_notes) {
        by.entry((!bad, t)).or_default().push(i);
    }
    let mut stats = std::mem::take(&mut out.arts);
    for ((ok, t), v) in by {
        let first = &h.job.items[v[0]];
        let more = if v.len() > 1 { format!(" (and {} more file(s))", v.len() - 1) } else { String::new() };
        if ok {
            if let Some(s) = stats.get_mut(&first.kind) {
                if s.notes.len() < 6 {
                    s.notes.push(format!("{}{}: {}", first.path, more, t));
                }
            }
        } else {
            info.errors += v.len() as u64;
            if info.first_error.is_empty() {
                info.first_error = format!("{}: {}", first.path, t);
            }
            info.warnings.push(format!("{}{}: {}", first.path, more, t));
        }
    }
    // what was looked for, found or not
    let mut rows: Vec<ArtStat> = Vec::new();
    let mut add = |name: &str, s: Option<ArtStat>| {
        let mut s = s.unwrap_or(ArtStat { first: NO_TS, last: NO_TS, ..Default::default() });
        s.name = name.into();
        match rows.iter_mut().find(|r| r.name == name) {
            Some(r) => {
                r.files += s.files;
                r.bytes += s.bytes;
                r.records += s.records;
                r.failed += s.failed;
                r.first = crate::rules::min_ts(r.first, s.first);
                r.last = crate::rules::max_ts(r.last, s.last);
                r.notes.extend(s.notes);
            }
            None => rows.push(s),
        }
    };
    let mut ev = ArtStat { first: NO_TS, last: NO_TS, ..Default::default() };
    for l in &info.logs {
        ev.files += 1;
        ev.bytes += l.size;
        ev.records += l.records;
        if l.records > 0 && l.min_ts != i64::MAX {
            ev.first = crate::rules::min_ts(ev.first, l.min_ts);
            ev.last = crate::rules::max_ts(ev.last, l.max_ts);
        }
    }
    add(Kind::Evtx.label(), Some(ev));
    for k in [
        Kind::System, Kind::Software, Kind::Sam, Kind::NtUser, Kind::UsrClass, Kind::Amcache, Kind::Prefetch, Kind::Srum, Kind::Lnk, Kind::AutoDest, Kind::CustomDest, Kind::RdpFile, Kind::RdpCache, Kind::Task, Kind::Job,
        Kind::PsHistory, Kind::PsTranscript, Kind::Usn, Kind::Name, Kind::Ual, Kind::UalNames, Kind::Timeline, Kind::Pca, Kind::FwLog, Kind::KnownHosts, Kind::AuthKeys, Kind::SshdLog, Kind::TvIn, Kind::TvOut, Kind::AnyDesk,
        Kind::RustDesk, Kind::UltraViewer, Kind::ConnFile, Kind::DefenderLog, Kind::Recycled,
    ] {
        add(k.label(), stats.remove(&k));
    }
    info.arts = rows;
    // the computer
    let sys = hunt::main_hive(&h.job.items, Kind::System);
    if let Some(net) = sys.and_then(|i| hunt::open_hive(i).ok()).as_ref().and_then(crate::regf::system_net) {
        let cn = norm_host(&net.computer_name);
        if !cn.is_empty() {
            if out.host_counts.is_empty() {
                info.warnings.retain(|w| !w.contains("distinct event-log computer names"));
            }
            let logs_say = out.host_counts.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))).map(|x| x.0.clone());
            if let Some(l) = logs_say.filter(|l| *l != cn) {
                info.warnings.push(format!("the registry names this computer {}, most event-log records name it {}: it was renamed, or logs of another computer are among the files", cn, l));
            }
            info.host = cn;
            info.host_source = "computer name in the SYSTEM registry hive".into();
        }
        for (kind, ip, ts) in &net.addrs {
            out.netcfg.push(NetCfg { host: String::new(), file: file_idx, ip: ip.clone(), kind, ts: if *ts == 0 { NO_TS } else { evtxfile::filetime_us(*ts) } });
        }
        if let Some((name, bias)) = &net.time_zone {
            out.tzcfg.push(TzCfg { host: String::new(), file: file_idx, name: name.clone(), bias: *bias, source: "SYSTEM hive" });
        }
    } else if out.host_counts.is_empty() {
        info.host = "UNKNOWN-HOST".into();
        info.host_source = "no readable SYSTEM hive and no event logs; set the name with the host override".into();
    }
    // one fact, one finding: shadow copies repeat what the current state says
    out.findings.sort_by_key(|f| f.ev.line);
    let mut seen = std::collections::HashSet::new();
    out.findings.retain(|f| f.ev.fact == 0 || seen.insert((f.ev.fact, f.rule, f.title.clone(), f.target.clone(), f.dst_host.clone(), f.dst_ip.clone())));
    info.findings = out.findings.len() as u64;
    // keep the paths evidence points to
    let logs = h.job.base - 1;
    let mut used: Vec<u64> = out.findings.iter().map(|f| f.ev.line).filter(|l| *l > logs).collect();
    used.sort_unstable();
    used.dedup();
    for f in out.findings.iter_mut().filter(|f| f.ev.line > logs) {
        f.ev.line = logs + 1 + used.binary_search(&f.ev.line).unwrap_or(0) as u64;
    }
    info.paths = used.iter().map(|l| h.job.items[(l - logs - 1) as usize].path.clone()).collect();
}

// ----- native EVTX -----

/// Text of the first `<tag>…</tag>` in rendered event XML.
fn xml_text<'x>(xml: &'x str, tag: &str) -> &'x str {
    let open = format!("<{}>", tag);
    xml.find(&open)
        .map(|p| &xml[p + open.len()..])
        .and_then(|r| r.find('<').map(|e| &r[..e]))
        .unwrap_or("")
}

/// Reads every .evtx file of the input chunk by chunk; workers parse the chunks.
fn read_evtx(path: &Path, tx: &std::sync::mpsc::SyncSender<Batch>, prog: &Progress, info: &mut FileInfo) -> Result<u64, String> {
    let files = evtx_paths(path);
    if files.is_empty() {
        return Err("no .evtx event logs found".into());
    }
    const PER_BATCH: usize = 16;
    for (k, f) in files.iter().enumerate() {
        if prog.cancelled() {
            return Err("cancelled".into());
        }
        let fname = f.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        if files.len() > 1 {
            prog.set_stage(&format!("Reading event logs {}/{}: {}", k + 1, files.len(), fname));
        }
        let ef = match evtxfile::EvtxFile::open(f) {
            Ok(x) => x,
            Err(e) => {
                info.errors += 1;
                info.warnings.push(format!("{}: skipped, {}", fname, e));
                prog.bytes_done.fetch_add(file_size(f), Ordering::Relaxed);
                continue;
            }
        };
        if ef.version.0 != 3 {
            info.warnings.push(format!("{}: unexpected EVTX format version {}.{}", fname, ef.version.0, ef.version.1));
        }
        prog.bytes_done.fetch_add(4096.min(ef.size), Ordering::Relaxed);
        let name: Arc<str> = Arc::from(f.display().to_string().as_str());
        let mut batch = Vec::with_capacity(PER_BATCH);
        for i in 0..ef.chunks {
            if prog.cancelled() {
                return Err("cancelled".into());
            }
            let mut buf = Vec::new();
            if let Err(e) = ef.read_chunk(i, &mut buf) {
                info.errors += 1;
                info.warnings.push(format!("{}: read stopped at {}", fname, e));
                break;
            }
            prog.bytes_done.fetch_add(evtxfile::CHUNK_SIZE as u64, Ordering::Relaxed);
            batch.push((name.clone(), k as u32 + 1, buf));
            if batch.len() >= PER_BATCH && tx.send(Batch::Evtx(std::mem::replace(&mut batch, Vec::with_capacity(PER_BATCH)))).is_err() {
                return Err("analysis workers stopped".into());
            }
        }
        if !batch.is_empty() && tx.send(Batch::Evtx(batch)).is_err() {
            return Err("analysis workers stopped".into());
        }
        if ef.partial >= 512 && !prog.cancelled() {
            // a truncated copy: read the incomplete last chunk as far as it goes
            info.warnings.push(format!(
                "{}: the file ends inside chunk {} ({} of 65536 bytes): the copy is truncated; records in that chunk were read as far as they are complete",
                fname, ef.chunks, ef.partial
            ));
            let mut buf = Vec::new();
            if ef.read_partial(&mut buf).is_ok() && tx.send(Batch::Evtx(vec![(name.clone(), k as u32 + 1, buf)])).is_err() {
                return Err("analysis workers stopped".into());
            }
        } else if ef.partial > 0 {
            info.warnings.push(format!("{}: {} bytes after the last complete chunk were ignored (truncated copy?)", fname, ef.partial));
        }
        let tail = ef.size.saturating_sub(4096 + ef.chunks * evtxfile::CHUNK_SIZE as u64);
        prog.bytes_done.fetch_add(tail, Ordering::Relaxed);
    }
    Ok(0)
}

/// Per-log statistics and warnings for natively read event logs: (key, name to show, size).
fn evtx_summary(files: &[(String, String, u64)], info: &mut FileInfo, out: &Out) {
    let (mut recovered, mut rec_logs, mut damaged) = (0u64, 0usize, Vec::new());
    for (key, name, size) in files {
        let mut lp = out.evtx_logs.get(key).cloned().unwrap_or_else(|| LogPart::new(key));
        lp.name = name.clone();
        lp.size = *size;
        if lp.recovered > 0 {
            recovered += lp.recovered;
            rec_logs += 1;
        }
        if lp.errors > 0 || lp.bad_chunks > 0 {
            info.errors += lp.errors;
            damaged.push(format!(
                "{}: {} damaged record(s){}{}",
                lp.name,
                lp.errors,
                if lp.bad_chunks > 0 { format!(", {} chunk(s) with a damaged header", lp.bad_chunks) } else { String::new() },
                if lp.first_error.is_empty() { String::new() } else { format!(" (first: {})", lp.first_error) }
            ));
            if info.first_error.is_empty() {
                info.first_error = format!("{}: {}", lp.name, lp.first_error);
            }
        }
        info.logs.push(lp);
    }
    let n = damaged.len();
    for d in damaged.into_iter().take(12) {
        info.warnings.push(d);
    }
    if n > 12 {
        info.warnings.push(format!("{} more event log(s) with damaged records", n - 12));
    }
    if recovered > 0 {
        info.warnings.push(format!(
            "{} record(s) in {} log(s) were recovered from unused space inside the log (cleared or overwritten events); their evidence is marked \"recovered\"",
            recovered, rec_logs
        ));
    }
}

/// The SYSTEM hive of a triage collection, found next to its event logs
/// (`…\System32\winevt\Logs` → `…\System32\config\SYSTEM`).
pub fn find_system_hive(path: &Path) -> Option<PathBuf> {
    let dir = if path.is_dir() { path.to_path_buf() } else { path.parent()?.to_path_buf() };
    [dir.join("SYSTEM"), dir.join("..").join("..").join("config").join("SYSTEM"), dir.join("..").join("config").join("SYSTEM")]
        .into_iter()
        .find(|c| c.is_file())
        .map(|c| c.canonicalize().map(|p| PathBuf::from(p.display().to_string().trim_start_matches(r"\\?\"))).unwrap_or(c))
}

/// Own addresses and gateway from the SYSTEM hive next to the logs, plus the scope note.
fn evtx_hive(path: &Path, file_idx: u32, info: &mut FileInfo, out: &mut Out) {
    let mut used = false;
    if let Some(hp) = find_system_hive(path) {
        match crate::regf::Hive::open(&hp).ok().as_ref().and_then(crate::regf::system_net) {
            Some(net) => {
                used = true;
                let cn = norm_host(&net.computer_name);
                if !cn.is_empty() && !info.host.is_empty() && cn != info.host {
                    info.warnings.push(format!(
                        "the SYSTEM hive at {} names the computer {}, but the event logs say {}; its network configuration was not used",
                        hp.display(),
                        cn,
                        info.host
                    ));
                } else if net.addrs.is_empty() {
                    info.warnings.push(format!("SYSTEM hive {} ({}) lists no IPv4 interface addresses", hp.display(), net.control_set));
                } else {
                    let list = |k: &dyn Fn(&str) -> bool| net.addrs.iter().filter(|a| k(a.0)).map(|a| a.1.clone()).collect::<Vec<_>>().join(", ");
                    info.warnings.push(format!(
                        "network configuration read from the SYSTEM hive {} ({}): own address {}; gateway {}",
                        hp.display(),
                        net.control_set,
                        nz_or(&list(&|k| k != "gateway"), "none"),
                        nz_or(&list(&|k| k == "gateway"), "none")
                    ));
                    for (kind, ip, ts) in &net.addrs {
                        out.netcfg.push(NetCfg { host: String::new(), file: file_idx, ip: ip.clone(), kind, ts: if *ts == 0 { NO_TS } else { evtxfile::filetime_us(*ts) } });
                    }
                }
                if cn.is_empty() || info.host.is_empty() || cn == info.host {
                    if let Some((name, bias)) = &net.time_zone {
                        out.tzcfg.push(TzCfg { host: String::new(), file: file_idx, name: name.clone(), bias: *bias, source: "SYSTEM hive" });
                    }
                }
            }
            None => info.warnings.push(format!("{} is not a readable SYSTEM hive; the host's own address is unknown", hp.display())),
        }
    }
    info.warnings.push(if used {
        "Event logs only (plus the SYSTEM hive for the host's network configuration): registry run keys, Prefetch/Amcache, file-system and browser artefacts are not analysed. Process the whole collection with plaso for those.".to_string()
    } else {
        "Event logs only: registry, Prefetch/Amcache, file-system and browser artefacts are not analysed, and the host's own IP address is unknown (no SYSTEM hive next to the logs), so connections from the host to itself can look like remote access. Process the whole collection with plaso, or keep the logs in their Windows\\System32\\winevt\\Logs folder next to config\\SYSTEM.".to_string()
    });
}

fn nz_or(s: &str, d: &str) -> String {
    if s.is_empty() {
        d.to_string()
    } else {
        s.to_string()
    }
}

// ----- CSV -----

fn open_csv(path: &Path) -> Result<(csv::Reader<BufReader<File>>, Layout), String> {
    // delimiter sniffing on the header line
    let mut first = String::new();
    {
        let f = File::open(path).map_err(|e| e.to_string())?;
        let mut br = BufReader::new(f);
        br.read_line(&mut first).map_err(|e| e.to_string())?;
    }
    let first = first.trim_start_matches('\u{feff}');
    let counts = [(b',', first.matches(',').count()), (b'\t', first.matches('\t').count()), (b'|', first.matches('|').count()), (b';', first.matches(';').count())];
    let delim = counts.iter().max_by_key(|c| c.1).map(|c| c.0).unwrap_or(b',');
    let f = File::open(path).map_err(|e| e.to_string())?;
    let mut rdr = csv::ReaderBuilder::new().delimiter(delim).flexible(true).has_headers(true).buffer_capacity(1 << 20).from_reader(BufReader::with_capacity(1 << 20, f));
    let headers: Vec<String> = rdr
        .byte_headers()
        .map_err(|e| format!("cannot read CSV header: {}", e))?
        .iter()
        .map(|h| String::from_utf8_lossy(h).trim_start_matches('\u{feff}').trim().to_string())
        .collect();
    let l2t = headers.len() >= 17 && headers[0].eq_ignore_ascii_case("date") && headers[1].eq_ignore_ascii_case("time") && headers[3].eq_ignore_ascii_case("macb");
    Ok((rdr, Layout::new(headers, l2t)))
}

fn read_csv(mut rdr: csv::Reader<BufReader<File>>, tx: &std::sync::mpsc::SyncSender<Batch>, prog: &Progress) -> Result<u64, String> {
    let mut batch = Vec::with_capacity(BATCH);
    let mut row: u64 = 0;
    let mut last_bytes: u64 = 0;
    loop {
        if prog.cancelled() {
            return Err("cancelled".into());
        }
        let mut rec = csv::ByteRecord::new();
        match rdr.read_byte_record(&mut rec) {
            Ok(true) => {
                row += 1;
                let line = rec.position().map(|p| p.line()).unwrap_or(row + 1);
                batch.push((rec, row, line));
                if batch.len() >= BATCH {
                    let pos = rdr.position().byte();
                    prog.bytes_done.fetch_add(pos - last_bytes, Ordering::Relaxed);
                    prog.rows.fetch_add(batch.len() as u64, Ordering::Relaxed);
                    last_bytes = pos;
                    if tx.send(Batch::Csv(std::mem::replace(&mut batch, Vec::with_capacity(BATCH)))).is_err() {
                        break;
                    }
                }
            }
            Ok(false) => break,
            Err(e) => {
                // skip malformed record but keep going
                if let csv::ErrorKind::Io(_) = e.kind() {
                    return Err(e.to_string());
                }
                continue;
            }
        }
    }
    let pos = rdr.position().byte();
    prog.bytes_done.fetch_add(pos.saturating_sub(last_bytes), Ordering::Relaxed);
    prog.rows.fetch_add(batch.len() as u64, Ordering::Relaxed);
    if !batch.is_empty() {
        let _ = tx.send(Batch::Csv(batch));
    }
    Ok(row)
}

fn csv_get<'a>(r: &'a csv::ByteRecord, l: &Layout, name: &str) -> &'a [u8] {
    l.col(name).and_then(|i| r.get(i)).unwrap_or(b"")
}

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// l2tcsv: date and time are written in the zone of the `timezone` column (UTC by default).
fn l2t_ts(r: &csv::ByteRecord, l: &Layout) -> i64 {
    match parse_l2t(&s(csv_get(r, l, "date")), &s(csv_get(r, l, "time"))) {
        Some(t) => crate::tz::l2t_to_utc(csv_get(r, l, "timezone"), t),
        None => NO_TS,
    }
}

/// Timestamp of a CSV row, for rows the prefilter skips (file time span only).
fn csv_ts(r: &csv::ByteRecord, l: &Layout) -> i64 {
    if l.l2t {
        return l2t_ts(r, l);
    }
    let dt = csv_get(r, l, "datetime");
    let dt = if dt.is_empty() { csv_get(r, l, "date") } else { dt };
    let dt = if dt.is_empty() { csv_get(r, l, "timestamp") } else { dt };
    let dts = s(dt);
    parse_iso(&dts).or_else(|| dts.trim().parse::<i64>().ok().filter(|v| *v > 100_000_000_000_000)).unwrap_or(NO_TS)
}

/// Value of a simple string field (no escapes) located by its `"name": "` prefix.
fn json_str_field<'a>(line: &'a [u8], key: &[u8]) -> &'a [u8] {
    let Some(p) = memchr::memmem::find(line, key) else { return b"" };
    let rest = &line[p + key.len()..];
    match memchr::memchr2(b'"', b'\\', rest) {
        Some(e) if rest[e] == b'"' => &rest[..e],
        _ => b"",
    }
}

/// Top-level "timestamp" (µs) of a json_line row without a full parse. plaso writes the
/// nested "date_time" object (which has its own "timestamp" in its own unit) before the
/// event's top-level "timestamp", so the last occurrence is the top-level one.
fn json_ts(line: &[u8]) -> i64 {
    let Some(p) = memchr::memmem::rfind(line, b"\"timestamp\":") else { return NO_TS };
    let rest = &line[p + 12..];
    let rest = &rest[rest.iter().take_while(|c| c.is_ascii_whitespace()).count()..];
    let n = rest.iter().take_while(|c| c.is_ascii_digit() || **c == b'-' || **c == b'.').count();
    std::str::from_utf8(&rest[..n]).ok().and_then(|v| v.parse::<f64>().ok()).map(|v| v as i64).filter(|v| *v != 0).unwrap_or(NO_TS)
}

fn csv_rec<'a>(file: u32, r: &'a csv::ByteRecord, row: u64, line: u64, l: &'a Layout) -> Rec<'a> {
    let (ts, ts_desc, parser, source_long, display_name, message, hostname, username);
    if l.l2t {
        ts = l2t_ts(r, l);
        ts_desc = s(csv_get(r, l, "type"));
        parser = s(csv_get(r, l, "format"));
        source_long = s(csv_get(r, l, "sourcetype"));
        display_name = s(csv_get(r, l, "filename"));
        message = s(csv_get(r, l, "desc"));
        hostname = s(csv_get(r, l, "host"));
        username = s(csv_get(r, l, "user"));
    } else {
        let dt = csv_get(r, l, "datetime");
        let dt = if dt.is_empty() { csv_get(r, l, "date") } else { dt };
        let dt = if dt.is_empty() { csv_get(r, l, "timestamp") } else { dt };
        let dts = s(dt);
        ts = parse_iso(&dts).or_else(|| dts.trim().parse::<i64>().ok().filter(|v| *v > 100_000_000_000_000)).unwrap_or(NO_TS);
        ts_desc = s(csv_get(r, l, "timestamp_desc"));
        parser = s(csv_get(r, l, "parser"));
        source_long = s(csv_get(r, l, "source_long"));
        display_name = {
            let d = csv_get(r, l, "display_name");
            if d.is_empty() {
                s(csv_get(r, l, "filename"))
            } else {
                s(d)
            }
        };
        message = {
            let m = csv_get(r, l, "message");
            if m.is_empty() {
                s(csv_get(r, l, "desc"))
            } else {
                s(m)
            }
        };
        hostname = {
            let h = csv_get(r, l, "hostname");
            if h.is_empty() {
                s(csv_get(r, l, "computer_name"))
            } else {
                s(h)
            }
        };
        username = s(csv_get(r, l, "username"));
    }
    let data_type = s(csv_get(r, l, "data_type"));
    let pl = parser.to_ascii_lowercase();
    let is_evtx = pl.contains("winevt") || source_long.eq_ignore_ascii_case("WinEVTX") || source_long.eq_ignore_ascii_case("WinEVT") || data_type.starts_with("windows:evt");
    let mut evtx = None;
    if is_evtx || looks_evtx_msg(&message) {
        let mut e = evtx::from_message(&message).unwrap_or_default();
        // structured columns (when added via --additional_fields) win
        let eid = s(csv_get(r, l, "event_identifier"));
        if let Ok(v) = eid.trim().parse::<u32>() {
            e.eid = v;
        }
        let sn = s(csv_get(r, l, "source_name"));
        if !sn.is_empty() {
            e.provider = sn;
        }
        let st = s(csv_get(r, l, "strings"));
        if st.starts_with('[') {
            e.strings = evtx::parse_pylist(&st).0;
        }
        if e.computer.is_empty() && !hostname.is_empty() {
            e.computer = hostname.clone();
        }
        let xml = csv_get(r, l, "xml_string");
        if !xml.is_empty() {
            evtx::parse_xml(&s(xml), &mut e);
        }
        if e.eid != 0 {
            e.finalize();
            if e.provider.to_ascii_lowercase().contains("sysmon") {
                evtx::sysmon_align(&mut e);
            }
            evtx = Some(e);
        }
    }
    Rec { file, row, line, ts, ts_desc, parser, data_type, source_long, display_name, message, hostname, username, evtx, raw_src: RawSrc::Csv(r, l) }
}

fn looks_evtx_msg(m: &str) -> bool {
    let b = m.as_bytes();
    if b.len() < 8 || b[0] != b'[' {
        return false;
    }
    let mut i = 1;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    i > 1 && m[i..].starts_with(" / 0x")
}

// ----- JSON line -----

fn read_jsonl(path: &Path, tx: &std::sync::mpsc::SyncSender<Batch>, prog: &Progress) -> Result<u64, String> {
    let f = File::open(path).map_err(|e| e.to_string())?;
    let mut br = BufReader::with_capacity(1 << 20, f);
    let mut batch = Vec::with_capacity(BATCH);
    let mut ln: u64 = 0;
    let mut rows: u64 = 0;
    loop {
        if prog.cancelled() {
            return Err("cancelled".into());
        }
        let mut buf = Vec::with_capacity(512);
        let n = br.read_until(b'\n', &mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        ln += 1;
        prog.bytes_done.fetch_add(n as u64, Ordering::Relaxed);
        // trim
        while matches!(buf.last(), Some(b'\n') | Some(b'\r')) {
            buf.pop();
        }
        if ln == 1 && buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
            buf.drain(0..3);
        }
        if buf.is_empty() || buf[0] != b'{' {
            continue;
        }
        rows += 1;
        batch.push((buf, ln));
        if batch.len() >= BATCH {
            prog.rows.fetch_add(batch.len() as u64, Ordering::Relaxed);
            if tx.send(Batch::Json(std::mem::replace(&mut batch, Vec::with_capacity(BATCH)))).is_err() {
                break;
            }
        }
    }
    prog.rows.fetch_add(batch.len() as u64, Ordering::Relaxed);
    if !batch.is_empty() {
        let _ = tx.send(Batch::Json(batch));
    }
    Ok(rows)
}

const SKIP_KEYS: &[&str] = &[
    "data_type", "parser", "display_name", "filename", "inode", "timestamp", "timestamp_desc", "date_time", "pathspec", "sha256_hash", "md5_hash", "sha1_hash", "_event_values_hash", "_parser_chain",
    "_event_data_stream_identifier", "xml_string", "message", "hostname", "username", "tag",
];

fn json_rec<'a>(file: u32, m: &'a Map<String, Value>, row: u64, line: u64, raw: RawSrc<'a>, ts_override: Option<i64>, desc_override: Option<&Arc<str>>) -> Rec<'a> {
    let g = |k: &str| m.get(k).map(json_str).unwrap_or_default();
    let ts = ts_override.unwrap_or_else(|| match m.get("timestamp") {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(NO_TS),
        Some(Value::String(s)) => s.parse().ok().or_else(|| parse_iso(s)).unwrap_or(NO_TS),
        _ => m.get("datetime").and_then(|v| v.as_str()).and_then(parse_iso).unwrap_or(NO_TS),
    });
    let ts = if ts == 0 { NO_TS } else { ts };
    let ts_desc = desc_override.map(|d| d.to_string()).unwrap_or_else(|| g("timestamp_desc"));
    let data_type = g("data_type");
    let mut parser = g("parser");
    if parser.is_empty() {
        parser = g("_parser_chain");
    }
    let display_name = {
        let d = g("display_name");
        if d.is_empty() {
            g("filename")
        } else {
            d
        }
    };
    let hostname = g("hostname");
    let username = g("username");
    let mut evtx = None;
    if data_type.starts_with("windows:evt") {
        let mut e = Evtx {
            eid: m.get("event_identifier").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            provider: g("source_name"),
            computer: if hostname.is_empty() { g("computer_name") } else { hostname.clone() },
            record: g("record_number"),
            ..Default::default()
        };
        if let Some(Value::Array(a)) = m.get("strings") {
            e.strings = a.iter().map(json_str).collect();
        }
        if let Some(Value::String(x)) = m.get("xml_string") {
            evtx::parse_xml(x, &mut e);
        }
        if let Some(Value::String(ms)) = m.get("message") {
            if e.eid == 0 {
                if let Some(pe) = evtx::from_message(ms) {
                    e = pe;
                }
            }
        }
        e.finalize();
        if e.provider.to_ascii_lowercase().contains("sysmon") {
            evtx::sysmon_align(&mut e);
        }
        if e.eid != 0 {
            evtx = Some(e);
        }
    }
    // message: provided, or synthesised from attributes
    let message = match m.get("message") {
        Some(Value::String(ms)) if !ms.is_empty() => ms.clone(),
        _ => {
            let mut s = String::new();
            if let Some(Value::String(kp)) = m.get("key_path") {
                s.push('[');
                s.push_str(kp);
                s.push_str("] ");
            }
            for (k, v) in m.iter() {
                if k.starts_with("__") || SKIP_KEYS.contains(&k.as_str()) || k == "key_path" || v.is_null() {
                    continue;
                }
                if v.is_object() && v.get("__type__").and_then(|t| t.as_str()) == Some("DateTimeValues") {
                    continue;
                }
                s.push_str(k);
                s.push_str(": ");
                s.push_str(&json_str(v));
                s.push(' ');
            }
            s
        }
    };
    Rec { file, row, line, ts, ts_desc, parser, data_type, source_long: String::new(), display_name, message, hostname, username, evtx, raw_src: raw }
}

// ----- .plaso -----

fn read_plaso(path: &Path, tx: &std::sync::mpsc::SyncSender<Batch>, prog: &Progress, info: &mut FileInfo) -> Result<u64, String> {
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    if wal.exists() {
        info.warnings.push("a -wal journal exists next to the .plaso file; uncommitted data in it is not read".into());
    }
    let db = sqlite::Db::open(path).map_err(|e| format!("cannot open .plaso: {}", e))?;
    let tables = db.tables().map_err(|e| e.to_string())?;
    let find = |n: &str| tables.iter().find(|t| t.name == n);
    let ev_t = find("event").ok_or("no 'event' table: not a plaso storage file")?;
    let ed_t = find("event_data").ok_or("no 'event_data' table (storage format too old?)")?;
    let mut compressed = true;
    if let Some(md) = find("metadata") {
        db.scan(md.root, |_, v| {
            if v.len() >= 2 && v[0].as_str() == Some("compression_format") {
                compressed = v[1].as_str() == Some("zlib");
            }
            if v.len() >= 2 && v[0].as_str() == Some("format_version") {
                info.warnings.push(format!("plaso storage format version {}", v[1].as_str().unwrap_or("?")));
            }
            true
        })
        .map_err(|e| e.to_string())?;
    }
    let col = |t: &sqlite::TableInfo, n: &str| t.columns.iter().position(|c| c == n);
    // Phase 1: events (timestamp, desc, data ref)
    prog.set_stage("reading .plaso event index");
    let mut descs: HashMap<String, Arc<str>> = HashMap::new();
    let mut events: Vec<(i64, i64, i64, Arc<str>)> = Vec::new(); // (data_id, event_id, ts, desc)
    let c_data = col(ev_t, "_data");
    let c_edi = col(ev_t, "_event_data_identifier").or_else(|| col(ev_t, "_event_data_row_identifier"));
    let c_ts = col(ev_t, "timestamp");
    let c_desc = col(ev_t, "timestamp_desc");
    let parse_ref = |s: &str| -> i64 { s.rsplit('.').next().and_then(|x| x.trim().parse().ok()).unwrap_or(-1) };
    let mut intern = |d: &str| -> Arc<str> {
        if let Some(a) = descs.get(d) {
            return a.clone();
        }
        let a: Arc<str> = Arc::from(d);
        descs.insert(d.to_string(), a.clone());
        a
    };
    let mut scan_err = None;
    db.scan(ev_t.root, |rowid, v| {
        if let (Some(ci), Some(ct)) = (c_edi, c_ts) {
            let data_id = match v.get(ci) {
                Some(sqlite::Val::Text(_)) => parse_ref(v[ci].as_str().unwrap_or("")),
                Some(x) => x.as_i64().unwrap_or(-1),
                None => -1,
            };
            let ts = v.get(ct).and_then(|x| x.as_i64()).unwrap_or(NO_TS);
            let desc = c_desc.and_then(|c| v.get(c)).and_then(|x| x.as_str()).unwrap_or("");
            events.push((data_id, rowid, ts, intern(desc)));
        } else if let Some(cd) = c_data {
            // legacy layout: JSON blob per event
            if let Some(b) = v.get(cd).and_then(|x| x.bytes()) {
                let raw = if compressed { miniz_oxide::inflate::decompress_to_vec_zlib(b).unwrap_or_default() } else { b.to_vec() };
                if let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(&raw) {
                    let ts = m.get("timestamp").and_then(|x| x.as_i64()).unwrap_or(NO_TS);
                    let desc = m.get("timestamp_desc").and_then(|x| x.as_str()).unwrap_or("");
                    let data_id = m
                        .get("_event_data_row_identifier")
                        .and_then(|x| x.as_i64())
                        .or_else(|| m.get("_event_data_identifier").and_then(|x| x.as_str()).map(parse_ref))
                        .unwrap_or(-1);
                    events.push((data_id, rowid, ts, intern(desc)));
                }
            }
        } else {
            scan_err = Some("unsupported 'event' table layout".to_string());
            return false;
        }
        true
    })
    .map_err(|e| e.to_string())?;
    if let Some(e) = scan_err {
        return Err(e);
    }
    events.sort_by_key(|e| (e.0, e.1));
    let total_events = events.len() as u64;
    // Phase 2: event_data in rowid order, merged with events
    prog.set_stage("reading .plaso event data");
    let c_blob = col(ed_t, "_data").ok_or("event_data has no _data column")?;
    let mut ei = 0usize;
    let mut batch: Vec<PlasoItem> = Vec::with_capacity(1024);
    let per_row_bytes = (info.size / (total_events.max(1))).max(1);
    let mut send_failed = false;
    db.scan(ed_t.root, |rowid, v| {
        if prog.cancelled() {
            return false;
        }
        while ei < events.len() && events[ei].0 < rowid {
            ei += 1;
        }
        let mut evs = Vec::new();
        while ei < events.len() && events[ei].0 == rowid {
            evs.push((events[ei].1, events[ei].2, events[ei].3.clone()));
            ei += 1;
        }
        if evs.is_empty() {
            return true;
        }
        prog.bytes_done.fetch_add(per_row_bytes * evs.len() as u64, Ordering::Relaxed);
        prog.rows.fetch_add(evs.len() as u64, Ordering::Relaxed);
        if let Some(b) = v.get(c_blob).and_then(|x| x.bytes()) {
            batch.push(PlasoItem { data_id: rowid, blob: b.to_vec(), compressed, events: evs });
        }
        if batch.len() >= 1024 {
            if tx.send(Batch::Plaso(std::mem::replace(&mut batch, Vec::with_capacity(1024)))).is_err() {
                send_failed = true;
                return false;
            }
        }
        true
    })
    .map_err(|e| e.to_string())?;
    if !batch.is_empty() && !send_failed {
        let _ = tx.send(Batch::Plaso(batch));
    }
    if prog.cancelled() {
        return Err("cancelled".into());
    }
    Ok(total_events)
}
