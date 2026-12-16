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
}

impl Fmt {
    pub fn name(self) -> &'static str {
        match self {
            Fmt::Dynamic => "psort dynamic CSV",
            Fmt::L2t => "psort l2tcsv",
            Fmt::Jsonl => "psort json_line",
            Fmt::Plaso => "plaso storage (.plaso)",
            Fmt::Evtx => "Windows event logs (native EVTX)",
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
        }
    }

    /// Structured attribute (JSON/plaso) or extra CSV column.
    pub fn attr(&self, k: &str) -> Option<String> {
        match &self.raw_src {
            RawSrc::Json(m) | RawSrc::Plaso(m, _, _) => m.get(k).filter(|v| !v.is_null()).map(json_str),
            RawSrc::Csv(r, l) => l.col(k).and_then(|i| r.get(i)).filter(|b| !b.is_empty()).map(|b| String::from_utf8_lossy(b).into_owned()),
            RawSrc::Evtx(..) => None,
        }
    }

    pub fn evidence(&self) -> Evidence {
        let mut log_source;
        if let Some(e) = &self.evtx {
            let file = self.display_name.rsplit(|c| c == '/' || c == '\\').next().unwrap_or("").replace("%4", "/");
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
        return if evtx_paths(path).is_empty() { Err("folder holds no .evtx event logs".into()) } else { Ok(Fmt::Evtx) };
    }
    let mut f = File::open(path).map_err(|e| format!("cannot open: {}", e))?;
    let mut head = vec![0u8; 8192];
    let n = f.read(&mut head).map_err(|e| e.to_string())?;
    head.truncate(n);
    if head.starts_with(b"SQLite format 3\0") {
        return Ok(Fmt::Plaso);
    }
    if evtxfile::is_evtx(&head) {
        return Ok(Fmt::Evtx);
    }
    let text = String::from_utf8_lossy(&head);
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with('{') {
        return Ok(Fmt::Jsonl);
    }
    let first = t.lines().next().unwrap_or("").to_ascii_lowercase();
    if first.starts_with("date,time,timezone,macb") {
        return Ok(Fmt::L2t);
    }
    if first.contains("datetime") || first.contains("timestamp") || first.contains("message") || first.contains(",desc,") {
        return Ok(Fmt::Dynamic);
    }
    Err("unrecognised input (expected psort dynamic/l2tcsv CSV, json_line, .plaso or a Windows .evtx event log)".into())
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

/// Bytes an input will read (a folder of event logs counts its .evtx files).
pub fn input_size(path: &Path) -> u64 {
    if path.is_dir() {
        evtx_paths(path).iter().map(|p| file_size(p)).sum()
    } else {
        file_size(path)
    }
}

/// Expand folders into supported inputs. A folder that directly holds .evtx event
/// logs (e.g. `Windows\System32\winevt\Logs` in a triage collection) becomes one
/// input, analysed as one host's event log set.
pub fn expand_inputs(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn walk(p: &Path, out: &mut Vec<PathBuf>, depth: usize) {
        if depth > 8 {
            return;
        }
        if let Ok(rd) = std::fs::read_dir(p) {
            let mut ents: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            ents.sort();
            let mut has_evtx = false;
            for e in ents {
                if e.is_dir() {
                    walk(&e, out, depth + 1);
                } else if is_evtx_name(&e) {
                    has_evtx = true;
                } else {
                    let ext = e.extension().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
                    if ["csv", "jsonl", "json", "plaso"].contains(&ext.as_str()) && detect(&e).is_ok() {
                        out.push(e);
                    }
                }
            }
            if has_evtx {
                out.push(p.to_path_buf());
            }
        }
    }
    for p in paths {
        if p.is_dir() {
            walk(p, &mut out, 0);
        } else {
            out.push(p.clone());
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|p| seen.insert(p.canonicalize().unwrap_or(p.clone())));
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

    let read_res: Result<u64, String> = match fmt {
        Fmt::Dynamic | Fmt::L2t => read_csv(csv_reader.take().unwrap(), &tx, prog),
        Fmt::Jsonl => read_jsonl(path, &tx, prog),
        Fmt::Plaso => read_plaso(path, &tx, prog, &mut info),
        Fmt::Evtx => read_evtx(path, &tx, prog, &mut info),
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
        evtx_summary(path, &mut info, &out);
    }
    match read_res {
        Ok(_) if fmt == Fmt::Evtx => info.rows = out.rows,
        Ok(rows) => info.rows = rows,
        Err(e) => {
            info.errors += 1;
            if info.first_error.is_empty() {
                info.first_error = e.clone();
            }
            info.warnings.push(format!("read stopped early: {}", e));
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
                    let co = evtxfile::parse_chunk(data, true);
                    prog.rows.fetch_add(co.records.len() as u64, Ordering::Relaxed);
                    let mut st = LogPart::new(path);
                    st.errors = co.errors as u64;
                    st.bad_chunks = co.bad_header as u64;
                    st.first_error = co.first_error.clone();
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
                            line: *log_no as u64,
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
                        engine.analyze(&rec, &mut out);
                    }
                    out.evtx_logs.entry(path.to_string()).or_insert_with(|| LogPart::new(path)).merge(&st);
                }
            }
        }
        let added = out.findings.len() - before;
        if added > 0 {
            prog.findings.fetch_add(added as u64, Ordering::Relaxed);
        }
    }
    out.l2t_zones = crate::tz::take_stats();
    out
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
        let mut ef = match evtxfile::EvtxFile::open(f) {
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

/// Per-log statistics and warnings for a native EVTX input.
fn evtx_summary(path: &Path, info: &mut FileInfo, out: &Out) {
    let files = evtx_paths(path);
    info.format = if path.is_dir() { format!("Windows event logs (native EVTX, {} files)", files.len()) } else { Fmt::Evtx.name().to_string() };
    let (mut recovered, mut rec_logs, mut damaged) = (0u64, 0usize, Vec::new());
    for f in &files {
        let key = f.display().to_string();
        let mut lp = out.evtx_logs.get(&key).cloned().unwrap_or_else(|| LogPart::new(&key));
        lp.name = f.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        lp.size = file_size(f);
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
