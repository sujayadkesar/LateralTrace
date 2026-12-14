//! Timeline input: format detection, streaming readers (CSV dynamic / l2tcsv,
//! json_line, .plaso SQLite storage) and the parallel analysis pipeline.

use crate::evtx::{self, Evtx};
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
}

impl Fmt {
    pub fn name(self) -> &'static str {
        match self {
            Fmt::Dynamic => "psort dynamic CSV",
            Fmt::L2t => "psort l2tcsv",
            Fmt::Jsonl => "psort json_line",
            Fmt::Plaso => "plaso storage (.plaso)",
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
        }
    }

    /// Structured attribute (JSON/plaso) or extra CSV column.
    pub fn attr(&self, k: &str) -> Option<String> {
        match &self.raw_src {
            RawSrc::Json(m) | RawSrc::Plaso(m, _, _) => m.get(k).filter(|v| !v.is_null()).map(json_str),
            RawSrc::Csv(r, l) => l.col(k).and_then(|i| r.get(i)).filter(|b| !b.is_empty()).map(|b| String::from_utf8_lossy(b).into_owned()),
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
    let mut f = File::open(path).map_err(|e| format!("cannot open: {}", e))?;
    let mut head = vec![0u8; 8192];
    let n = f.read(&mut head).map_err(|e| e.to_string())?;
    head.truncate(n);
    if head.starts_with(b"SQLite format 3\0") {
        return Ok(Fmt::Plaso);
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
    Err("unrecognised timeline format (expected psort dynamic/l2tcsv CSV, json_line or .plaso)".into())
}

/// Expand folders into supported timeline files.
pub fn expand_inputs(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn walk(p: &Path, out: &mut Vec<PathBuf>, depth: usize) {
        if depth > 6 {
            return;
        }
        if let Ok(rd) = std::fs::read_dir(p) {
            let mut ents: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            ents.sort();
            for e in ents {
                if e.is_dir() {
                    walk(&e, out, depth + 1);
                } else {
                    let ext = e.extension().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
                    if ["csv", "jsonl", "json", "plaso"].contains(&ext.as_str()) && detect(&e).is_ok() {
                        out.push(e);
                    }
                }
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
}

const BATCH: usize = 4096;

pub fn process_file(file_idx: u32, path: &Path, engine: &Arc<Engine>, prog: &Arc<Progress>, threads: usize) -> (FileInfo, Out) {
    let start = Instant::now();
    let mut info = FileInfo { path: path.display().to_string(), size: file_size(path), min_ts: NO_TS, max_ts: NO_TS, ..Default::default() };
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
    match read_res {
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
                "{} distinct event-log computer names in this file ({}); non-event-log artefacts are attributed to {}",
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
        }
        let added = out.findings.len() - before;
        if added > 0 {
            prog.findings.fetch_add(added as u64, Ordering::Relaxed);
        }
    }
    out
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

/// Timestamp of a CSV row, for rows the prefilter skips (file time span only).
fn csv_ts(r: &csv::ByteRecord, l: &Layout) -> i64 {
    if l.l2t {
        return parse_l2t(&s(csv_get(r, l, "date")), &s(csv_get(r, l, "time"))).unwrap_or(NO_TS);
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
        ts = parse_l2t(&s(csv_get(r, l, "date")), &s(csv_get(r, l, "time"))).unwrap_or(NO_TS);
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
