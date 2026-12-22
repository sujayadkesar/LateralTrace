//! LateralTrace — remote access & lateral movement analyzer for disk images, plaso timelines and Windows event logs.
//!
//! One self-contained executable:
//!   * no arguments (or double-click)  -> Win32 GUI
//!   * `LateralTrace analyze ...`      -> command line
//!
//! The analysis is deterministic: identical inputs always produce the same
//! findings, ids, chains and report.

mod art;
mod correlate;
mod disk;
mod evtx;
mod evtxfile;
#[cfg(windows)]
mod gui;
mod imgcmd;
mod input;
mod kb;
mod model;
mod regf;
mod report;
mod cor_art;
mod rules;
mod rules_art;
mod sqlite;
mod story;
mod tz;
mod util;

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Everything a run needs; shared by CLI and GUI.
#[derive(Clone, Default)]
pub struct RunConfig {
    pub inputs: Vec<PathBuf>,
    pub output: PathBuf,
    pub json_out: Option<PathBuf>,
    pub case: String,
    /// file name (lower-case, no directory) or full path -> host name
    pub host_overrides: Vec<(String, String)>,
    pub max_per_rule: usize,
    /// Hours a pivot-chain hop may follow the previous one (None = default 24, 0 = unlimited).
    pub chain_window_h: Option<f64>,
    pub threads: usize,
    pub command: String,
}

pub struct RunResult {
    pub output: PathBuf,
    pub files: usize,
    pub rows: u64,
    pub findings: usize,
    pub high: usize,
    pub edges: usize,
    pub chains: usize,
    pub seconds: f64,
    pub summary: Vec<String>,
    /// inputs with evidence that could not be read at all
    pub incomplete: usize,
}

fn now_us() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

pub fn default_threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 32)
}

fn override_for(path: &Path, ov: &[(String, String)]) -> Option<String> {
    let full = path.display().to_string().to_ascii_lowercase();
    let name = path.file_name().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    for (k, v) in ov {
        let k = k.to_ascii_lowercase();
        if k == full || k == name || full.ends_with(&k) {
            return Some(v.trim().to_ascii_uppercase());
        }
    }
    None
}

/// Runs the full pipeline: parse -> rules -> correlate -> report.
pub fn run_analysis(cfg: &RunConfig, prog: &Arc<input::Progress>) -> Result<RunResult, String> {
    let t0 = Instant::now();
    prog.set_stage("Collecting input files");
    let files = input::expand_inputs(&cfg.inputs);
    if files.is_empty() {
        return Err("No input found (expected a disk image, a collected folder, Windows .evtx event logs, or plaso output: .plaso, json_line, dynamic or l2tcsv CSV).".into());
    }
    for o in std::iter::once(&cfg.output).chain(&cfg.json_out) {
        if let Ok(c) = o.canonicalize() {
            if files.iter().any(|f| f.canonicalize().is_ok_and(|f| f == c)) {
                return Err(format!("{} is one of the inputs; the report must not overwrite evidence.", o.display()));
            }
        }
        if o.is_file() && matches!(disk::sniff(o), Some(Ok(_))) {
            return Err(format!("{} is a disk image; the report must not overwrite evidence.", o.display()));
        }
        util::can_write(o)?;
    }
    let total: u64 = files.iter().map(|p| input::input_size(p)).sum();
    prog.bytes_total.store(total.max(1), Ordering::Relaxed);
    prog.bytes_done.store(0, Ordering::Relaxed);
    prog.rows.store(0, Ordering::Relaxed);
    prog.findings.store(0, Ordering::Relaxed);
    prog.log(format!("{} input file(s), {}", files.len(), util::human_bytes(total)));

    prog.set_stage("Loading detection knowledge base");
    let engine = Arc::new(rules::Engine::new());
    let threads = if cfg.threads == 0 { default_threads() } else { cfg.threads };

    let mut infos = Vec::new();
    let mut all = rules::Out::default();
    for (i, path) in files.iter().enumerate() {
        if prog.cancelled() {
            return Err("Cancelled.".into());
        }
        prog.set_stage(&format!(
            "Parsing {}/{}: {}",
            i + 1,
            files.len(),
            path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()
        ));
        let (mut info, out) = input::process_file(i as u32, path, &engine, prog, threads);
        if let Some(h) = override_for(path, &cfg.host_overrides) {
            info.host = h;
            info.host_source = "set by analyst (host override)".into();
        }
        prog.log(format!(
            "{} [{}] host={} rows={} findings={} errors={} {:.1}s",
            path.display(),
            info.format,
            info.host,
            info.rows,
            info.findings,
            info.errors,
            info.seconds
        ));
        if !info.first_error.is_empty() {
            prog.log(format!("  first error: {}", info.first_error));
        }
        for w in &info.lost {
            prog.log(format!("  evidence is missing: {}", w));
        }
        for w in info.warnings.iter().take(3) {
            prog.log(format!("  note: {}", w));
        }
        if info.warnings.len() > 3 {
            prog.log(format!("  {} more remarks on this input in the report under Sources & method", info.warnings.len() - 3));
        }
        let lost = info.lost.clone();
        info.warnings.splice(0..0, lost);
        infos.push(info);
        all.merge(out);
    }
    if prog.cancelled() {
        return Err("Cancelled.".into());
    }

    prog.set_stage("Correlating sessions, chains and graph");
    let opts = correlate::Options {
        max_per_rule: if cfg.max_per_rule == 0 { 20000 } else { cfg.max_per_rule },
        chain_window_us: (cfg.chain_window_h.unwrap_or(24.0).max(0.0) * 3_600_000_000.0) as i64,
    };
    let t_cor = std::time::Instant::now();
    if std::env::var_os("LT_PROFILE").is_some() {
        eprintln!("[profile] reading total {:.2} s", t0.elapsed().as_secs_f64());
    }
    let mut a = correlate::correlate(infos, all, &opts);
    let lost: Vec<String> = a.files.iter().flat_map(|f| f.lost.iter().map(|l| format!("{}: evidence is missing: {}", util::base_name(&f.path), l))).collect();
    a.warnings.splice(0..0, lost);
    if std::env::var_os("LT_PROFILE").is_some() {
        eprintln!("[profile] correlate total {:.2} s", t_cor.elapsed().as_secs_f64());
    }

    prog.set_stage("Writing HTML report");
    let meta = report::Meta {
        case: cfg.case.clone(),
        generated: now_us(),
        version: VERSION,
        elapsed: t0.elapsed().as_secs_f64(),
        command: cfg.command.clone(),
    };
    let t_rep = std::time::Instant::now();
    let html = report::render(&a, &meta);
    if std::env::var_os("LT_PROFILE").is_some() {
        eprintln!("[profile] report {:.2} s, {} bytes", t_rep.elapsed().as_secs_f64(), html.len());
    }
    if let Some(parent) = cfg.output.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    std::fs::write(&cfg.output, html.as_bytes()).map_err(|e| format!("Cannot write {}: {}", cfg.output.display(), e))?;
    if let Some(j) = &cfg.json_out {
        let data = report::build_json(&a, &meta);
        std::fs::write(j, data.as_bytes()).map_err(|e| format!("Cannot write {}: {}", j.display(), e))?;
    }

    let high = a.findings.iter().filter(|f| f.sev >= model::SEV_HIGH).count();
    let mut summary = Vec::new();
    summary.push(format!(
        "{} rows, {} findings ({} high/critical), {} graph edges, {} pivot chains",
        a.rows,
        a.findings.len(),
        high,
        a.edges.len(),
        a.chains.len()
    ));
    if let Some((fid, why)) = a.first_access {
        if let Some(f) = a.findings.iter().find(|f| f.id == fid) {
            let src = if !f.src_ip.is_empty() { f.src_ip.as_str() } else { f.src_host.as_str() };
            summary.push(format!(
                "First access ({}): {} {} -> {} as {} [{}]",
                why,
                util::fmt_ts(f.ts),
                if src.is_empty() { "?" } else { src },
                f.host,
                if f.user.is_empty() { "?" } else { f.user.as_str() },
                f.title
            ));
        }
    }
    for c in a.chains.iter().take(3) {
        let mut txt = String::new();
        for (k, s) in c.steps.iter().enumerate() {
            if let Some(e) = a.edges.get(s.edge as usize) {
                let lbl = |id: &str| id.split_once(':').map(|x| x.1.to_string()).unwrap_or_else(|| id.to_string());
                if k == 0 {
                    txt.push_str(&lbl(&e.src));
                }
                txt.push_str(&format!(" -[{}]-> {}", e.method, lbl(&e.dst)));
            }
        }
        summary.push(format!("Chain: {}", txt));
    }
    for w in &a.warnings {
        prog.log(format!("warning: {}", w));
    }
    Ok(RunResult {
        output: cfg.output.clone(),
        files: a.files.len(),
        rows: a.rows,
        findings: a.findings.len(),
        high,
        edges: a.edges.len(),
        chains: a.chains.len(),
        seconds: t0.elapsed().as_secs_f64(),
        summary,
        incomplete: a.files.iter().filter(|f| !f.lost.is_empty()).count(),
    })
}

const HELP: &str = "LateralTrace - remote access & lateral movement analyzer for disk images, plaso timelines and Windows event logs

USAGE
  LateralTrace.exe                       start the graphical interface
  LateralTrace.exe gui <input>...        start it with these inputs already listed
  LateralTrace.exe analyze [options] <input>...
  LateralTrace.exe evtx-xml <file.evtx>  print every record of an event log as XML, one per line,
                                         as the native reader renders it (recovered records are
                                         prefixed with <!-- recovered -->)
  LateralTrace.exe image-info <image>    show the container, partitions and volumes of an image
  LateralTrace.exe image-verify <image>  read the whole image and compare it with its stored hashes
  LateralTrace.exe artifacts <input> [--save <empty folder>]
                                         print every record read from the artifacts of an image or
                                         a collected folder as JSON lines; --save also copies the
                                         artifact files themselves out of the image

INPUTS
  Disk images: E01/Ex01 (all segments), raw/dd/img (also split as .001, .002 ...),
  VHD, VHDX, VMDK, VDI and QCOW2. Give the first file; nothing is mounted and the
  image is only read. NTFS volumes are searched for event logs, registry hives,
  prefetch, SRUM, jump lists, .rdp files, the RDP bitmap cache and about twenty
  more kinds of artifacts, in volume shadow copies too. A damaged or incomplete
  image is read as far as possible and the gaps are reported.

  Collected folders: a copy of a system drive (KAPE, Velociraptor, CyLR ...) or
  loose artifact files (NTUSER.DAT, SRUDB.dat, *.pf ...) are read the same way.

  Timelines and logs:
  psort dynamic CSV, psort l2tcsv, psort json_line (JSONL) and .plaso storage
  files, and Windows event logs (.evtx) read natively, without plaso: give a
  winevt\\Logs folder (or a single .evtx). Each folder that holds .evtx files is
  analysed as one host; if the triage copy also holds the SYSTEM hive
  (…\\System32\\config\\SYSTEM) the host's own IP addresses are read from it.
  Folders are searched recursively. Several hosts can be analysed together to
  reconstruct cross-host pivot chains.

OPTIONS
  -o, --output <file.html>     report path (default: LateralTrace_report.html)
      --case <name>            case name shown in the report
      --host <file>=<HOST>     force the host name of one input file
      --json <file.json>       also write the analysis data as JSON
      --max-per-rule <n>       keep at most n low/info findings per rule (default 20000;
                               medium+ and findings referenced by others are always kept)
      --chain-window <hours>   a pivot-chain hop must follow the previous hop within this
                               many hours (default 24; 0 = no limit)
      --threads <n>            parser worker threads (default: CPU count)
  -q, --quiet                  no progress output
  -h, --help                   this help
  -V, --version                version
";

fn cli(args: Vec<String>) -> i32 {
    let mut cfg = RunConfig { output: PathBuf::from("LateralTrace_report.html"), ..Default::default() };
    let mut quiet = false;
    let mut i = 1;
    if args.get(1).map(|s| s.as_str()) == Some("analyze") {
        i = 2;
    }
    let need = |i: usize, name: &str| -> Result<String, String> { args.get(i).cloned().ok_or_else(|| format!("{} needs a value", name)) };
    while i < args.len() {
        let a = args[i].as_str();
        let r: Result<(), String> = (|| {
            match a {
                "-h" | "--help" | "/?" => {
                    print!("{}", HELP);
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    println!("LateralTrace {}", VERSION);
                    std::process::exit(0);
                }
                "-o" | "--output" => {
                    cfg.output = PathBuf::from(need(i + 1, a)?);
                    i += 1;
                }
                "--case" => {
                    cfg.case = need(i + 1, a)?;
                    i += 1;
                }
                "--json" => {
                    cfg.json_out = Some(PathBuf::from(need(i + 1, a)?));
                    i += 1;
                }
                "--host" => {
                    let v = need(i + 1, a)?;
                    let (k, h) = v.rsplit_once('=').ok_or("--host expects <file>=<HOST>")?;
                    cfg.host_overrides.push((k.to_string(), h.to_string()));
                    i += 1;
                }
                "--max-per-rule" => {
                    cfg.max_per_rule = need(i + 1, a)?.parse().map_err(|_| "--max-per-rule expects a number")?;
                    i += 1;
                }
                "--chain-window" => {
                    cfg.chain_window_h = Some(need(i + 1, a)?.parse().map_err(|_| "--chain-window expects hours (0 = no limit)")?);
                    i += 1;
                }
                "--threads" => {
                    cfg.threads = need(i + 1, a)?.parse().map_err(|_| "--threads expects a number")?;
                    i += 1;
                }
                "-q" | "--quiet" => quiet = true,
                _ if a.starts_with('-') && a.len() > 1 => return Err(format!("unknown option {}", a)),
                _ => cfg.inputs.push(PathBuf::from(a)),
            }
            Ok(())
        })();
        if let Err(e) = r {
            eprintln!("error: {}\n\n{}", e, HELP);
            return 2;
        }
        i += 1;
    }
    if cfg.inputs.is_empty() {
        eprintln!("error: no input files\n\n{}", HELP);
        return 2;
    }
    cfg.command = args.iter().skip(1).cloned().collect::<Vec<_>>().join(" ");

    let prog = Arc::new(input::Progress::default());
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ticker = if quiet {
        None
    } else {
        let p = prog.clone();
        let d = done.clone();
        Some(std::thread::spawn(move || {
            let mut printed = 0usize;
            while !d.load(Ordering::Relaxed) {
                {
                    let log = p.log.lock().unwrap();
                    for l in &log[printed..] {
                        eprintln!("\r{:<100}", l);
                    }
                    printed = log.len();
                }
                let st = p.stage.lock().unwrap().clone();
                let tot = p.bytes_total.load(Ordering::Relaxed).max(1);
                let pct = (p.bytes_done.load(Ordering::Relaxed) as f64 * 100.0 / tot as f64).min(100.0);
                let line = format!("{:5.1}%  rows {}  findings {}  {}", pct, p.rows.load(Ordering::Relaxed), p.findings.load(Ordering::Relaxed), util::truncate(&st, 60));
                eprint!("\r{:<100}", line);
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            let log = p.log.lock().unwrap();
            for l in &log[printed..] {
                eprintln!("\r{:<100}", l);
            }
            eprint!("\r{:<100}\r", "");
        }))
    };
    let res = run_analysis(&cfg, &prog);
    done.store(true, Ordering::Relaxed);
    if let Some(t) = ticker {
        let _ = t.join();
    }
    match res {
        Ok(r) => {
            if !quiet {
                for s in &r.summary {
                    eprintln!("{}", s);
                }
            }
            println!(
                "Report written: {} ({} files, {} rows, {} findings, {} high/critical, {:.1}s)",
                r.output.display(),
                r.files,
                r.rows,
                r.findings,
                r.high,
                r.seconds
            );
            0
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 {
        #[cfg(windows)]
        {
            gui::detach_console_if_owned();
            gui::run(Vec::new());
            return;
        }
        #[cfg(not(windows))]
        {
            print!("{}", HELP);
            return;
        }
    }
    // `gui [inputs...]`: the window, with these inputs already listed
    #[cfg(windows)]
    if args[1] == "gui" {
        gui::detach_console_if_owned();
        gui::run(args[2..].to_vec());
        return;
    }
    if args[1] == "evtx-xml" {
        std::process::exit(evtx_xml(&args[2..]));
    }
    if args[1] == "artifacts" {
        std::process::exit(imgcmd::artifacts(&args[2..]));
    }
    if args[1] == "artifact-dump" {
        std::process::exit(imgcmd::dump(&args[2..]));
    }
    if args[1].starts_with("image-") {
        std::process::exit(imgcmd::run(&args[1], &args[2..]));
    }
    std::process::exit(cli(args));
}

/// `evtx-xml <file.evtx>`: print every record as Windows-style XML, one per line
/// (carved records are marked), to check what the native reader sees.
fn evtx_xml(args: &[String]) -> i32 {
    use std::io::Write;
    let Some(path) = args.first() else {
        eprintln!("usage: LateralTrace.exe evtx-xml <file.evtx>");
        return 2;
    };
    let f = match evtxfile::EvtxFile::open(std::path::Path::new(path)) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{}: {}", path, e);
            return 1;
        }
    };
    let so = std::io::stdout();
    let mut o = std::io::BufWriter::new(so.lock());
    let (mut n, mut errs) = (0u64, 0u64);
    let mut buf = Vec::new();
    let last = f.chunks + u64::from(f.partial >= 512);
    for i in 0..last {
        let read = if i < f.chunks { f.read_chunk(i, &mut buf) } else { f.read_partial(&mut buf) };
        if let Err(e) = read {
            eprintln!("{}", e);
            break;
        }
        let c = evtxfile::parse_chunk(&buf, true);
        errs += c.errors as u64;
        if !c.first_error.is_empty() {
            eprintln!("chunk {}: {} error(s), first: {}", i, c.errors, c.first_error);
        }
        for r in &c.records {
            n += 1;
            // one record per line: line breaks inside values become character references
            let x = r.xml.replace('\r', "&#13;").replace('\n', "&#10;");
            let _ = writeln!(o, "{}{}", if r.recovered { "<!-- recovered -->" } else { "" }, x);
        }
    }
    let _ = o.flush();
    eprintln!("{} record(s), {} error(s)", n, errs);
    i32::from(errs > 0)
}
