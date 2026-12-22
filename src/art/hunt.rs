//! Finds the files that matter on an image, in its shadow copies or in a collected
//! folder, and hands them out as `Item`s. Nothing here reads whole volumes: the MFT is
//! scanned once per volume state, everything else is opened by its record.

use super::{classify, parse, Ctx, FileMeta, Kind, NRec};
use crate::disk::ntfs::{self, attrs, Dirs, Name, Ntfs, A_DATA, A_NAME, A_SI};
use crate::disk::volume::{self, Fs};
use crate::disk::{self, le16, le32, le64, read_vec, vss, FileAt, Src};
use crate::evtxfile::filetime_us;
use crate::input::Progress;
use crate::kb;
use crate::regf::Hive;
use crate::util::{fmt_ts, human_bytes, NO_TS};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

/// Where the bytes of an item are.
#[derive(Clone)]
pub enum Place {
    File(PathBuf),
    Ntfs(Arc<Ntfs>, u64, &'static str),
}

impl Place {
    pub fn open(&self) -> Result<Src, String> {
        match self {
            Place::File(p) => Ok(Arc::new(FileAt::open(p, Default::default())?)),
            Place::Ntfs(n, r, s) => n.open_stream(*r, s),
        }
    }
}

#[derive(Clone)]
pub struct Item {
    pub kind: Kind,
    /// path as shown: `\Windows\…`, with the volume or shadow copy in front when needed
    pub path: String,
    pub place: Place,
    pub size: u64,
    pub modified: i64,
    pub created: i64,
    /// MFT record changed, and creation time in $FILE_NAME (NO_TS when unknown)
    pub changed: i64,
    pub fn_created: i64,
    pub deleted: bool,
    /// 0 = the current state, 1.. = shadow copies from the newest to the oldest
    pub state: u32,
    pub logs: Vec<Place>,
    /// folder names for change-journal records
    pub dirs: Option<Arc<Dirs>>,
}

#[derive(Default)]
pub struct Found {
    pub items: Vec<Item>,
    pub notes: Vec<String>,
    pub ctx: Ctx,
    /// name of the format for the report, facts about the image
    pub format: String,
    pub facts: Vec<(String, String)>,
    pub health: Vec<Arc<disk::Health>>,
    /// volumes for a search through free space
    pub volumes: Vec<(String, Arc<Ntfs>)>,
    /// no volume could be read at all
    pub fatal: String,
}

// ---------------------------------------------------------------- names

fn tool_names() -> &'static HashMap<&'static str, bool> {
    static T: OnceLock<HashMap<&'static str, bool>> = OnceLock::new();
    T.get_or_init(|| kb::TOOLS.iter().map(|t| (t.exe, t.builtin)).collect())
}

/// Does a path, a service string or a log line (lower case) name a program from the tool list?
pub fn known_tool(low: &str) -> bool {
    let hit = |w: &str| w.contains('.') && tool_names().contains_key(w);
    // some names contain spaces ("advanced ip scanner.exe")
    low.split(['\\', '/', '!', '"']).any(|w| hit(w) || w.split([' ', ',', '|', ';', '\t', ':']).any(hit))
}

/// Folders where Windows keeps component copies: a tool's name there means nothing.
fn component_store(low: &str) -> bool {
    low.contains("\\winsxs\\") || low.contains("\\softwaredistribution\\") || low.contains("\\windows\\servicing\\") || low.contains("_31bf3856ad364e35_")
}

/// A file whose mere presence matters.
pub fn by_name(name: &str) -> bool {
    tool_names().get(name) == Some(&false)
        || name.starts_with("psexesvc") && !name.ends_with(".pf")
        || name.contains("lsass") && name.ends_with(".dmp")
        || name == "ntds.dit"
        || name.starts_with("psexec") && name.ends_with(".key")
        || name.starts_with("psexec-") && name.ends_with(".key")
}

const PROVES_ITSELF: [Kind; 6] = [Kind::Evtx, Kind::Prefetch, Kind::Recycled, Kind::Lnk, Kind::RdpFile, Kind::RdpCache];
const SMALL_TEXT: [Kind; 7] = [Kind::PsHistory, Kind::PsTranscript, Kind::KnownHosts, Kind::AuthKeys, Kind::ConnFile, Kind::Task, Kind::Job];

const HIVES: [&str; 6] = ["system", "software", "sam", "ntuser.dat", "usrclass.dat", "amcache.hve"];

fn hive_log(name: &str) -> Option<&str> {
    let s = name.strip_suffix(".log1").or_else(|| name.strip_suffix(".log2")).or_else(|| name.strip_suffix(".log"))?;
    HIVES.contains(&s).then_some(s)
}

/// Quick test on the name alone; `classify` decides with the full path.
fn maybe(n: &str) -> bool {
    if by_name(n) || hive_log(n).is_some() || HIVES.contains(&n) || n == "$usnjrnl" || (n.starts_with("$i") && n.len() >= 8) {
        return true;
    }
    match n.rsplit_once('.').map(|x| x.1).unwrap_or("") {
        "evtx" | "pf" | "mdb" | "lnk" | "automaticdestinations-ms" | "customdestinations-ms" | "rdp" | "rdg" | "bmc" | "job" => true,
        "bin" => n.starts_with("cache0"),
        "txt" => n.starts_with("connection") || n.starts_with("pca") || n.starts_with("powershell_transcript.") || n.ends_with("_history.txt"),
        "log" | "old" => n.starts_with("mplog-") || n.starts_with("pfirewall") || n == "sshd.log" || n.starts_with("rustdesk") || n.starts_with("known_hosts") || n == "connectionlog.log",
        "db" => n == "activitiescache.db",
        "dat" => n == "srudb.dat",
        "trace" => true,
        "xml" => matches!(n, "confcons.xml" | "recentservers.xml" | "sitemanager.xml"),
        "ini" => matches!(n, "winscp.ini" | "mobaxterm.ini"),
        _ => matches!(n, "known_hosts" | "authorized_keys" | "administrators_authorized_keys"),
    }
}

fn ft(t: u64) -> i64 {
    if t == 0 {
        NO_TS
    } else {
        filetime_us(t)
    }
}

// ---------------------------------------------------------------- MFT

struct Cand {
    n: u64,
    parent: u64,
    pseq: u16,
    name: String,
    in_use: bool,
    /// created, modified, changed
    si: [u64; 3],
    fn_created: u64,
    size: u64,
    /// the content lies in the MFT record itself, so it is intact as long as the record is
    resident: bool,
}

#[derive(Default)]
struct Part {
    dirs: Dirs,
    cands: Vec<Cand>,
    /// every other file: record and parent, to find the task files afterwards
    rest: Vec<(u32, u32, u16)>,
    damaged: u64,
}

/// Folders and interesting files of an MFT.
fn scan_mft(mft: &Src, rec: usize, threads: usize, prog: &Progress, step: &(dyn Fn(u64) + Sync)) -> Part {
    let parts = ntfs::scan(mft, rec, threads, &|| prog.cancelled(), step, &|i, r, ok, out: &mut Part| {
        if !ok {
            out.damaged += 1;
        }
        let base = le64(r, 32) & 0xffff_ffff_ffff;
        let n = if base != 0 { base } else { i };
        let flags = le16(r, 22);
        let (in_use, dir) = (flags & 1 != 0, flags & 2 != 0);
        let seq = le16(r, 16);
        let mut si = [0u64; 3];
        let (mut size, mut resident) = (0, false);
        for a in attrs(r) {
            if a.ty == A_SI {
                let v = a.value();
                si = [le64(v, 0), le64(v, 8), le64(v, 16)];
            } else if a.ty == A_DATA && a.name_is_empty() && a.start_vcn() == 0 {
                size = a.size();
                resident = !a.nonresident();
            }
        }
        for a in attrs(r) {
            if a.ty != A_NAME {
                continue;
            }
            let Some(nm) = Name::parse(a.value()) else { continue };
            if dir && base == 0 {
                out.dirs.add(n, seq, in_use, &nm, nm.ns != 2);
                continue;
            }
            if nm.ns == 2 {
                continue; // the short name repeats a long one
            }
            let name = nm.text();
            if maybe(&name.to_lowercase()) {
                out.cands.push(Cand { n, parent: nm.parent, pseq: nm.parent_seq, name, in_use, si, fn_created: nm.times[0], size, resident });
            } else if in_use && n <= u32::MAX as u64 {
                out.rest.push((n as u32, nm.parent as u32, nm.parent_seq));
            }
        }
    });
    let mut it = parts.into_iter();
    let mut all = it.next().unwrap_or_default();
    for p in it {
        all.dirs.merge(p.dirs);
        all.cands.extend(p.cands);
        all.rest.extend(p.rest);
        all.damaged += p.damaged;
    }
    all.cands.sort_by(|a, b| a.n.cmp(&b.n).then(a.name.cmp(&b.name)));
    all.rest.sort_unstable();
    all
}

/// Items of one state of an NTFS volume.
fn ntfs_items(n: &Arc<Ntfs>, prefix: &str, state: u32, threads: usize, prog: &Progress, step: &(dyn Fn(u64) + Sync), notes: &mut Vec<String>) -> Vec<Item> {
    let mut p = scan_mft(&n.mft(), n.rec, threads, prog, step);
    if p.damaged > 0 {
        notes.push(format!("{}{} MFT record(s) are damaged; files they describe can be missing", prefix, p.damaged));
    }
    // files below System32\Tasks have no extension to recognise them by
    let mut task_dirs: HashMap<(u32, u16), bool> = HashMap::new();
    let rest = std::mem::take(&mut p.rest);
    for (r, parent, pseq) in rest {
        let is = *task_dirs.entry((parent, pseq)).or_insert_with(|| {
            let d = p.dirs.path(parent as u64, pseq).0.to_lowercase();
            d.contains("\\windows\\system32\\tasks\\") || d.contains("\\windows\\system32\\tasks_migrated\\")
        });
        if !is {
            continue;
        }
        let Some(b) = n.record(r as u64) else { continue };
        let (mut si, mut size) = ([0u64; 3], 0);
        for a in attrs(&b) {
            if a.ty == A_SI {
                let v = a.value();
                si = [le64(v, 0), le64(v, 8), le64(v, 16)];
            } else if a.ty == A_DATA && a.name_is_empty() {
                size = size.max(a.size());
            }
        }
        let nm = attrs(&b).filter(|a| a.ty == A_NAME).filter_map(|a| Name::parse(a.value())).find(|x| x.ns != 2);
        if let Some(nm) = nm {
            p.cands.push(Cand { n: r as u64, parent: parent as u64, pseq, name: nm.text(), in_use: true, si, fn_created: nm.times[0], size, resident: false });
        }
    }
    // a heavily fragmented file keeps its data attribute in another MFT record
    for c in p.cands.iter_mut().filter(|c| c.in_use && c.size == 0) {
        if let Ok(s) = n.open_stream(c.n, "") {
            c.size = s.len();
        }
    }
    let dirs = Arc::new(std::mem::take(&mut p.dirs));
    let mut hive_logs: HashMap<String, Vec<Place>> = HashMap::new();
    let mut out = Vec::new();
    for c in p.cands {
        let path = format!("{}{}", dirs.path(c.parent, c.pseq).0, c.name);
        let low = path.to_lowercase();
        let place = Place::Ntfs(n.clone(), c.n, "");
        let lname = c.name.to_lowercase();
        if hive_log(&lname).is_some() {
            if c.in_use && c.size > 0 {
                let stem = low.rsplit_once('.').map(|x| x.0.to_string()).unwrap_or_default();
                hive_logs.entry(stem).or_default().push(place);
            }
            continue;
        }
        let mut it = Item {
            kind: Kind::Name,
            path: format!("{}{}", prefix, path),
            place,
            size: c.size,
            modified: ft(c.si[1]),
            created: ft(c.si[0]),
            changed: ft(c.si[2]),
            fn_created: ft(c.fn_created),
            deleted: !c.in_use,
            state,
            logs: Vec::new(),
            dirs: None,
        };
        if lname == "$usnjrnl" {
            it.kind = Kind::Usn;
            it.place = Place::Ntfs(n.clone(), c.n, "$J");
            it.path.push_str(":$J");
            it.dirs = Some(dirs.clone());
            it.size = n.allocated(c.n, "$J").iter().map(|r| r.1 - r.0).sum();
            if c.in_use {
                out.push(it);
            }
            continue;
        }
        let named = by_name(&lname) && !component_store(&low);
        match classify(&low) {
            // a deleted file's clusters can belong to another file by now: only formats that
            // prove themselves (signature, checksum, known settings) are read again, and
            // small files whose content is part of the MFT record
            Some(k) if c.in_use || c.size > 0 && (PROVES_ITSELF.contains(&k) || c.resident && SMALL_TEXT.contains(&k)) => it.kind = k,
            _ if named => {}
            _ => continue,
        }
        if matches!(it.kind, Kind::System | Kind::Software | Kind::Sam) && !low.contains("\\config\\") {
            continue;
        }
        if it.kind == Kind::Name && state > 0 && !named {
            continue;
        }
        if !c.in_use {
            it.path.push_str(" (deleted)");
        }
        out.push(it);
    }
    for it in out.iter_mut() {
        if matches!(it.kind, Kind::System | Kind::Software | Kind::Sam | Kind::NtUser | Kind::UsrClass | Kind::Amcache) {
            let low = it.path[prefix.len()..].to_lowercase();
            it.logs = hive_logs.remove(&low).unwrap_or_default();
        }
    }
    out
}

// ---------------------------------------------------------------- images

/// Open an image and list what is worth reading. `budget` is the share of the progress bar.
pub fn image(path: &Path, prog: &Progress, threads: usize, budget: u64) -> Result<Found, String> {
    let im = disk::open(path)?;
    let mut f = Found { facts: im.facts.clone(), ..Default::default() };
    f.format = format!("disk image: {}, {}", im.kind.name(), human_bytes(im.src.len()));
    if im.files.len() > 1 {
        f.facts.push(("Image files".into(), format!("{} ({})", im.files.len(), human_bytes(im.stored))));
    }
    f.health.push(im.health.clone());
    let vols = volume::volumes(&im);
    let many = vols.iter().filter(|v| v.fs == Fs::Ntfs).count() > 1;
    let mut readable = 0;
    // (volume number, state, label, source)
    let mut states: Vec<(String, u32, Arc<Ntfs>)> = Vec::new();
    let mut skipped = Vec::new();
    for v in &vols {
        let name = if v.index == 0 { "the volume".to_string() } else { format!("volume {}", v.index) };
        match v.fs {
            Fs::Ntfs => match Ntfs::open(v.src.clone(), im.health.clone()) {
                Ok(n) => {
                    readable += 1;
                    let n = Arc::new(n);
                    let pre = if many { format!("Volume {}: ", v.index) } else { String::new() };
                    f.volumes.push((pre.clone(), n.clone()));
                    states.push((pre.clone(), 0, n));
                    let mut snaps = vss::snapshots(&v.src, &im.health);
                    snaps.reverse();
                    let total = snaps.len();
                    let mut ok = 0;
                    for (k, (_, created, src)) in snaps.into_iter().enumerate() {
                        match Ntfs::open(src, im.health.clone()) {
                            Ok(n) => {
                                ok += 1;
                                states.push((format!("{}Shadow copy {}: ", pre, fmt_ts(ft(created))), k as u32 + 1, Arc::new(n)));
                            }
                            Err(e) => f.notes.push(format!("the shadow copy of {} on {} could not be read: {}", fmt_ts(ft(created)), name, e)),
                        }
                    }
                    if total > 0 {
                        f.notes.push(format!("{} has {} shadow copies (restore points): on Windows 8 and later desktop editions they preserve system files only, so user files in them can hold newer or mixed content", name, total));
                        f.facts.push(("Shadow copies".into(), format!("{} of {} on {} read as earlier states of the disk", ok, total, name)));
                    }
                }
                Err(e) => im.health.lost(format!("{} (NTFS, {}) could not be opened: {}", name, human_bytes(v.size), e)),
            },
            Fs::Empty | Fs::Swap => {}
            fs => skipped.push(format!("{} ({}, {})", name, fs.name(), human_bytes(v.size))),
        }
    }
    for s in &skipped {
        let why = if s.contains("BitLocker") { "it is encrypted: decrypt or unlock it first and image the unlocked volume" } else { "this file system is not read natively; process the image with plaso and add the result" };
        im.health.lost(format!("{} was not analysed: {}", s, why));
    }
    if readable == 0 {
        let what = if vols.is_empty() { "no file system was found in it".to_string() } else if skipped.is_empty() { "none of its volumes could be read".into() } else { format!("nothing in it can be read natively: {}", im.health.losses().join("; ")) };
        f.fatal = format!("{}: {}", im.kind.name(), what);
        return Ok(f);
    }
    let total: u64 = states.iter().map(|s| s.2.mft().len()).sum::<u64>().max(1);
    for (pre, state, n) in &states {
        if prog.cancelled() {
            return Err("cancelled".into());
        }
        prog.set_stage(&format!("Looking for artifacts: {}{} files", if pre.is_empty() { "disk, " } else { pre }, n.mft().len() / n.rec as u64));
        let step = |b: u64| {
            prog.bytes_done.fetch_add((b as u128 * budget as u128 / total as u128) as u64, Ordering::Relaxed);
        };
        let items = ntfs_items(n, pre, *state, threads, prog, &step, &mut f.notes);
        f.items.extend(items);
    }
    prune(&mut f.items);
    if f.items.is_empty() && !prog.cancelled() {
        f.notes.push("no Windows installation and none of the artifacts looked for were found on it: is it a data disk?".into());
    }
    Ok(f)
}

/// Files of shadow copies that did not change since a newer state are not read again.
/// Event logs and registry hives always are: Windows changes them through mapped memory
/// without updating the file's times.
fn prune(items: &mut Vec<Item>) {
    let mut seen: HashSet<(Kind, String, i64, u64, bool)> = HashSet::new();
    items.sort_by(|a, b| a.state.cmp(&b.state)); // stable: keeps the volume order
    items.retain(|i| {
        if matches!(i.kind, Kind::System | Kind::Software | Kind::Sam | Kind::NtUser | Kind::UsrClass | Kind::Evtx | Kind::Usn) {
            return i.kind != Kind::Usn || i.state == 0 || seen.insert((i.kind, i.path.clone(), 0, i.size, i.deleted));
        }
        let p = i.path.find('\\').map(|p| &i.path[p..]).unwrap_or(&i.path).to_lowercase();
        seen.insert((i.kind, p, i.modified, i.size, i.deleted))
    });
}

// ---------------------------------------------------------------- folders

/// Undo the percent encoding some collectors use in file names (`C%3A`, `%4` stays).
fn decode(p: &str) -> String {
    if !p.contains('%') {
        return p.to_string();
    }
    let b = p.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                // "%4Operational" is Windows' own spelling of "/", not an encoded byte
                if matches!(v, 0x25 | 0x3a | 0x24 | 0x20 | 0x28 | 0x29 | 0x2b | 0x7b | 0x7d | 0x5c | 0x2f) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn walk(dir: &Path, rel: &str, depth: usize, left: &mut usize, f: &mut dyn FnMut(PathBuf, String, std::fs::Metadata)) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut v: Vec<_> = rd.flatten().collect();
    v.sort_by_key(|e| e.file_name());
    for e in v {
        if *left == 0 || depth > 40 {
            return;
        }
        *left -= 1;
        let Ok(t) = e.file_type() else { continue };
        let r = format!("{}\\{}", rel, e.file_name().to_string_lossy());
        if t.is_dir() {
            walk(&e.path(), &r, depth + 1, left, f);
        } else if t.is_file() {
            if let Ok(m) = e.metadata() {
                f(e.path(), r, m);
            }
        }
    }
}

fn sys(t: std::io::Result<std::time::SystemTime>) -> i64 {
    t.ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_micros() as i64).filter(|t| *t > 0).unwrap_or(NO_TS)
}

/// A long-path form that also works beyond 260 characters.
fn long(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

/// A collected folder, a mounted volume, or a single artifact file.
pub fn folder(path: &Path, prog: &Progress, threads: usize, budget: u64) -> Result<Found, String> {
    let mut f = Found::default();
    let mut items: Vec<Item> = Vec::new();
    let mut logs: HashMap<String, Vec<Place>> = HashMap::new();
    let mut mft: Option<PathBuf> = None;
    prog.set_stage("Looking for artifacts in the folder");
    let single = path.is_file();
    let mut add = |p: PathBuf, rel: String, m: std::fs::Metadata| {
        let rel = decode(&rel);
        let low = rel.to_lowercase();
        let name = low.rsplit('\\').next().unwrap_or("").to_string();
        if name == "$mft" || (single && name == "mft") {
            mft = Some(p);
            return;
        }
        if hive_log(&name).is_some() && !single {
            let stem = low.rsplit_once('.').map(|x| x.0.to_string()).unwrap_or_default();
            logs.entry(stem).or_default().push(Place::File(p));
            return;
        }
        let kind = match classify(&low) {
            Some(k) => k,
            None if name.starts_with("$usnjrnl") || name == "$j" || name.ends_with("$usnjrnl_$j") => Kind::Usn,
            None if by_name(&name) && !component_store(&low) => Kind::Name,
            None if single => match sniff_artifact(&p) {
                Some(k) => k,
                None => return,
            },
            None => return,
        };
        items.push(Item {
            kind,
            path: rel,
            place: Place::File(p),
            size: m.len(),
            modified: sys(m.modified()),
            created: NO_TS, // the collector's copy time, not the original's
            changed: NO_TS,
            fn_created: NO_TS,
            deleted: false,
            state: 0,
            logs: Vec::new(),
            dirs: None,
        });
    };
    if single {
        let m = std::fs::metadata(path).map_err(|e| e.to_string())?;
        // keep the folders in the name: they say whose file it is
        let full = long(path).display().to_string().trim_start_matches(r"\\?\").to_string();
        let rel = full.split_once(':').map(|x| x.1.to_string()).unwrap_or(full);
        add(long(path), rel, m);
    } else {
        walk(&long(path), "", 0, &mut 5_000_000, &mut |p, r, m| add(p, r, m));
    }
    for it in items.iter_mut() {
        it.logs = logs.remove(&it.path.to_lowercase()).unwrap_or_default();
        if single && it.logs.is_empty() {
            if let Place::File(p) = &it.place {
                it.logs = ["LOG1", "LOG2", "LOG"]
                    .iter()
                    .map(|x| {
                        let mut n = p.as_os_str().to_os_string();
                        n.push(".");
                        n.push(x);
                        PathBuf::from(n)
                    })
                    .filter(|p| p.is_file())
                    .map(Place::File)
                    .collect();
            }
        }
    }
    let mut dirs = None;
    if let Some(p) = mft {
        // the original file times, deleted files and tools are in the collected MFT
        let src: Src = Arc::new(FileAt::open(&p, Default::default())?);
        let h = read_vec(&*src, 0, 48);
        if ntfs::is_record(&h) {
            let rec = (le32(&h, 28) as usize).clamp(1024, 4096);
            prog.set_stage(&format!("Reading the collected $MFT ({})", human_bytes(src.len())));
            let total = src.len().max(1);
            let step = |b: u64| {
                prog.bytes_done.fetch_add((b as u128 * budget as u128 / total as u128) as u64, Ordering::Relaxed);
            };
            let part = scan_mft(&src, rec, threads, prog, &step);
            let d = Arc::new(part.dirs);
            let mut times: HashMap<String, (i64, i64, i64, i64)> = HashMap::new();
            for c in &part.cands {
                let path = format!("{}{}", d.path(c.parent, c.pseq).0, c.name);
                let low = path.to_lowercase();
                let t = (ft(c.si[0]), ft(c.si[1]), ft(c.si[2]), ft(c.fn_created));
                if by_name(&c.name.to_lowercase()) && !component_store(&low) && !items.iter().any(|i| i.path.to_lowercase() == low) {
                    items.push(Item {
                        kind: Kind::Name,
                        path: format!("{}{}", path, if c.in_use { "" } else { " (deleted)" }),
                        place: Place::File(p.clone()),
                        size: c.size,
                        modified: t.1,
                        created: t.0,
                        changed: t.2,
                        fn_created: t.3,
                        deleted: !c.in_use,
                        state: 0,
                        logs: Vec::new(),
                        dirs: None,
                    });
                }
                if c.in_use {
                    times.insert(low, t);
                }
            }
            for i in items.iter_mut() {
                if let Some(t) = times.get(&i.path.to_lowercase()) {
                    (i.created, i.modified, i.changed, i.fn_created) = *t;
                }
            }
            f.facts.push(("File times".into(), "taken from the collected $MFT".into()));
            dirs = Some(d);
        } else {
            f.notes.push(format!("{} is not a readable MFT", p.display()));
        }
    }
    for i in items.iter_mut().filter(|i| i.kind == Kind::Usn) {
        i.dirs = dirs.clone();
    }
    let _ = budget;
    f.format = if single { "single artifact file".into() } else { "collected files of one computer".into() };
    f.items = items;
    if f.items.is_empty() {
        f.fatal = "no Windows artifacts were found in it".into();
    }
    Ok(f)
}

/// Kind of a loose file by its first bytes, for files renamed by hand.
pub fn sniff_artifact(p: &Path) -> Option<Kind> {
    use std::io::Read;
    let mut h = vec![0u8; 4096];
    let mut f = disk::open_shared(p).ok()?;
    let n = f.read(&mut h).ok()?;
    h.truncate(n);
    if h.starts_with(b"regf") {
        let s = disk::utf16z(h.get(48..112)?).to_lowercase();
        return Some(if s.ends_with("ntuser.dat") {
            Kind::NtUser
        } else if s.ends_with("usrclass.dat") {
            Kind::UsrClass
        } else if s.ends_with("amcache.hve") {
            Kind::Amcache
        } else if s.ends_with("software") {
            Kind::Software
        } else if s.ends_with("\\sam") {
            Kind::Sam
        } else {
            // no name in the header: the keys tell
            let hv = Hive::open(p).ok()?;
            if hv.path("Select").is_some() {
                Kind::System
            } else if hv.path("Microsoft\\Windows NT").is_some() {
                Kind::Software
            } else if hv.path("SAM").is_some() {
                Kind::Sam
            } else if hv.path("Local Settings").is_some() {
                Kind::UsrClass
            } else if hv.path("Root\\InventoryApplicationFile").is_some() || hv.path("Root\\File").is_some() {
                Kind::Amcache
            } else {
                Kind::NtUser
            }
        });
    }
    if h.starts_with(b"MAM\x04") || h.starts_with(b"MAM\x84") || h.get(4..8) == Some(b"SCCA") {
        return Some(Kind::Prefetch);
    }
    if h.starts_with(&super::winfmt::LNK_MAGIC) {
        return Some(Kind::Lnk);
    }
    if h.starts_with(b"RDP8bmp\0") {
        return Some(Kind::RdpCache);
    }
    if le32(&h, 4) == 0x89ab_cdef {
        let src: Src = Arc::new(FileAt::open(p, Default::default()).ok()?);
        let db = super::ese::Db::open(src).ok()?;
        return if db.table("SruDbIdMapTable").is_some() {
            Some(Kind::Srum)
        } else if db.table("CLIENTS").is_some() || db.table("ROLE_IDS").is_some() {
            Some(Kind::Ual)
        } else {
            None
        };
    }
    None
}

// ---------------------------------------------------------------- the computer

/// The current hive of a kind: not a backup, not from a shadow copy or Windows.old.
pub fn main_hive(items: &[Item], k: Kind) -> Option<&Item> {
    items.iter().filter(|i| i.kind == k && !i.deleted).min_by_key(|i| {
        let l = i.path.to_lowercase();
        (i.state, l.contains("\\windows.old") || l.contains("\\regback\\") || l.contains("\\backup"), l.len())
    })
}

pub fn open_hive(i: &Item) -> Result<Hive, String> {
    let s = i.place.open()?;
    if s.len() > 1 << 30 {
        return Err("implausibly large".into());
    }
    Hive::from_parts(read_vec(&*s, 0, s.len() as usize), &hive_logs(i))
}

pub fn hive_logs(i: &Item) -> Vec<Vec<u8>> {
    i.logs.iter().filter_map(|l| l.open().ok()).filter(|s| s.len() > 512 && s.len() < 512 << 20).map(|s| read_vec(&*s, 0, s.len() as usize)).collect()
}

/// Accounts and server roles, needed to read other artifacts.
pub fn context(f: &mut Found) {
    if let Some(h) = main_hive(&f.items, Kind::Software).and_then(|i| open_hive(i).ok()) {
        if let Some(k) = h.path("Microsoft\\Windows NT\\CurrentVersion\\ProfileList") {
            for s in h.subkeys(k) {
                if let Some(p) = h.string(s, "ProfileImagePath") {
                    f.ctx.sids.insert(h.name(s), p.rsplit('\\').next().unwrap_or("").to_string());
                }
            }
        }
    }
    for i in f.items.iter().filter(|i| i.kind == Kind::UalNames) {
        if let Ok(s) = i.place.open() {
            f.ctx.roles.extend(super::files::ual_roles(&s));
        }
    }
}

// ---------------------------------------------------------------- reading an item

/// Records of one item. The text is a remark for the report ("" = nothing to say).
pub fn read_item(it: &Item, ctx: &Ctx, stop: &dyn Fn() -> bool, out: &mut Vec<NRec>) -> Result<String, String> {
    match it.kind {
        Kind::Name => {
            let mut push = |t: i64, d: &'static str| {
                if t != NO_TS {
                    let mut r = NRec::new("fs:stat:ntfs", t, d, it.path.clone());
                    r.attr("size", it.size.to_string()).attr("path", &it.path);
                    for (k, t) in [("created", it.created), ("modified", it.modified), ("record_changed", it.changed), ("filename_created", it.fn_created)] {
                        if t != NO_TS {
                            r.attr(k, fmt_ts(t));
                        }
                    }
                    if it.deleted {
                        r.attr("deleted", "true (MFT record no longer in use)");
                    }
                    out.push(r);
                }
            };
            if it.created == NO_TS {
                push(it.modified, "Content Modification Time");
            } else if it.fn_created != NO_TS && it.fn_created > it.created + 86_400_000_000 {
                // installers and archives set old creation times, attackers too: the name
                // entry, which programs cannot set, tells when the file came to this disk
                push(it.fn_created, "File name entry created (arrival on this disk)");
            } else {
                push(it.created, "Creation Time");
            }
            Ok(String::new())
        }
        Kind::Usn => usn(it, stop, out),
        _ => {
            let src = it.place.open()?;
            let logs = hive_logs(it);
            let m = FileMeta { path: &it.path, modified: it.modified, created: it.created };
            if it.kind == Kind::NtUser && it.state == 0 && it.created != NO_TS {
                let u = super::files::user_in(&it.path);
                if !u.is_empty() && !matches!(u.to_ascii_lowercase().as_str(), "default" | "public" | "all users" | "default user") {
                    let mut r = NRec::new("lt:profile", it.created, "User profile created (first logon of this account)", format!("NTUSER.DAT of {} created", u));
                    r.user(&u);
                    out.push(r);
                }
            }
            if !it.deleted {
                return parse(it.kind, &src, &logs, &m, ctx, out);
            }
            // overwritten content is what one expects of a deleted file, not an error
            let from = out.len();
            let r = parse(it.kind, &src, &logs, &m, ctx, out);
            for x in &mut out[from..] {
                x.attr("deleted", "true (MFT record no longer in use)");
            }
            Ok(r.unwrap_or_default())
        }
    }
}

/// Names in the change journal that say something about remote access.
fn usn_want(low: &str, reason: u32) -> bool {
    if by_name(low) || low.ends_with(".rdp") || low.starts_with("cache00") && low.ends_with(".bin") || low.starts_with("bcache2") && low.ends_with(".bmc") {
        return true;
    }
    if let Some((exe, _)) = low.strip_suffix(".pf").and_then(|n| n.rsplit_once('-')) {
        return tool_names().contains_key(exe) || exe.starts_with("psexesvc");
    }
    low.ends_with(".evtx") && reason & 0x200 != 0
}

fn usn(it: &Item, stop: &dyn Fn() -> bool, out: &mut Vec<NRec>) -> Result<String, String> {
    let src = it.place.open()?;
    let ranges = match &it.place {
        Place::Ntfs(n, r, s) => n.allocated(*r, s),
        _ => vec![(0, src.len())],
    };
    let (mut first, mut last, mut n) = (u64::MAX, 0u64, 0u64);
    let mut buf = vec![0u8; 4 << 20];
    for (a, b) in ranges {
        let mut p = a / 4096 * 4096;
        while p < b && !stop() {
            let want = ((b - p) as usize).min(buf.len());
            let got = src.read_at(p, &mut buf[..want]);
            if got == 0 {
                break;
            }
            if buf[..got].iter().any(|&c| c != 0) {
                ntfs::usn_records(&buf[..got], |u| {
                    if u.time == 0 {
                        return;
                    }
                    n += 1;
                    first = first.min(u.time);
                    last = last.max(u.time);
                    // the closing record repeats every reason since the file was opened
                    if u.reason & 0x8000_0000 == 0 && u.reason & 0x1000 == 0 {
                        return;
                    }
                    let low = u.name.to_lowercase();
                    if !usn_want(&low, u.reason) || out.len() > 500_000 {
                        return;
                    }
                    let dir = it.dirs.as_ref().map(|d| d.path(u.parent, u.parent_seq).0).unwrap_or_else(|| "\\<unknown folder>\\".into());
                    let why = ntfs::usn_reason(u.reason);
                    let mut r = NRec::new("lt:usn", ft(u.time), "Change journal entry", format!("{}{}: {}", dir, u.name, why));
                    r.attr("name", &u.name).attr("path", format!("{}{}", dir, u.name)).attr("reason", why).attr("reason_code", format!("0x{:x}", u.reason)).attr("usn", u.usn.to_string()).attr("mft_record", u.file.to_string());
                    out.push(r);
                });
            }
            p += got as u64;
        }
    }
    if n == 0 {
        return Ok("it holds no entries (deleted or restarted?)".into());
    }
    Ok(format!("{} entries from {} to {}", n, fmt_ts(ft(first)), fmt_ts(ft(last))))
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The quick test on the name must let every file through that `classify` wants.
    #[test]
    fn quick_test_covers_every_kind() {
        for p in [
            "windows\\system32\\config\\system", "windows\\system32\\config\\software", "windows\\system32\\config\\sam", "users\\a\\ntuser.dat", "users\\a\\appdata\\local\\microsoft\\windows\\usrclass.dat",
            "windows\\appcompat\\programs\\amcache.hve", "windows\\system32\\winevt\\logs\\security.evtx", "windows\\prefetch\\mstsc.exe-01234567.pf", "windows\\system32\\sru\\srudb.dat", "windows\\system32\\logfiles\\sum\\current.mdb",
            "windows\\system32\\logfiles\\sum\\systemidentity.mdb", "users\\a\\desktop\\x.lnk", "users\\a\\x.automaticdestinations-ms", "users\\a\\x.customdestinations-ms", "users\\a\\documents\\default.rdp", "users\\a\\x.rdg",
            "users\\a\\appdata\\local\\microsoft\\terminal server client\\cache\\cache0000.bin", "users\\a\\appdata\\local\\microsoft\\terminal server client\\cache\\bcache24.bmc", "windows\\tasks\\at1.job",
            "users\\a\\appdata\\roaming\\microsoft\\windows\\powershell\\psreadline\\consolehost_history.txt", "users\\a\\documents\\20250101\\powershell_transcript.ws1.abc.20250101000000.txt", "users\\a\\appdata\\local\\connecteddevicesplatform\\l.a\\activitiescache.db",
            "windows\\appcompat\\pca\\pcaapplaunchdic.txt", "windows\\system32\\logfiles\\firewall\\pfirewall.log", "windows\\system32\\logfiles\\firewall\\pfirewall.log.old", "users\\a\\.ssh\\known_hosts", "users\\a\\.ssh\\known_hosts.old", "users\\a\\.ssh\\authorized_keys",
            "programdata\\ssh\\administrators_authorized_keys", "programdata\\ssh\\logs\\sshd.log", "program files\\teamviewer\\connections_incoming.txt", "users\\a\\appdata\\roaming\\teamviewer\\connections.txt", "programdata\\anydesk\\ad_svc.trace",
            "programdata\\anydesk\\connection_trace.txt", "users\\a\\appdata\\roaming\\rustdesk\\log\\rustdesk_rcurrent.log", "program files (x86)\\ultraviewer\\connectionlog.log", "users\\a\\appdata\\roaming\\ultraviewer\\connection_in_log.txt",
            "users\\a\\appdata\\roaming\\mremoteng\\confcons.xml", "users\\a\\winscp.ini", "users\\a\\mobaxterm.ini", "users\\a\\recentservers.xml", "users\\a\\sitemanager.xml", "programdata\\microsoft\\windows defender\\support\\mplog-20250101-000000.log",
            "$recycle.bin\\s-1-5-21\\$iabcdef.exe",
        ] {
            let p = format!("\\{}", p);
            assert!(classify(&p).is_some(), "not classified: {}", p);
            assert!(maybe(p.rsplit('\\').next().unwrap()), "dropped by the quick test: {}", p);
        }
    }
    #[test]
    fn names() {
        assert!(known_tool("\\device\\harddiskvolume3\\windows\\system32\\mstsc.exe"));
        assert!(known_tool("!!rdpclip.exe!2016/07/16:02:25:03!1!"));
        assert!(!known_tool("c:\\apps\\chat.exe"));
        assert!(by_name("psexesvc.exe") && by_name("anydesk.exe") && !by_name("mstsc.exe"));
        assert_eq!(decode("\\C%3A\\Windows\\System32\\winevt\\Logs\\X%254Operational.evtx"), "\\C:\\Windows\\System32\\winevt\\Logs\\X%4Operational.evtx");
        assert_eq!(decode("\\X%4Operational.evtx"), "\\X%4Operational.evtx");
    }
    #[test]
    fn classes() {
        for (p, k) in [
            ("\\windows\\system32\\config\\system", Some(Kind::System)),
            ("\\users\\bob\\ntuser.dat", Some(Kind::NtUser)),
            ("\\windows\\system32\\tasks\\microsoft\\windows\\x\\y", Some(Kind::Task)),
            ("\\users\\bob\\appdata\\local\\microsoft\\terminal server client\\cache\\cache0000.bin", Some(Kind::RdpCache)),
            ("\\users\\bob\\documents\\default.rdp", Some(Kind::RdpFile)),
            ("\\users\\bob\\system", Some(Kind::System)),
            ("\\windows\\winsxs\\a\\b.lnk", None),
            ("\\users\\bob\\notes.txt", None),
        ] {
            assert_eq!(classify(p), k, "{}", p);
            if k.is_some() && k != Some(Kind::Task) {
                assert!(maybe(p.rsplit('\\').next().unwrap()), "{}", p);
            }
        }
    }
}
