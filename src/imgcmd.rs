//! `image-*` commands: look at a disk image without analysing it.
//!   image-info <image>      container, volumes, shadow copies, problems
//!   image-verify <image>    read everything, compare with the stored hashes
//!   image-sample <image> <step> <len>            hashes of evenly spaced blocks
//!   image-cat <image> <volume> <mft record> [stream] [snapshot]   one file to stdout

use crate::disk::{self, hash, hex, ntfs, volume, vss, Src};
use crate::util::{fmt_ts, human_bytes};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

/// `artifacts <image, folder or file>`: every record read from it, one JSON object per line.
pub fn artifacts(a: &[String]) -> i32 {
    use crate::art::{hunt, Kind};
    use crate::util::Jw;
    let Some(p) = a.first() else {
        eprintln!("usage: LateralTrace.exe artifacts <image, folder or artifact file> [--save <folder>]");
        eprintln!("  one JSON line per fact on standard output, one line per file on standard error;");
        eprintln!("  --save copies the files found into an empty folder, to check them with other tools");
        return 2;
    };
    let save = a.iter().position(|x| x == "--save").and_then(|i| a.get(i + 1)).map(std::path::PathBuf::from);
    if let Some(d) = &save {
        let used = std::fs::read_dir(d).map(|mut r| r.next().is_some()).unwrap_or(false);
        if used {
            eprintln!("{} is not empty", d.display());
            return 2;
        }
    }
    let p = Path::new(p);
    let prog = crate::input::Progress::default();
    let threads = crate::default_threads();
    let r = if p.is_file() && disk::sniff(p).is_some() { hunt::image(p, &prog, threads, 0) } else { hunt::folder(p, &prog, threads, 0) };
    let mut f = match r {
        Ok(f) if f.fatal.is_empty() => f,
        Ok(f) => {
            eprintln!("{}", f.fatal);
            return 1;
        }
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    hunt::context(&mut f);
    if let Some(z) = hunt::main_hive(&f.items, Kind::System).and_then(|i| hunt::open_hive(i).ok()).and_then(|h| crate::regf::system_net(&h)).and_then(|n| n.time_zone) {
        f.ctx.zone = crate::tz::olson(&z.0, z.1);
    }
    for n in &f.notes {
        eprintln!("{}", n);
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let done: std::sync::Mutex<Vec<(usize, String, String)>> = Default::default();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(it) = f.items.get(i) else { break };
                if let Some(d) = &save {
                    if let Err(e) = save_item(d, it) {
                        eprintln!("{}: not saved, {}", it.path, e);
                    }
                    continue;
                }
                if it.kind == Kind::Evtx {
                    done.lock().unwrap().push((i, String::new(), format!("{:?}\t{}\t{} bytes", it.kind, it.path, it.size)));
                    continue;
                }
                let mut v = Vec::new();
                let t = std::time::Instant::now();
                let r = hunt::read_item(it, &f.ctx, &|| false, &mut v);
                let mut o = String::new();
                for r in &v {
                    let mut j = Jw::new();
                    j.obj();
                    j.ks("file", &it.path).ks("time", &fmt_ts(r.ts)).ks("what", r.desc).ks("type", r.dt).ks("user", &r.user).ks("text", &r.msg);
                    for (k, x) in &r.attrs {
                        j.ks(k, x);
                    }
                    j.end_obj();
                    o.push_str(&j.s);
                    o.push('\n');
                }
                let e = match r {
                    Ok(n) => n,
                    Err(e) => format!("FAILED: {}", e),
                };
                done.lock().unwrap().push((i, o, format!("{:?}\t{}\t{} records\t{} ms\t{}", it.kind, it.path, v.len(), t.elapsed().as_millis(), e)));
            });
        }
    });
    let mut d = done.into_inner().unwrap();
    d.sort();
    let o = std::io::stdout();
    let mut o = std::io::BufWriter::new(o.lock());
    for (_, x, e) in &d {
        let _ = o.write_all(x.as_bytes());
        eprintln!("{}", e);
    }
    0
}

/// Copy one file out of the image, keeping its folders. Transaction logs go with their hive.
fn save_item(dir: &Path, it: &crate::art::hunt::Item) -> Result<(), String> {
    use crate::art::Kind;
    if matches!(it.kind, Kind::Usn) || it.kind == Kind::Name && it.deleted {
        return Ok(());
    }
    // characters a Windows file name cannot hold come from volume and stream names
    let mut to = dir.to_path_buf();
    for part in it.path.split('\\').filter(|p| !p.is_empty()) {
        let c: String = part.chars().map(|c| if "<>:\"/|?*".contains(c) || (c as u32) < 32 { '_' } else { c }).collect();
        let c = c.trim_end_matches([' ', '.']).to_string();
        to.push(if c.is_empty() { "_".to_string() } else { c });
    }
    std::fs::create_dir_all(to.parent().unwrap_or(dir)).map_err(|e| e.to_string())?;
    let put = |to: &Path, s: &disk::Src| -> Result<(), String> {
        let mut f = std::fs::File::create(to).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 1 << 20];
        let mut at = 0;
        while at < s.len() {
            let n = s.read_at(at, &mut buf);
            if n == 0 {
                break;
            }
            f.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            at += n as u64;
        }
        Ok(())
    };
    put(&to, &it.place.open()?)?;
    for (i, l) in it.logs.iter().enumerate() {
        let mut n = to.as_os_str().to_os_string();
        n.push(format!(".LOG{}", i + 1));
        put(Path::new(&n), &l.open()?)?;
    }
    Ok(())
}

/// `artifact-dump <file>`: a registry hive, ESE database, prefetch file or shortcut in full,
/// to compare this reader with others.
pub fn dump(a: &[String]) -> i32 {
    use crate::art::{ese, winfmt};
    let Some(p) = a.first().map(Path::new) else { return 2 };
    let o = std::io::stdout();
    let mut o = std::io::BufWriter::new(o.lock());
    let b = std::fs::read(p).unwrap_or_default();
    let md = |d: &[u8]| {
        let mut h = hash::Md5::new();
        h.update(d);
        hex(&h.finish())
    };
    if b.starts_with(b"regf") {
        // "raw": as stored, without its transaction logs
        let h = match if a.get(1).is_some_and(|x| x == "raw") { crate::regf::Hive::from_parts(b, &[]) } else { crate::regf::Hive::open(p) } {
            Ok(h) => h,
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        };
        eprintln!("replay: {}", h.replay);
        fn go(h: &crate::regf::Hive, k: crate::regf::Key, path: &str, md: &dyn Fn(&[u8]) -> String, o: &mut dyn Write) {
            let _ = writeln!(o, "K\t{}\t{}", path, h.written(k));
            for (n, t, d) in h.values(k) {
                let _ = writeln!(o, "V\t{}\t{}\t{}\t{}\t{}", path, n, t, d.len(), md(&d));
            }
            for s in h.subkeys(k) {
                go(h, s, &format!("{}\\{}", path, h.name(s)), md, o);
            }
        }
        if let Some(r) = h.root() {
            go(&h, r, "", &md, &mut o);
        }
        for (p, k) in h.deleted_keys() {
            let _ = writeln!(o, "D\t{}\t{}\t{} values", p, h.written(k), h.values(k).len());
        }
    } else if disk::le32(&b, 4) == 0x89ab_cdef {
        let db = match ese::Db::open(Arc::new(disk::MemAt(b))) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        };
        for t in &db.tables {
            let cols: Vec<&str> = t.columns.iter().map(|c| c.name.as_str()).collect();
            let _ = writeln!(o, "T\t{}\t{}", t.name, cols.join(","));
            db.rows(t, &cols, &mut |v| {
                let _ = writeln!(o, "R\t{}", v.iter().map(|x| match x {
                    ese::Val::Real(f) => format!("{:.9}", f),
                    x => x.text().replace(['\t', '\n', '\r'], " "),
                }).collect::<Vec<_>>().join("\t"));
                true
            });
        }
        eprintln!("dirty {} bad pages {}", db.dirty, db.bad_pages.get());
    } else if b.starts_with(&[0xd0, 0xcf, 0x11, 0xe0]) {
        match winfmt::auto_dest(&b) {
            Ok(v) => {
                for j in v {
                    let l = j.lnk.unwrap_or_default();
                    let _ = writeln!(o, "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", l.created, l.modified, l.accessed, l.size, l.path, l.net, l.args, j.path, j.host, j.time);
                }
            }
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        }
    } else if let Ok(l) = winfmt::lnk(&b) {
        let _ = writeln!(o, "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", l.created, l.modified, l.accessed, l.size, l.path, l.net, l.args, l.workdir, l.relative, l.machine);
    } else {
        match winfmt::prefetch(&b) {
            Ok(p) => {
                let _ = writeln!(o, "{}\t{:x}\t{}\t{}\t{:?}\t{}\t{}\t{:?}", p.exe, p.hash, p.version, p.runs, p.times, p.files.len(), md(p.files.join("|").as_bytes()), p.volumes);
            }
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        }
    }
    0
}

pub fn run(cmd: &str, a: &[String]) -> i32 {
    let Some(p) = a.first() else {
        eprintln!("usage: LateralTrace.exe {} <image>", cmd);
        return 2;
    };
    let im = match disk::open(Path::new(p)) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{}: {}", p, e);
            return 1;
        }
    };
    let num = |i: usize| a.get(i).and_then(|s| s.parse::<u64>().ok());
    match cmd {
        "image-info" => info(&im),
        "image-verify" => return verify(&im),
        "image-sample" => {
            let (step, len) = (num(1).unwrap_or(1 << 20).max(1), num(2).unwrap_or(4096) as usize);
            let mut at = 0;
            let o = std::io::stdout();
            let mut o = std::io::BufWriter::new(o.lock());
            while at < im.src.len() {
                let b = disk::read_vec(&*im.src, at, len);
                let mut h = hash::Md5::new();
                h.update(&b);
                let _ = writeln!(o, "{} {} {}", at, b.len(), hex(&h.finish()));
                at += step;
            }
        }
        // <image> <volume> <snapshot or -> <first record> <step>: size and MD5 (first 4 MiB) of files
        "image-files" => {
            let vols = volume::volumes(&im);
            let Some(v) = vols.iter().find(|v| v.index as u64 == num(1).unwrap_or(0)) else { return 1 };
            let mut src = v.src.clone();
            if let Some(k) = num(2) {
                let Some(s) = vss::snapshots(&src, &im.health).into_iter().nth(k as usize) else { return 1 };
                src = s.2;
            }
            let Ok(n) = ntfs::Ntfs::open(src, im.health.clone()) else { return 1 };
            let total = n.mft().len() / n.rec as u64;
            let mut at = num(3).unwrap_or(0);
            while at < total {
                if let Some(r) = n.record(at) {
                    let fl = disk::le16(&r, 22);
                    if fl & 1 == 1 && fl & 2 == 0 && disk::le64(&r, 32) == 0 {
                        match n.open_stream(at, "") {
                            Ok(f) => {
                                let mut h = hash::Md5::new();
                                h.update(&disk::read_vec(&*f, 0, 4 << 20));
                                println!("{} {} {}", at, f.len(), hex(&h.finish()));
                            }
                            Err(e) => println!("{} - {}", at, e),
                        }
                    }
                }
                at += num(4).unwrap_or(1).max(1);
            }
        }
        "image-cat" => {
            let vols = volume::volumes(&im);
            let Some(v) = vols.iter().find(|v| v.index as u64 == num(1).unwrap_or(0)) else {
                eprintln!("no such volume");
                return 1;
            };
            let mut src = v.src.clone();
            if let Some(k) = num(4) {
                match vss::snapshots(&src, &im.health).into_iter().nth(k as usize) {
                    Some(s) => src = s.2,
                    None => {
                        eprintln!("no such snapshot");
                        return 1;
                    }
                }
            }
            let rec = num(2).unwrap_or(0);
            let f = match a.get(2).map(|s| s.as_str()) {
                Some("volume") => Ok(src),
                _ => ntfs::Ntfs::open(src, im.health.clone()).and_then(|n| n.open_stream(rec, a.get(3).map(|s| s.as_str()).unwrap_or(""))),
            };
            match f {
                Ok(f) => {
                    let mut o = std::io::stdout().lock();
                    let mut at = 0;
                    while at < f.len() {
                        let b = disk::read_vec(&*f, at, 1 << 20);
                        if b.is_empty() || o.write_all(&b).is_err() {
                            break;
                        }
                        at += b.len() as u64;
                    }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            }
        }
        _ => {
            eprintln!("unknown command {}", cmd);
            return 2;
        }
    }
    for n in im.health.losses().into_iter().chain(im.health.notes()) {
        eprintln!("note: {}", n);
    }
    0
}

fn info(im: &disk::Image) {
    println!("Format      {}", im.kind.name());
    println!("Disk size   {} ({} bytes)", human_bytes(im.src.len()), im.src.len());
    for (k, v) in &im.facts {
        println!("{:<11} {}", k, v);
    }
    if let Some(m) = &im.md5 {
        println!("Stored MD5  {}", hex(m));
    }
    if let Some(m) = &im.sha1 {
        println!("Stored SHA1 {}", hex(m));
    }
    for v in volume::volumes(im) {
        println!("Volume {}: {} at {} ({}) {}", v.index, v.fs.name(), v.offset, human_bytes(v.size), v.label);
        if v.fs == volume::Fs::Ntfs {
            match ntfs::Ntfs::open(v.src.clone(), im.health.clone()) {
                Ok(n) => println!("  cluster {} bytes, MFT {} records", n.cluster, n.mft().len() / n.rec as u64),
                Err(e) => println!("  {}", e),
            }
            for (i, s) in vss::snapshots(&v.src, &im.health).iter().enumerate() {
                println!("  shadow copy {}: {} UTC {}", i, fmt_ts(crate::evtxfile::filetime_us(s.1)), s.0);
            }
        }
    }
}

/// Hash the whole disk: blocks are decoded on all cores and hashed in order.
pub fn hashes(src: &Src, step: &dyn Fn(u64) -> bool) -> Option<([u8; 16], [u8; 20])> {
    const B: u64 = 4 << 20;
    let total = src.len().div_ceil(B);
    let threads = crate::default_threads().min(16) as u64;
    let (mut md5, mut sha1) = (hash::Md5::new(), hash::Sha1::new());
    let mut at = 0;
    while at < total {
        let n = (threads * 2).min(total - at);
        let blocks: Vec<Arc<Vec<u8>>> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..n).map(|i| s.spawn(move || Arc::new(disk::read_vec(&**src, (at + i) * B, B as usize)))).collect();
            hs.into_iter().map(|h| h.join().unwrap_or_default()).collect()
        });
        std::thread::scope(|s| {
            s.spawn(|| blocks.iter().for_each(|b| md5.update(b)));
            blocks.iter().for_each(|b| sha1.update(b));
        });
        at += n;
        if !step((at * B).min(src.len())) {
            return None;
        }
    }
    Some((md5.finish(), sha1.finish()))
}

fn verify(im: &disk::Image) -> i32 {
    let t = std::time::Instant::now();
    let last = std::cell::Cell::new(0u64);
    let total = im.src.len().max(1);
    let Some((m, s)) = hashes(&im.src, &|done| {
        let pct = done * 100 / total;
        if pct != last.get() {
            last.set(pct);
            eprint!("\r{:3}%  {}/s   ", pct, human_bytes((done as f64 / t.elapsed().as_secs_f64().max(0.001)) as u64));
        }
        true
    }) else {
        return 1;
    };
    eprintln!();
    println!("MD5  {}{}", hex(&m), im.md5.map(|x| if x == m { "  matches the stored value" } else { "  DOES NOT MATCH the stored value" }).unwrap_or(""));
    println!("SHA1 {}{}", hex(&s), im.sha1.map(|x| if x == s { "  matches the stored value" } else { "  DOES NOT MATCH the stored value" }).unwrap_or(""));
    for n in im.health.losses().into_iter().chain(im.health.notes()) {
        eprintln!("note: {}", n);
    }
    let bad = im.md5.is_some_and(|x| x != m) || im.sha1.is_some_and(|x| x != s);
    i32::from(bad)
}
