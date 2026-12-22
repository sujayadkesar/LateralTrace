//! Reading a computer's artifacts straight from a disk image, a mounted volume or a
//! collected folder (KAPE, Velociraptor ...), without plaso and without event logs.
//!
//! `classify` says which files matter, `parse` turns one file into records, `hunt`
//! finds the files and drives it all. A file that cannot be read costs that file only.

pub mod ese;
pub mod files;
pub mod hunt;
pub mod reg;
pub mod winfmt;

use crate::disk::{read_vec, Src};
use crate::regf::Hive;
use crate::util::NO_TS;
use std::collections::HashMap;

/// What a file is, decided by its name and folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    System,
    Software,
    Sam,
    NtUser,
    UsrClass,
    Amcache,
    Evtx,
    Prefetch,
    Srum,
    Ual,
    UalNames,
    Lnk,
    AutoDest,
    CustomDest,
    RdpFile,
    RdpCache,
    Task,
    Job,
    PsHistory,
    PsTranscript,
    Timeline,
    Pca,
    FwLog,
    KnownHosts,
    AuthKeys,
    SshdLog,
    TvIn,
    TvOut,
    AnyDesk,
    RustDesk,
    UltraViewer,
    ConnFile,
    DefenderLog,
    Recycled,
    Usn,
    /// a file that matters by its name alone (a tool, PSEXESVC.exe, an LSASS dump ...)
    Name,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::System => "Registry: SYSTEM (services, BAM, ShimCache, RDP settings)",
            Kind::Software => "Registry: SOFTWARE (profiles, tasks, policies)",
            Kind::Sam => "Registry: SAM (local accounts and groups)",
            Kind::NtUser => "Registry: NTUSER.DAT (RDP client history, UserAssist, shares)",
            Kind::UsrClass => "Registry: UsrClass.dat (shellbags)",
            Kind::Amcache => "Registry: Amcache.hve",
            Kind::Evtx => "Windows event logs",
            Kind::Prefetch => "Prefetch",
            Kind::Srum => "SRUM (SRUDB.dat)",
            Kind::Ual | Kind::UalNames => "User Access Logging",
            Kind::Lnk => "Shortcuts (LNK)",
            Kind::AutoDest | Kind::CustomDest => "Jump lists",
            Kind::RdpFile => "RDP connection files (.rdp)",
            Kind::RdpCache => "RDP bitmap cache",
            Kind::Task | Kind::Job => "Scheduled task files",
            Kind::PsHistory | Kind::PsTranscript => "PowerShell history and transcripts",
            Kind::Timeline => "Windows Timeline (ActivitiesCache.db)",
            Kind::Pca => "Program Compatibility Assistant (Windows 11)",
            Kind::FwLog => "Windows Firewall log",
            Kind::KnownHosts | Kind::AuthKeys | Kind::SshdLog => "OpenSSH files",
            Kind::TvIn | Kind::TvOut => "TeamViewer connection logs",
            Kind::AnyDesk => "AnyDesk logs",
            Kind::RustDesk => "RustDesk logs",
            Kind::UltraViewer => "UltraViewer connection log",
            Kind::ConnFile => "Saved connections of other clients",
            Kind::DefenderLog => "Microsoft Defender support log",
            Kind::Recycled => "Recycle Bin",
            Kind::Usn => "NTFS change journal ($UsnJrnl)",
            Kind::Name => "Files known by name (tools, PSEXESVC, dumps)",
        }
    }
}

/// One fact read from an artifact, before the rules look at it.
#[derive(Clone, Debug)]
pub struct NRec {
    pub dt: &'static str,
    pub ts: i64,
    pub desc: &'static str,
    pub user: String,
    pub msg: String,
    pub attrs: Vec<(&'static str, String)>,
    /// line or entry number inside the file, 0 when there is none
    pub line: u64,
}

impl NRec {
    pub fn new(dt: &'static str, ts: i64, desc: &'static str, msg: String) -> NRec {
        NRec { dt, ts, desc, user: String::new(), msg, attrs: Vec::new(), line: 0 }
    }
    pub fn attr(&mut self, k: &'static str, v: impl AsRef<str>) -> &mut Self {
        if !v.as_ref().is_empty() {
            self.attrs.push((k, v.as_ref().to_string()));
        }
        self
    }
    pub fn user(&mut self, u: &str) -> &mut Self {
        self.user = u.to_string();
        self
    }
    pub fn at_line(&mut self, n: u64) -> &mut Self {
        self.line = n;
        self
    }
}

/// What the parsers need to know about the computer.
#[derive(Default, Clone)]
pub struct Ctx {
    /// SID -> account name
    pub sids: HashMap<String, String>,
    /// Olson name of the computer's time zone, for logs written in local time
    pub zone: String,
    /// User Access Logging role GUID -> name
    pub roles: HashMap<String, String>,
}

impl Ctx {
    pub fn user_of(&self, sid: &str) -> String {
        match sid {
            "S-1-5-18" => "SYSTEM".into(),
            "S-1-5-19" => "LOCAL SERVICE".into(),
            "S-1-5-20" => "NETWORK SERVICE".into(),
            _ => self.sids.get(sid).cloned().unwrap_or_default(),
        }
    }

    /// Local wall-clock time of this computer to UTC.
    pub fn utc(&self, local: i64) -> i64 {
        if local == NO_TS {
            return local;
        }
        crate::tz::local_to_utc(self.zone.as_bytes(), local).unwrap_or(local)
    }
}

/// Facts about the file being parsed.
pub struct FileMeta<'a> {
    /// path as shown in the report
    pub path: &'a str,
    pub modified: i64,
    pub created: i64,
}

/// Is this file worth reading? `p` is the full path in lower case with backslashes.
pub fn classify(p: &str) -> Option<Kind> {
    let name = p.rsplit('\\').next().unwrap_or(p);
    let ext = name.rsplit_once('.').map(|x| x.1).unwrap_or("");
    let has = |s: &str| p.contains(s);
    match name {
        "system" | "software" | "sam" if has("\\config\\") || !p.contains('\\') || !has("\\windows\\") && ext.is_empty() => {
            return Some(match name {
                "system" => Kind::System,
                "software" => Kind::Software,
                _ => Kind::Sam,
            });
        }
        "ntuser.dat" => return Some(Kind::NtUser),
        "usrclass.dat" => return Some(Kind::UsrClass),
        "amcache.hve" => return Some(Kind::Amcache),
        "srudb.dat" => return Some(Kind::Srum),
        "consolehost_history.txt" => return Some(Kind::PsHistory),
        "activitiescache.db" => return Some(Kind::Timeline),
        "pcaapplaunchdic.txt" | "pcageneraldb0.txt" | "pcageneraldb1.txt" => return Some(Kind::Pca),
        "pfirewall.log" | "pfirewall.log.old" => return Some(Kind::FwLog),
        "known_hosts" | "known_hosts.old" => return Some(Kind::KnownHosts),
        "authorized_keys" | "administrators_authorized_keys" => return Some(Kind::AuthKeys),
        "sshd.log" => return Some(Kind::SshdLog),
        "connections_incoming.txt" => return Some(Kind::TvIn),
        "connections.txt" if has("teamviewer") => return Some(Kind::TvOut),
        "connectionlog.log" | "connection_in_log.txt" if has("ultraviewer") => return Some(Kind::UltraViewer),
        "ad.trace" | "ad_svc.trace" | "connection_trace.txt" => return Some(Kind::AnyDesk),
        "confcons.xml" | "winscp.ini" | "mobaxterm.ini" | "recentservers.xml" | "sitemanager.xml" => return Some(Kind::ConnFile),
        "systemidentity.mdb" => return Some(Kind::UalNames),
        "$j" | "$usnjrnl$j" | "$usnjrnl_$j" | "$usnjrnl%3a$j" => return Some(Kind::Usn),
        _ => {}
    }
    match ext {
        "evtx" if !has("\\winsxs\\") => Some(Kind::Evtx),
        // colour profiles and others use the extension too
        "pf" if has("\\prefetch\\") || name.len() > 12 && name.as_bytes()[name.len() - 12] == b'-' && name[name.len() - 11..name.len() - 3].bytes().all(|c| c.is_ascii_hexdigit()) => Some(Kind::Prefetch),
        "mdb" if has("\\logfiles\\sum\\") || has("\\sum\\") => Some(Kind::Ual),
        "lnk" if !has("\\winsxs\\") && !has("\\windows\\servicing\\") => Some(Kind::Lnk),
        "automaticdestinations-ms" => Some(Kind::AutoDest),
        "customdestinations-ms" => Some(Kind::CustomDest),
        "rdp" => Some(Kind::RdpFile),
        "rdg" => Some(Kind::ConnFile),
        "bin" | "bmc" if has("\\terminal server client\\cache\\") || name.starts_with("bcache2") || (name.starts_with("cache00") && name.len() == 13) => Some(Kind::RdpCache),
        "job" if has("\\windows\\tasks\\") => Some(Kind::Job),
        "txt" if has("\\psreadline\\") => Some(Kind::PsHistory),
        "txt" if name.starts_with("powershell_transcript.") => Some(Kind::PsTranscript),
        "log" if name.starts_with("mplog-") => Some(Kind::DefenderLog),
        "log" if has("\\rustdesk\\log\\") => Some(Kind::RustDesk),
        _ if name.starts_with("$i") && has("\\$recycle.bin\\") => Some(Kind::Recycled),
        _ if has("\\windows\\system32\\tasks\\") || has("\\windows\\system32\\tasks_migrated\\") => Some(Kind::Task),
        _ => None,
    }
}

/// Largest file of each kind that is read into memory; larger ones are reported, not read.
fn cap(k: Kind) -> u64 {
    match k {
        Kind::System | Kind::Software | Kind::Sam | Kind::NtUser | Kind::UsrClass | Kind::Amcache => 1 << 30,
        Kind::DefenderLog | Kind::FwLog | Kind::SshdLog | Kind::AnyDesk | Kind::RustDesk => 512 << 20,
        Kind::PsHistory | Kind::PsTranscript | Kind::RdpCache => 256 << 20,
        _ => 64 << 20,
    }
}

/// Read one artifact. `logs` are the transaction logs of a registry hive.
pub fn parse(kind: Kind, src: &Src, logs: &[Vec<u8>], m: &FileMeta, ctx: &Ctx, out: &mut Vec<NRec>) -> Result<String, String> {
    if src.len() == 0 {
        return Ok(String::new());
    }
    match kind {
        Kind::Srum => return files::srum(src, ctx, out),
        Kind::Ual | Kind::UalNames => return files::ual(src, ctx, out),
        Kind::Timeline => return files::timeline(src, out),
        _ => {}
    }
    if src.len() > cap(kind) {
        return Err(format!("not read: {} is implausibly large for this kind of file", crate::util::human_bytes(src.len())));
    }
    let b = read_vec(&**src, 0, src.len() as usize);
    match kind {
        Kind::System | Kind::Software | Kind::Sam | Kind::NtUser | Kind::UsrClass | Kind::Amcache => {
            if b.iter().take(4096).all(|&c| c == 0) {
                return Err("its content is all zeros".into());
            }
            let h = Hive::from_parts(b, logs)?;
            reg::hive(kind, &h, ctx, out)?;
            Ok(h.replay.clone())
        }
        _ => files::parse(kind, &b, m, ctx, out).map(|_| String::new()),
    }
}
