//! Core data model: findings, evidence references, auxiliary records.

use crate::util::NO_TS;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Cat {
    Rdp,
    Ssh,
    Smb,
    PsExec,
    Service,
    Wmi,
    WinRm,
    PowerShell,
    Task,
    Dcom,
    RemoteRegistry,
    Auth,
    Kerberos,
    Ntlm,
    CredAccess,
    Account,
    Rat,
    Vpn,
    Transfer,
    Tunnel,
    Evasion,
    Network,
    Exec,
    Discovery,
    Defense,
}

impl Cat {
    pub fn code(self) -> &'static str {
        match self {
            Cat::Rdp => "rdp",
            Cat::Ssh => "ssh",
            Cat::Smb => "smb",
            Cat::PsExec => "psexec",
            Cat::Service => "service",
            Cat::Wmi => "wmi",
            Cat::WinRm => "winrm",
            Cat::PowerShell => "powershell",
            Cat::Task => "task",
            Cat::Dcom => "dcom",
            Cat::RemoteRegistry => "remreg",
            Cat::Auth => "auth",
            Cat::Kerberos => "kerberos",
            Cat::Ntlm => "ntlm",
            Cat::CredAccess => "cred",
            Cat::Account => "account",
            Cat::Rat => "rat",
            Cat::Vpn => "vpn",
            Cat::Transfer => "transfer",
            Cat::Tunnel => "tunnel",
            Cat::Evasion => "evasion",
            Cat::Network => "network",
            Cat::Exec => "exec",
            Cat::Discovery => "discovery",
            Cat::Defense => "defense",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Cat::Rdp => "RDP",
            Cat::Ssh => "SSH",
            Cat::Smb => "SMB / admin shares",
            Cat::PsExec => "PsExec & clones",
            Cat::Service => "Remote services",
            Cat::Wmi => "WMI",
            Cat::WinRm => "WinRM / PS remoting",
            Cat::PowerShell => "PowerShell",
            Cat::Task => "Scheduled tasks",
            Cat::Dcom => "DCOM",
            Cat::RemoteRegistry => "Remote registry",
            Cat::Auth => "Logons & authentication",
            Cat::Kerberos => "Kerberos",
            Cat::Ntlm => "NTLM",
            Cat::CredAccess => "Credential access",
            Cat::Account => "Account & group changes",
            Cat::Rat => "Remote access tools",
            Cat::Vpn => "VPN / RAS",
            Cat::Transfer => "Lateral tool transfer",
            Cat::Tunnel => "Tunnelling / proxy",
            Cat::Evasion => "Defense evasion & log clearing",
            Cat::Network => "Network connections",
            Cat::Exec => "Remote execution evidence",
            Cat::Discovery => "Discovery",
            Cat::Defense => "Security product alerts",
        }
    }
    pub const ALL: [Cat; 25] = [
        Cat::Rdp,
        Cat::Ssh,
        Cat::Smb,
        Cat::PsExec,
        Cat::Service,
        Cat::Wmi,
        Cat::WinRm,
        Cat::PowerShell,
        Cat::Task,
        Cat::Dcom,
        Cat::RemoteRegistry,
        Cat::Auth,
        Cat::Kerberos,
        Cat::Ntlm,
        Cat::CredAccess,
        Cat::Account,
        Cat::Rat,
        Cat::Vpn,
        Cat::Transfer,
        Cat::Tunnel,
        Cat::Evasion,
        Cat::Network,
        Cat::Exec,
        Cat::Discovery,
        Cat::Defense,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dir {
    In,
    Out,
    Local,
}

impl Dir {
    pub fn code(self) -> &'static str {
        match self {
            Dir::In => "in",
            Dir::Out => "out",
            Dir::Local => "local",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    Ok,
    Fail,
    Na,
}

impl Outcome {
    pub fn code(self) -> &'static str {
        match self {
            Outcome::Ok => "success",
            Outcome::Fail => "failure",
            Outcome::Na => "",
        }
    }
}

pub const SEV_INFO: u8 = 0;
pub const SEV_LOW: u8 = 1;
pub const SEV_MED: u8 = 2;
pub const SEV_HIGH: u8 = 3;
pub const SEV_CRIT: u8 = 4;

#[allow(dead_code)]
pub fn sev_name(s: u8) -> &'static str {
    match s {
        0 => "info",
        1 => "low",
        2 => "medium",
        3 => "high",
        _ => "critical",
    }
}

/// Pointer back to the original timeline row.
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    pub file: u32,
    /// 1-based data row number (CSV: excluding header; JSONL: line; plaso: event rowid)
    pub row: u64,
    /// Physical line in the file (CSV/JSONL) or event_data rowid (plaso)
    pub line: u64,
    /// "Security.evtx (Microsoft-Windows-Security-Auditing) record 12345"
    pub log_source: String,
    /// plaso display_name / artifact path
    pub artifact: String,
    pub parser: String,
    pub ts_desc: String,
    /// original plaso fields, in original order
    pub raw: Vec<(String, String)>,
    /// event-log records: the record's own creation time (TimeCreated, µs), 0 when unknown.
    /// Part of the record identity: a log that was cleared restarts its record numbers.
    pub rec_time: i64,
    /// natively read artifacts: hash of the record's content, so that a shadow copy's
    /// repetition of the same fact is dropped (0 = not used)
    pub fact: u64,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub id: u32,
    pub ts: i64,
    pub cat: Cat,
    pub rule: &'static str,
    pub title: String,
    pub sev: u8,
    pub dir: Dir,
    /// host whose artifact recorded the event (normalised short name)
    pub host: String,
    /// true when `host` came from the input file (no per-event host field)
    pub host_from_file: bool,
    pub src_ip: String,
    pub src_host: String,
    pub dst_ip: String,
    pub dst_host: String,
    pub user: String,
    pub domain: String,
    pub logon_type: u8,
    pub logon_id: u64,
    pub process: String,
    pub cmdline: String,
    pub eid: u32,
    pub provider: String,
    pub outcome: Outcome,
    pub status: String,
    pub auth: String,
    pub target: String,
    pub detail: String,
    pub reasons: Vec<String>,
    pub mitre: Vec<&'static str>,
    /// Lateral-movement method label used for graph edges ("" = not an edge)
    pub method: &'static str,
    pub ev: Evidence,
    /// For aggregated artefact findings: dedupe key, occurrences, last time, extra refs
    pub agg_key: String,
    pub count: u32,
    pub last_ts: i64,
    pub extra_refs: Vec<(u32, u64, u64, i64)>,
    pub session: i64,
    pub inferred: bool,
    pub related: Vec<u32>,
    pub tags: Vec<&'static str>,
    /// detail dropped because the per-rule cap was reached (still counted)
    pub lite: bool,
}

impl Finding {
    pub fn new(cat: Cat, rule: &'static str, title: impl Into<String>, sev: u8, dir: Dir) -> Finding {
        Finding {
            id: 0,
            ts: NO_TS,
            cat,
            rule,
            title: title.into(),
            sev,
            dir,
            host: String::new(),
            host_from_file: false,
            src_ip: String::new(),
            src_host: String::new(),
            dst_ip: String::new(),
            dst_host: String::new(),
            user: String::new(),
            domain: String::new(),
            logon_type: 0,
            logon_id: 0,
            process: String::new(),
            cmdline: String::new(),
            eid: 0,
            provider: String::new(),
            outcome: Outcome::Na,
            status: String::new(),
            auth: String::new(),
            target: String::new(),
            detail: String::new(),
            reasons: Vec::new(),
            mitre: Vec::new(),
            method: "",
            ev: Evidence::default(),
            agg_key: String::new(),
            count: 1,
            last_ts: NO_TS,
            extra_refs: Vec::new(),
            session: -1,
            inferred: false,
            related: Vec::new(),
            tags: Vec::new(),
            lite: false,
        }
    }
    pub fn mitre(mut self, ids: &[&'static str]) -> Self {
        for i in ids {
            if !self.mitre.contains(i) {
                self.mitre.push(i);
            }
        }
        self
    }
    pub fn method(mut self, m: &'static str) -> Self {
        self.method = m;
        self
    }
    pub fn reason(&mut self, r: impl Into<String>) {
        let r = r.into();
        if !self.reasons.contains(&r) {
            self.reasons.push(r);
        }
    }
    pub fn bump(&mut self, sev: u8) {
        if sev > self.sev {
            self.sev = sev;
        }
    }
    pub fn tag(&mut self, t: &'static str) {
        if !self.tags.contains(&t) {
            self.tags.push(t);
        }
    }
    pub fn add_mitre(&mut self, t: &'static str) {
        if !self.mitre.contains(&t) {
            self.mitre.push(t);
        }
    }
}

/// A host's configured Windows time zone (`Control\\TimeZoneInformation`).
#[derive(Clone, Debug)]
pub struct TzCfg {
    /// host named by the record (plaso hostname); empty = the host of the input
    pub host: String,
    pub file: u32,
    /// TimeZoneKeyName, e.g. "India Standard Time"
    pub name: String,
    /// standard-time bias in minutes (UTC = local time + bias)
    pub bias: Option<i32>,
    /// "registry" (plaso timeline) or "SYSTEM hive"
    pub source: &'static str,
}

/// A host's own network configuration from the registry (Tcpip\\Parameters\\Interfaces).
#[derive(Clone, Debug)]
pub struct NetCfg {
    /// host named by the record (plaso hostname); empty = the host of the timeline file
    pub host: String,
    pub file: u32,
    pub ip: String,
    /// "static", "dhcp" or "gateway"
    pub kind: &'static str,
    pub ts: i64,
}

/// Lightweight records kept for correlation (not findings themselves).
#[derive(Clone, Debug)]
pub struct AdminPriv {
    pub host: String,
    pub logon_id: u64,
    pub ts: i64,
    #[allow(dead_code)]
    pub user: String,
}

#[derive(Clone, Debug)]
pub struct Logoff {
    pub host: String,
    pub logon_id: u64,
    pub ts: i64,
}

#[derive(Clone, Debug)]
pub struct ProcRec {
    pub host: String,
    pub host_from_file: bool,
    pub logon_id: u64,
    pub ts: i64,
    pub image: String,
    pub cmdline: String,
    pub parent: String,
    pub user: String,
    pub eid: u32,
    pub provider: String,
    pub ev: Evidence,
}

/// Per-file host observation (evtx Computer field counts) and parse stats.
#[derive(Clone, Debug, Default)]
pub struct FileInfo {
    pub path: String,
    pub format: String,
    pub size: u64,
    pub rows: u64,
    pub candidates: u64,
    pub findings: u64,
    pub errors: u64,
    pub first_error: String,
    pub seconds: f64,
    pub host: String,
    pub host_source: String,
    pub min_ts: i64,
    pub max_ts: i64,
    pub warnings: Vec<String>,
    /// Parts of the evidence that could not be read at all (missing segments, encrypted
    /// volumes, damaged areas): repeated among the report's warnings.
    pub lost: Vec<String>,
    /// Event log files of a native EVTX input (empty for plaso timelines).
    pub logs: Vec<LogPart>,
    /// Images and collected folders: files that evidence points to. Evidence line numbers
    /// above `logs.len()` are positions in this list.
    pub paths: Vec<String>,
    /// Images and collected folders: what was looked for and what was found.
    pub arts: Vec<ArtStat>,
    /// Images: container, acquisition details, stored hashes ...
    pub facts: Vec<(String, String)>,
    /// read natively from an image or a folder (not a timeline)
    pub native: bool,
}

/// How much of one kind of artifact was read.
#[derive(Clone, Debug, Default)]
pub struct ArtStat {
    pub name: String,
    pub files: u64,
    pub bytes: u64,
    pub records: u64,
    pub failed: u64,
    pub first: i64,
    pub last: i64,
    /// something about the files worth knowing
    pub notes: Vec<String>,
}

/// Parse statistics of one .evtx file read natively.
#[derive(Clone, Debug)]
pub struct LogPart {
    pub name: String,
    pub size: u64,
    pub records: u64,
    pub recovered: u64,
    pub errors: u64,
    pub bad_chunks: u64,
    /// record numbers of each chunk: first, last, count, first and last time
    pub ids: Vec<(u64, u64, u32, i64, i64)>,
    /// chunks in an unreadable area of an image
    pub unreadable: u64,
    pub first_error: String,
    pub min_ts: i64,
    pub max_ts: i64,
}

impl LogPart {
    pub fn new(name: &str) -> LogPart {
        LogPart { name: name.to_string(), size: 0, records: 0, recovered: 0, errors: 0, bad_chunks: 0, ids: Vec::new(), unreadable: 0, first_error: String::new(), min_ts: i64::MAX, max_ts: i64::MIN }
    }
    pub fn merge(&mut self, o: &LogPart) {
        self.records += o.records;
        self.recovered += o.recovered;
        self.errors += o.errors;
        self.bad_chunks += o.bad_chunks;
        self.unreadable += o.unreadable;
        self.ids.extend_from_slice(&o.ids);
        if self.first_error.is_empty() {
            self.first_error = o.first_error.clone();
        }
        self.min_ts = self.min_ts.min(o.min_ts);
        self.max_ts = self.max_ts.max(o.max_ts);
    }
}
