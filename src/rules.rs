//! Per-record detection rules. Everything here is deterministic: a record either
//! matches a documented rule (see kb::RULES) or produces nothing.

use crate::evtx::Evtx;
use crate::input::Rec;
use crate::kb::{self, Tool};
use crate::model::*;
use crate::util::*;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Regex, RegexSet};
use std::collections::HashMap;

/// Per-worker output.
#[derive(Default)]
pub struct Out {
    pub findings: Vec<Finding>,
    pub admin: Vec<AdminPriv>,
    pub logoffs: Vec<Logoff>,
    pub procs: Vec<ProcRec>,
    pub netcfg: Vec<NetCfg>,
    pub tzcfg: Vec<TzCfg>,
    /// l2tcsv time zones met (timezone column) and how they were converted
    pub l2t_zones: std::collections::BTreeMap<String, crate::tz::ZoneUse>,
    pub host_counts: HashMap<String, u64>,
    /// plaso "hostname" values (l2tcsv host column, json_line/plaso hostname); second choice
    /// for attributing a timeline when it has no event-log Computer field.
    pub sys_host_counts: HashMap<String, u64>,
    pub rows: u64,
    pub candidates: u64,
    pub errors: u64,
    pub first_error: String,
    pub min_ts: i64,
    pub max_ts: i64,
    pub machine_logons: u64,
    /// rows whose timestamp is outside the plausible range (see `plausible_ts`)
    pub ts_outliers: u64,
    /// per-file statistics of natively read .evtx files
    pub evtx_logs: HashMap<String, LogPart>,
    /// images and folders: statistics per kind of artifact
    pub arts: std::collections::BTreeMap<crate::art::Kind, ArtStat>,
    /// images and folders: when Windows was installed (input, time, version)
    pub os_install: Vec<(u32, i64, String)>,
    /// address and name pairs from User Access Logging's DNS table
    pub dns: Vec<(String, String)>,
    /// remarks on single files: (item number, text, is it a failure)
    pub art_notes: Vec<(usize, String, bool)>,
}

impl Out {
    pub fn merge(&mut self, o: Out) {
        self.findings.extend(o.findings);
        self.admin.extend(o.admin);
        self.logoffs.extend(o.logoffs);
        self.procs.extend(o.procs);
        self.netcfg.extend(o.netcfg);
        self.tzcfg.extend(o.tzcfg);
        for (k, v) in o.l2t_zones {
            let e = self.l2t_zones.entry(k).or_default();
            e.rows += v.rows;
            e.converted = v.converted;
            if e.how.is_empty() {
                e.how = v.how;
            }
        }
        for (k, v) in o.host_counts {
            *self.host_counts.entry(k).or_insert(0) += v;
        }
        for (k, v) in o.evtx_logs {
            self.evtx_logs.entry(k.clone()).or_insert_with(|| LogPart::new(&k)).merge(&v);
        }
        for (k, v) in o.arts {
            let e = self.arts.entry(k).or_default();
            e.files += v.files;
            e.bytes += v.bytes;
            e.records += v.records;
            e.failed += v.failed;
            e.first = min_ts(e.first, v.first);
            e.last = max_ts(e.last, v.last);
        }
        self.art_notes.extend(o.art_notes);
        self.os_install.extend(o.os_install);
        self.dns.extend(o.dns);
        for (k, v) in o.sys_host_counts {
            *self.sys_host_counts.entry(k).or_insert(0) += v;
        }
        self.rows += o.rows;
        self.candidates += o.candidates;
        self.errors += o.errors;
        if self.first_error.is_empty() {
            self.first_error = o.first_error;
        }
        self.min_ts = min_ts(self.min_ts, o.min_ts);
        self.max_ts = max_ts(self.max_ts, o.max_ts);
        self.machine_logons += o.machine_logons;
        self.ts_outliers += o.ts_outliers;
    }
    pub(crate) fn see_host(&mut self, raw: &[u8], n: u64) {
        let t = raw.trim_ascii();
        if t.is_empty() || t == b"-" || n == 0 {
            return;
        }
        let h = norm_host(&String::from_utf8_lossy(t));
        if h.is_empty() || h == "-" || h == "LOCALHOST" {
            return;
        }
        *self.sys_host_counts.entry(h).or_insert(0) += n;
    }
    pub(crate) fn see_ts(&mut self, ts: i64) {
        if ts == NO_TS || ts == 0 {
            return;
        }
        if !plausible_ts(ts) {
            self.ts_outliers += 1;
            return;
        }
        self.min_ts = min_ts(self.min_ts, ts);
        self.max_ts = max_ts(self.max_ts, ts);
    }
}

/// Timestamps before 1995-01-01 or more than a year after this run are artefact defaults
/// (0, 1601, 1970, 9999-12-31 ...) rather than activity; they are kept in the findings but
/// excluded from time spans.
pub fn plausible_ts(ts: i64) -> bool {
    static MAX: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    let max = *MAX.get_or_init(|| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_micros() as i64).unwrap_or(0);
        now + 366 * 86_400_000_000
    });
    (788_918_400_000_000..=max).contains(&ts)
}

pub fn min_ts(a: i64, b: i64) -> i64 {
    if a == NO_TS || a == 0 {
        b
    } else if b == NO_TS || b == 0 {
        a
    } else {
        a.min(b)
    }
}
pub fn max_ts(a: i64, b: i64) -> i64 {
    if a == NO_TS || a == 0 {
        b
    } else if b == NO_TS || b == 0 {
        a
    } else {
        a.max(b)
    }
}

struct CmdRule {
    id: &'static str,
    re: Regex,
    cat: Cat,
    title: &'static str,
    sev: u8,
    mitre: &'static [&'static str],
    dir: Dir,
    method: &'static str,
    /// capture group holding a remote host (0 = none)
    host_group: usize,
}

pub struct Engine {
    ac_text: AhoCorasick,
    ac_json: AhoCorasick,
    ac_tools: AhoCorasick,
    cmd: Vec<CmdRule>,
    cmd_set: RegexSet,
    re_ssh: Vec<(Regex, SshKind)>,
    pub(crate) re_unc: Regex,
    re_mstsc: Regex,
    re_mru: Regex,
    re_putty: Regex,
    re_imagepath: Regex,
    re_regdword: Regex,
    re_fw: Regex,
    re_url: Regex,
    re_ip: Regex,
    re_mount: Regex,
    re_kv_host: Regex,
    re_sql_client: Regex,
    re_linux_acct: Regex,
    re_linux_group: Regex,
}

#[derive(Clone, Copy, PartialEq)]
enum SshKind {
    Accept,
    Fail,
    Invalid,
    PreauthClose,
    Disconnect,
    RecvDisconnect,
    PamFail,
    MaxAuth,
    NoIdent,
    PlasoLogin,
    PlasoFail,
    PlasoInvalid,
    PlasoOpen,
}

const EXEC_EXT: &[&str] = &[".exe", ".dll", ".bat", ".ps1", ".vbs", ".js", ".hta", ".sys", ".scr", ".cmd", ".msi", ".jse", ".wsf"];
const SHELLS: &[&str] = &[
    "cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "mshta.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "whoami.exe", "net.exe", "net1.exe",
    "reg.exe", "sc.exe", "schtasks.exe", "wmic.exe", "nltest.exe", "ipconfig.exe", "systeminfo.exe", "tasklist.exe", "hostname.exe", "quser.exe", "query.exe", "ntdsutil.exe", "vssadmin.exe",
];

pub(crate) fn port_service(p: u32) -> Option<(&'static str, &'static str)> {
    // (label, method)
    Some(match p {
        3389 => ("RDP", "RDP"),
        22 => ("SSH", "SSH"),
        445 | 139 => ("SMB", "SMB"),
        5985 | 5986 => ("WinRM", "WinRM"),
        135 => ("RPC/DCOM/WMI", ""),
        5900..=5903 => ("VNC", "VNC"),
        5938 => ("TeamViewer", "TeamViewer"),
        7070 => ("AnyDesk", "AnyDesk"),
        23 => ("Telnet", "Telnet"),
        _ => return None,
    })
}

impl Engine {
    pub fn new() -> Engine {
        let trig = kb::triggers();
        let ac_text = AhoCorasickBuilder::new().ascii_case_insensitive(true).build(&trig).unwrap();
        let trig_json: Vec<String> = trig.iter().map(|t| t.replace('\\', "\\\\")).collect();
        let ac_json = AhoCorasickBuilder::new().ascii_case_insensitive(true).build(&trig_json).unwrap();
        let tool_names: Vec<&str> = kb::TOOLS.iter().map(|t| t.exe).collect();
        let ac_tools = AhoCorasickBuilder::new().ascii_case_insensitive(true).match_kind(MatchKind::LeftmostLongest).build(&tool_names).unwrap();

        let h = r#"["']?([A-Za-z0-9_][A-Za-z0-9_.\-]{0,252})"#; // host token (never starts with "-": that is a parameter)
        macro_rules! cr {
            ($id:expr, $re:expr, $cat:expr, $title:expr, $sev:expr, [$($m:expr),*], $dir:expr, $meth:expr, $hg:expr) => {
                CmdRule { id: $id, re: Regex::new($re).unwrap(), cat: $cat, title: $title, sev: $sev, mitre: &[$($m),*], dir: $dir, method: $meth, host_group: $hg }
            };
        }
        let cmd = vec![
            cr!("CMD-MSTSC", &format!(r#"(?i)\bmstsc(?:\.exe)?["']?\s+(?:[^\r\n]*?\s)?/v\s*:\s*{h}"#), Cat::Rdp, "Outbound RDP launched (mstsc /v)", SEV_MED, ["T1021.001"], Dir::Out, "RDP", 1),
            cr!("CMD-PSEXEC", r#"(?i)\b(?:psexec(?:64)?|paexec|csexec|remcom)(?:\.exe)?["']?\s+[^\r\n]*?\\\\([A-Za-z0-9_.\-]+|\*)"#, Cat::PsExec, "PsExec-style remote execution command", SEV_HIGH, ["T1569.002", "T1021.002"], Dir::Out, "PsExec", 1),
            cr!("CMD-IMPACKET", r#"(?i)\b(?:impacket-)?(?:psexec|smbexec|wmiexec|atexec|dcomexec)(?:\.py)?\s+[^\r\n]*?@([A-Za-z0-9_.\-]+)"#, Cat::Exec, "Impacket remote execution command", SEV_CRIT, ["T1021.002", "T1047", "T1569.002"], Dir::Out, "Impacket", 1),
            cr!("CMD-WMIC-NODE", &format!(r#"(?i)\bwmic(?:\.exe)?["']?\s+[^\r\n]*?/node\s*:\s*{h}"#), Cat::Wmi, "Remote WMI command (wmic /node)", SEV_HIGH, ["T1047"], Dir::Out, "WMI", 1),
            cr!("CMD-PS-WMI", &format!(r#"(?i)\b(?:invoke-wmimethod|iwmi|invoke-cimmethod|get-wmiobject|gwmi|get-ciminstance|new-cimsession|set-wmiinstance)\b[^\r\n]*?-(?:computername|cn|computer)\s+{h}"#), Cat::Wmi, "Remote WMI/CIM via PowerShell", SEV_HIGH, ["T1047"], Dir::Out, "WMI", 1),
            cr!("CMD-PS-REMOTING", &format!(r#"(?i)\b(?:invoke-command|icm|new-pssession|nsn|enter-pssession|etsn)\b[^\r\n]*?-(?:computername|cn|computer|hostname)\s+{h}"#), Cat::WinRm, "PowerShell remoting to remote host", SEV_HIGH, ["T1021.006"], Dir::Out, "WinRM", 1),
            cr!("CMD-ETSN", &format!(r#"(?i)\benter-pssession\s+{h}"#), Cat::WinRm, "Interactive PowerShell remoting session", SEV_HIGH, ["T1021.006"], Dir::Out, "WinRM", 1),
            cr!("CMD-WINRS", &format!(r#"(?i)\bwinrs(?:\.exe)?["']?\s+[^\r\n]*?-r(?:emote)?\s*:\s*(?:https?://)?{h}"#), Cat::WinRm, "Remote command via winrs", SEV_HIGH, ["T1021.006"], Dir::Out, "WinRM", 1),
            cr!("CMD-EVILWINRM", r#"(?i)\bevil-winrm\b[^\r\n]*?-i\s+([A-Za-z0-9_.\-]+)"#, Cat::WinRm, "evil-winrm session", SEV_CRIT, ["T1021.006"], Dir::Out, "WinRM", 1),
            cr!("CMD-SCHTASKS-REMOTE", &format!(r#"(?i)\bschtasks(?:\.exe)?["']?\s+[^\r\n]*?/s\s+{h}"#), Cat::Task, "Remote scheduled task command (schtasks /s)", SEV_HIGH, ["T1053.005"], Dir::Out, "Scheduled task", 1),
            cr!("CMD-AT-REMOTE", r#"(?i)\bat(?:\.exe)?\s+\\\\([A-Za-z0-9_.\-]+)"#, Cat::Task, "Remote AT job", SEV_HIGH, ["T1053.002"], Dir::Out, "Scheduled task", 1),
            cr!("CMD-SCHTASKS-CREATE", r#"(?i)\bschtasks(?:\.exe)?["']?\s+[^\r\n]*?/create\b"#, Cat::Task, "Scheduled task created from command line", SEV_LOW, ["T1053.005"], Dir::Local, "", 0),
            cr!("CMD-SC-REMOTE", r#"(?i)\bsc(?:\.exe)?["']?\s+\\\\([A-Za-z0-9_.\-]+)\s+(?:create|config|start|qc|query)\b"#, Cat::Service, "Remote service control (sc \\\\host)", SEV_HIGH, ["T1569.002", "T1543.003"], Dir::Out, "Service (SCM)", 1),
            cr!("CMD-NETUSE", r#"(?i)\bnet1?(?:\.exe)?["']?\s+use\s+(?:[A-Za-z]:\s+|\*\s+)?\\\\([A-Za-z0-9_.\-]+)\\?([^\s"\\]*)"#, Cat::Smb, "SMB share mapped (net use)", SEV_MED, ["T1021.002"], Dir::Out, "SMB", 1),
            cr!("CMD-PSDRIVE", r#"(?i)\bnew-psdrive\b[^\r\n]*?\\\\([A-Za-z0-9_.\-]+)"#, Cat::Smb, "SMB share mapped (New-PSDrive)", SEV_MED, ["T1021.002"], Dir::Out, "SMB", 1),
            cr!("CMD-COPY-ADMIN", r#"(?i)\b(?:copy|xcopy|robocopy|move|copy-item|cpi|cp|move-item|mv)\b[^\r\n]*?\\\\([A-Za-z0-9_.\-]+)\\(?:[A-Za-z]\$|admin\$)"#, Cat::Transfer, "File copied to remote admin share", SEV_HIGH, ["T1570", "T1021.002"], Dir::Out, "SMB", 1),
            cr!("CMD-REG-REMOTE", r#"(?i)\breg(?:\.exe)?["']?\s+(?:add|query|save|delete|export|import|load|copy)\s+\\\\([A-Za-z0-9_.\-]+)"#, Cat::RemoteRegistry, "Remote registry command (reg \\\\host)", SEV_HIGH, ["T1012", "T1112"], Dir::Out, "Remote registry", 1),
            cr!("CMD-DCOM", r#"(?i)gettypefromprogid\(\s*["'](?:mmc20\.application|shellwindows|shellbrowserwindow|excel\.application|outlook\.application|visio\.invisibleapp|word\.application)["']\s*,\s*["']?([A-Za-z0-9_.\-]+)"#, Cat::Dcom, "DCOM lateral movement (GetTypeFromProgID)", SEV_CRIT, ["T1021.003"], Dir::Out, "DCOM", 1),
            cr!("CMD-DCOM-CLSID", r#"(?i)gettypefromclsid\([^,)]+,\s*["']?([A-Za-z0-9_.\-]+)"#, Cat::Dcom, "DCOM lateral movement (GetTypeFromCLSID)", SEV_CRIT, ["T1021.003"], Dir::Out, "DCOM", 1),
            cr!("CMD-MIMIKATZ", r#"(?i)\b(?:mimikatz|invoke-mimikatz|sekurlsa::|lsadump::|kerberos::(?:ptt|golden|list|purge)|privilege::debug|crypto::|dpapi::|token::elevate|misc::skeleton)"#, Cat::CredAccess, "Mimikatz usage", SEV_CRIT, ["T1003.001", "T1550.002"], Dir::Local, "", 0),
            cr!("CMD-PTH", r#"(?i)\b(?:sekurlsa::pth|invoke-smbexec|invoke-wmiexec|invoke-thehash|pth-winexe|pth-smbclient)\b"#, Cat::CredAccess, "Pass-the-hash tooling", SEV_CRIT, ["T1550.002"], Dir::Local, "", 0),
            cr!("CMD-RUBEUS", r#"(?i)\brubeus(?:\.exe)?\b[^\r\n]*?\b(?:asktgt|asktgs|ptt|kerberoast|asreproast|s4u|dump|tgtdeleg|golden|silver|monitor|harvest)\b"#, Cat::CredAccess, "Rubeus Kerberos abuse", SEV_CRIT, ["T1558", "T1550.003"], Dir::Local, "", 0),
            cr!("CMD-LSASS-DUMP", r#"(?i)(?:procdump(?:64)?(?:\.exe)?[^\r\n]*?\blsass|comsvcs(?:\.dll)?[^\r\n]*?(?:minidump|#\s*24)|rundll32[^\r\n]*?minidump|out-minidump|nanodump|sqldumper[^\r\n]*?0x01100|createdump[^\r\n]*?lsass)"#, Cat::CredAccess, "LSASS memory dump", SEV_CRIT, ["T1003.001"], Dir::Local, "", 0),
            cr!("CMD-NTDS", r#"(?i)(?:ntdsutil[^\r\n]*?\b(?:ifm|ac\s+i\s+ntds)|\\ntds\.dit|vssadmin(?:\.exe)?\s+create\s+shadow|wmic\s+shadowcopy\s+call\s+create)"#, Cat::CredAccess, "NTDS.dit / shadow copy extraction", SEV_HIGH, ["T1003.003"], Dir::Local, "", 0),
            cr!("CMD-SAM-SAVE", r#"(?i)\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b"#, Cat::CredAccess, "SAM/SECURITY hive export", SEV_HIGH, ["T1003.002"], Dir::Local, "", 0),
            cr!("CMD-SECRETSDUMP", r#"(?i)\b(?:secretsdump|lazagne|pwdump|gsecdump|wce(?:\.exe)?\s+-w)\b"#, Cat::CredAccess, "Credential dumping tool", SEV_CRIT, ["T1003"], Dir::Local, "", 0),
            cr!("CMD-LOGCLEAR", r#"(?i)(?:\bwevtutil(?:\.exe)?["']?\s+(?:cl|clear-log)\b|\bclear-eventlog\b|\bremove-eventlog\b|eventlogsession\]::globalsession\.clearlog|\bfsutil(?:\.exe)?\s+usn\s+deletejournal)"#, Cat::Evasion, "Event log / journal clearing command", SEV_HIGH, ["T1070.001"], Dir::Local, "", 0),
            cr!("CMD-RDP-ENABLE", r#"(?i)fdenytsconnections[^\r\n]{0,60}?\b0\b"#, Cat::Rdp, "RDP enabled via command (fDenyTSConnections = 0)", SEV_HIGH, ["T1021.001", "T1112"], Dir::Local, "", 0),
            cr!("CMD-WINRM-ENABLE", r#"(?i)(?:\benable-psremoting\b|\bwinrm(?:\.cmd)?\s+(?:quickconfig|qc)\b|set-item\s+wsman:)"#, Cat::WinRm, "WinRM / PS remoting enabled", SEV_MED, ["T1021.006"], Dir::Local, "", 0),
            cr!("CMD-FW-RULE", r#"(?i)\bnetsh(?:\.exe)?\s+(?:advfirewall\s+)?firewall\s+(?:add|set)\s+rule[^\r\n]*?(?:3389|5985|5986|\b22\b|remote desktop|winrm|\brdp\b)"#, Cat::Evasion, "Firewall opened for remote access", SEV_HIGH, ["T1562.004"], Dir::Local, "", 0),
            cr!("CMD-FW-OFF", r#"(?i)(?:\bnetsh(?:\.exe)?\s+advfirewall\s+set\s+\w+\s+state\s+off|set-netfirewallprofile[^\r\n]*?-enabled\s+(?:false|0))"#, Cat::Evasion, "Firewall disabled", SEV_HIGH, ["T1562.004"], Dir::Local, "", 0),
            cr!("CMD-PORTPROXY", r#"(?i)\bnetsh(?:\.exe)?\s+interface\s+portproxy\s+add\b"#, Cat::Tunnel, "Port forwarding configured (netsh portproxy)", SEV_HIGH, ["T1090"], Dir::Local, "", 0),
            cr!("CMD-RESTRICTEDADMIN", r#"(?i)disablerestrictedadmin[^\r\n]{0,60}?\b0\b"#, Cat::CredAccess, "RDP Restricted Admin enabled (pass-the-hash over RDP)", SEV_HIGH, ["T1550.002", "T1112"], Dir::Local, "", 0),
            cr!("CMD-LATFP", r#"(?i)localaccounttokenfilterpolicy[^\r\n]{0,60}?\b1\b"#, Cat::Evasion, "Remote UAC disabled (LocalAccountTokenFilterPolicy = 1)", SEV_HIGH, ["T1548.002", "T1112"], Dir::Local, "", 0),
            cr!("CMD-WDIGEST", r#"(?i)uselogoncredential[^\r\n]{0,60}?\b1\b"#, Cat::CredAccess, "WDigest cleartext credentials enabled", SEV_HIGH, ["T1112", "T1003.001"], Dir::Local, "", 0),
            cr!("CMD-DEFENDER-OFF", r#"(?i)(?:set-mppreference[^\r\n]*?-(?:disable\w+\s+\$?(?:true|1)|exclusion\w+)|add-mppreference[^\r\n]*?-exclusion)"#, Cat::Evasion, "Defender disabled / exclusion added", SEV_HIGH, ["T1562.001"], Dir::Local, "", 0),
            cr!("CMD-NETUSER-ADD", r#"(?i)\bnet1?(?:\.exe)?["']?\s+user\s+"?([^\s"/]+)"?\s+[^\r\n]*?/add\b"#, Cat::Account, "Account created from command line (net user /add)", SEV_HIGH, ["T1136"], Dir::Local, "", 0),
            cr!("CMD-NETGROUP-ADD", r#"(?i)\bnet1?(?:\.exe)?["']?\s+(?:local)?group\s+"?([^"/]+?)"?\s+"?[^\s"/]+"?\s+/add\b"#, Cat::Account, "Account added to group (net group /add)", SEV_HIGH, ["T1098"], Dir::Local, "", 0),
            cr!("CMD-PS-ACCOUNT", r#"(?i)\b(?:new-localuser|add-localgroupmember|new-aduser|add-adgroupmember)\b"#, Cat::Account, "Account / group change via PowerShell", SEV_MED, ["T1136", "T1098"], Dir::Local, "", 0),
            cr!("CMD-TUNNEL", r#"(?i)(?:\bngrok(?:\.exe)?\s+(?:tcp|http|start)|\bcloudflared(?:\.exe)?\s+(?:tunnel|access)|\bchisel(?:\.exe)?\s+(?:client|server)|\bfrpc(?:\.exe)?\b|\bligolo|\bgost(?:\.exe)?\s+-l|\brevsocks)"#, Cat::Tunnel, "Tunnelling tool executed", SEV_HIGH, ["T1572", "T1090"], Dir::Out, "", 0),
            cr!("CMD-SSH-TUNNEL", r#"(?i)\b(?:ssh|plink)(?:\.exe)?["']?\s+[^\r\n]*?\s-[RLD]\s*\S+"#, Cat::Tunnel, "SSH port forwarding / SOCKS tunnel", SEV_HIGH, ["T1572"], Dir::Out, "", 0),
            cr!("CMD-RAT-INSTALL", r#"(?i)\b(?:anydesk|teamviewer|screenconnect|rustdesk|atera|splashtop|meshagent|tightvnc|ultravnc|logmein|ammyy|radmin|netsupport|dwagent|supremo)\w*(?:\.exe|\.msi)?["']?[^\r\n]*?(?:--install|--set-password|--start-with-win|/s\b|/silent|/verysilent|/quiet|-install|/install)"#, Cat::Rat, "Remote access software installed silently", SEV_HIGH, ["T1219"], Dir::Local, "", 0),
            cr!("CMD-CERTUTIL", r#"(?i)\bcertutil(?:\.exe)?["']?\s+[^\r\n]*?-(?:urlcache|verifyctl)\b[^\r\n]*?(https?://\S+)?"#, Cat::Transfer, "certutil download", SEV_HIGH, ["T1105"], Dir::Local, "", 0),
            cr!("CMD-BITSADMIN", r#"(?i)\bbitsadmin(?:\.exe)?["']?\s+[^\r\n]*?/(?:transfer|addfile)\b"#, Cat::Transfer, "bitsadmin transfer", SEV_MED, ["T1197", "T1105"], Dir::Local, "", 0),
            cr!("CMD-DOWNLOAD", r#"(?i)(?:\b(?:invoke-webrequest|iwr|start-bitstransfer|wget|curl(?:\.exe)?)\b|downloadstring\(|downloadfile\(|net\.webclient)[^\r\n]*?https?://"#, Cat::Transfer, "File download command", SEV_MED, ["T1105"], Dir::Local, "", 0),
            cr!("CMD-EXFIL", r#"(?i)\b(?:rclone(?:\.exe)?\s+(?:copy|sync|move)|megacmd|mega-put|megasync)\b"#, Cat::Transfer, "Cloud exfiltration tool", SEV_HIGH, ["T1567.002"], Dir::Out, "", 0),
            cr!("CMD-DISCOVERY-DC", r#"(?i)(?:\bnltest(?:\.exe)?\s+/(?:dclist|domain_trusts|dsgetdc)|\bnet1?(?:\.exe)?\s+group\s+"?(?:domain admins|enterprise admins|domain computers)"?\s+/do|\bnet1?(?:\.exe)?\s+view\s+(?:/domain|\\\\))"#, Cat::Discovery, "Domain / share discovery command", SEV_LOW, ["T1482", "T1069", "T1135"], Dir::Local, "", 0),
            cr!("CMD-ADRECON", r#"(?i)\b(?:adfind(?:\.exe)?|sharphound|invoke-bloodhound|bloodhound|get-netcomputer|invoke-sharefinder|find-localadminaccess|get-domaincomputer|pingcastle)\b"#, Cat::Discovery, "Active Directory reconnaissance tool", SEV_HIGH, ["T1087.002", "T1018"], Dir::Local, "", 0),
            cr!("CMD-CME", r#"(?i)\b(?:crackmapexec|netexec|nxc)\b\s+(?:smb|winrm|wmi|ssh|rdp|mssql|ldap)\b"#, Cat::Exec, "CrackMapExec / NetExec usage", SEV_CRIT, ["T1021.002", "T1110"], Dir::Out, "", 0),
            cr!("CMD-ENCODED-PS", r#"(?i)\b(?:powershell|pwsh)(?:\.exe)?["']?\s+[^\r\n]*?-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{40,}"#, Cat::PowerShell, "Encoded PowerShell command", SEV_MED, ["T1059.001"], Dir::Local, "", 0),
            cr!("CMD-TSCON", r#"(?i)\btscon(?:\.exe)?\s+\d+\s+/dest:"#, Cat::Rdp, "RDP session hijack (tscon)", SEV_HIGH, ["T1563.002"], Dir::Local, "", 0),
        ];
        let cmd_set = RegexSet::new(cmd.iter().map(|c| c.re.as_str())).unwrap();
        let re_ssh = vec![
            (Regex::new(r"Accepted (\S+) for (\S+) from (\S+) port (\d+)(.*)").unwrap(), SshKind::Accept),
            (Regex::new(r"Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)").unwrap(), SshKind::Fail),
            (Regex::new(r"Invalid user (\S*) from (\S+)(?: port (\d+))?").unwrap(), SshKind::Invalid),
            (Regex::new(r"Connection closed by (?:authenticating|invalid) user (\S+) (\S+) port (\d+) \[preauth\]").unwrap(), SshKind::PreauthClose),
            (Regex::new(r"Disconnected from (?:user (\S+) )?(\S+) port (\d+)").unwrap(), SshKind::Disconnect),
            (Regex::new(r"Received disconnect from (\S+) port (\d+)").unwrap(), SshKind::RecvDisconnect),
            (Regex::new(r"pam_unix\((\S+?):auth\): authentication failure;.*?rhost=(\S*)(?:\s+user=(\S+))?").unwrap(), SshKind::PamFail),
            (Regex::new(r"maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+) port (\d+)").unwrap(), SshKind::MaxAuth),
            (Regex::new(r"Did not receive identification string from (\S+)").unwrap(), SshKind::NoIdent),
            (Regex::new(r"Successful login of user: (\S+) from (\S+):(\d+) using authentication method: (\S+)").unwrap(), SshKind::PlasoLogin),
            (Regex::new(r"Unsuccessful connection of user: (\S+) .*?from (\S+):(\d+)").unwrap(), SshKind::PlasoFail),
            (Regex::new(r"Invalid user: (\S+) from (\S+):(\d+)").unwrap(), SshKind::PlasoInvalid),
            (Regex::new(r"Connection opened (\S+):(\d+)").unwrap(), SshKind::PlasoOpen),
        ];
        Engine {
            ac_text,
            ac_json,
            ac_tools,
            cmd,
            cmd_set,
            re_ssh,
            re_unc: Regex::new(r"\\\\([A-Za-z0-9_.\-]{1,253})\\([A-Za-z0-9_$.\- ]{1,80})").unwrap(),
            re_mru: Regex::new(r"(?i)MRU\d+:\s*(?:\[REG_\w+\]\s*)?([A-Za-z0-9_.\-:]+)").unwrap(),
            re_putty: Regex::new(r"(?i)(?:rsa2|rsa|dss|ssh-ed25519|ed25519|ecdsa-sha2-nistp\d+)@(\d+):([A-Za-z0-9_.\-]+)").unwrap(),
            re_imagepath: Regex::new(r"(?i)image ?path:\s*(?:\[REG_\w+\]\s*)?(.*?)(?:\s+(?:Error ?control|Object ?name|Start|Type|Display ?name|Description|Service ?dll|Group|Tag|Required ?privileges|Failure ?actions|DependOnService|LaunchProtected)\s*:|\]?$)").unwrap(),
            re_regdword: Regex::new(r"(?i)\b(fDenyTSConnections|PortNumber|UserAuthentication|DisableRestrictedAdmin|LocalAccountTokenFilterPolicy|UseLogonCredential|SecurityLayer|fAllowToGetHelp|Start)\s*:\s*(?:\[REG_\w+\]\s*)?(\d+)").unwrap(),
            re_fw: Regex::new(r"(?i)\b(ALLOW|DROP)\b.*?\b(TCP|UDP)\b.*?(SEND|RECEIVE)?.*?From:\s*([0-9a-fA-F.:]+?)\s*:\s*(\d+)\s*>\s*([0-9a-fA-F.:]+?)\s*:\s*(\d+)").unwrap(),
            re_mstsc: Regex::new(r#"(?i)(?:^|\s)/v:\s*"?([A-Za-z0-9_\[][A-Za-z0-9_.:\-\[\]]*)"#).unwrap(),
            re_url: Regex::new(r#"(?i)https?://[^\s"'<>|]+"#).unwrap(),
            re_ip: Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap(),
            re_mount: Regex::new(r"(?i)##([A-Za-z0-9_.\-]+)#([^\]\\\s]+)").unwrap(),
            re_kv_host: Regex::new(r"(?i)\b(?:HostName|Remote_?Server|RemoteServer|Server ?Name)\s*:\s*(?:\[REG_\w+\]\s*)?([A-Za-z0-9_.\-@]+)").unwrap(),
            re_sql_client: Regex::new(r"(?i)\[CLIENT:\s*([^\]]+)\]").unwrap(),
            re_linux_acct: Regex::new(r"useradd\[\d+\]: new user: name=([^,\s]+)").unwrap(),
            re_linux_group: Regex::new(r"(?:usermod|gpasswd)\[\d+\]: (?:add '([^']+)' to (?:shadow )?group '([^']+)'|user (\S+) added by \S+ to group (\S+))").unwrap(),
        }
    }

    pub fn prefilter_text(&self, b: &[u8]) -> bool {
        self.ac_text.is_match(b)
    }
    pub fn prefilter_json(&self, b: &[u8]) -> bool {
        self.ac_json.is_match(b)
    }

    pub(crate) fn mk(&self, rec: &Rec, e: Option<&Evtx>, cat: Cat, rule: &'static str, title: impl Into<String>, sev: u8, dir: Dir) -> Finding {
        let mut f = Finding::new(cat, rule, title, sev, dir);
        f.ts = rec.ts;
        f.ev = rec.evidence();
        if let Some(e) = e {
            f.eid = e.eid;
            f.provider = e.provider.clone();
            f.host = norm_host(&e.computer);
        }
        if f.host.is_empty() && !rec.hostname.is_empty() {
            f.host = norm_host(&rec.hostname);
        }
        if f.host.is_empty() {
            f.host_from_file = true;
        }
        if matches!(rec.raw_src, crate::input::RawSrc::Native(_)) && rec.attr("deleted").is_some() {
            f.reason("The file has been deleted; this comes from its entry in the file table");
        }
        f
    }

    pub fn analyze(&self, rec: &Rec, out: &mut Out) {
        out.see_ts(rec.ts);
        out.see_host(rec.hostname.as_bytes(), 1);
        if let Some(e) = &rec.evtx {
            let h = norm_host(&e.computer);
            if !h.is_empty() {
                *out.host_counts.entry(h).or_insert(0) += 1;
            }
            self.evtx_rules(rec, e, out);
        } else {
            self.artifact_rules(rec, out);
        }
    }

    // =====================================================================
    // Event logs
    // =====================================================================

    fn evtx_rules(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        let p = e.prov();
        if p.contains("security-auditing") {
            self.security(rec, e, out);
        } else if p.contains("microsoft-windows-eventlog") || p == "eventlog" {
            match e.eid {
                1102 => {
                    let mut f = self.mk(rec, Some(e), Cat::Evasion, "LOG-CLEAR", "Security event log cleared", SEV_HIGH, Dir::Local).mitre(&["T1070.001"]);
                    f.user = e.f("SubjectUserName").to_string();
                    f.domain = e.f("SubjectDomainName").to_string();
                    f.logon_id = parse_hex_u64(e.f("SubjectLogonId"));
                    out.findings.push(f);
                }
                104 => {
                    let ch = e.f("Channel");
                    let mut f = self.mk(rec, Some(e), Cat::Evasion, "LOG-CLEAR", format!("Event log cleared: {}", if ch.is_empty() { "?" } else { ch }), SEV_HIGH, Dir::Local).mitre(&["T1070.001"]);
                    f.user = e.f("SubjectUserName").to_string();
                    f.domain = e.f("SubjectDomainName").to_string();
                    f.target = ch.to_string();
                    out.findings.push(f);
                }
                1100 => {
                    out.findings.push(self.mk(rec, Some(e), Cat::Evasion, "LOG-CLEAR", "Event logging service shut down", SEV_LOW, Dir::Local).mitre(&["T1070"]));
                }
                _ => {}
            }
        } else if p.contains("service control manager") {
            match e.eid {
                7045 => self.service_install(rec, Some(e), e.f("ServiceName"), e.f("ImagePath"), e.f("AccountName"), e.f("StartType"), "SVC-7045", out),
                7036 => {
                    let name = e.f("param1");
                    let l = name.to_ascii_lowercase();
                    let hit = l.contains("psexesvc") || l.contains("paexec") || l.contains("remcom") || kb::service_verdict(name, "").map(|v| v.0 == Cat::Rat).unwrap_or(false);
                    if hit {
                        let mut f = self.mk(rec, Some(e), Cat::Service, "SVC-7036", format!("Service '{}' entered state '{}'", name, e.f("param2")), SEV_LOW, Dir::Local).mitre(&["T1569.002"]);
                        f.target = name.to_string();
                        if l.contains("psexesvc") || l.contains("paexec") || l.contains("remcom") {
                            f.cat = Cat::PsExec;
                        } else {
                            f.cat = Cat::Rat;
                            f.add_mitre("T1219");
                        }
                        out.findings.push(f);
                    }
                }
                7040 => {
                    let name = e.f("param1");
                    let l = name.to_ascii_lowercase();
                    if l.contains("remote registry") || l.contains("windows remote management") || l.contains("remote desktop") || l.contains("openssh") || l.contains("telnet") || l.contains("remote access") {
                        let to = e.f("param3");
                        let sev = if to.to_ascii_lowercase().contains("auto") || to.to_ascii_lowercase().contains("demand") { SEV_MED } else { SEV_LOW };
                        let mut f = self.mk(rec, Some(e), Cat::Service, "SVC-7040", format!("Remote access service start type changed: {} ({} -> {})", name, e.f("param2"), to), sev, Dir::Local).mitre(&["T1021", "T1112"]);
                        f.target = name.to_string();
                        if l.contains("registry") {
                            f.cat = Cat::RemoteRegistry;
                        } else if l.contains("remote management") {
                            f.cat = Cat::WinRm;
                        } else if l.contains("desktop") {
                            f.cat = Cat::Rdp;
                        } else if l.contains("openssh") {
                            f.cat = Cat::Ssh;
                        }
                        out.findings.push(f);
                    }
                }
                _ => {}
            }
        } else if p.contains("localsessionmanager") {
            self.lsm(rec, e, out);
        } else if p.contains("remoteconnectionmanager") {
            if e.eid == 1149 {
                let ip = norm_ip(e.f("Param3"));
                let mut f = self.mk(rec, Some(e), Cat::Rdp, "RCM-1149", "RDP user authentication succeeded (1149)", SEV_MED, Dir::In).mitre(&["T1021.001", "T1078"]).method("RDP");
                f.user = e.f("Param1").to_string();
                f.domain = e.f("Param2").to_string();
                if ip.is_empty() {
                    f.src_host = norm_host(e.f("Param3"));
                } else {
                    f.src_ip = ip;
                }
                f.outcome = Outcome::Ok;
                self.external_bump(&mut f);
                if !f.user.is_empty() || !f.src_ip.is_empty() {
                    out.findings.push(f);
                }
            }
        } else if p.contains("rdpcorets") {
            match e.eid {
                131 => {
                    let ip = norm_ip(e.f("ClientIP"));
                    if !ip.is_empty() && !is_loopback(&ip) {
                        let mut f = self.mk(rec, Some(e), Cat::Rdp, "RDPCORE", "Inbound RDP TCP connection accepted (131)", SEV_LOW, Dir::In).mitre(&["T1021.001"]);
                        f.src_ip = ip;
                        if is_external_ip(&f.src_ip) {
                            f.bump(SEV_MED);
                            f.reason("RDP exposed: connection from a public IP address");
                            f.add_mitre("T1133");
                        }
                        out.findings.push(f);
                    }
                }
                140 => {
                    let ip = norm_ip(e.f("IPString"));
                    let mut f = self.mk(rec, Some(e), Cat::Rdp, "RDPCORE", "RDP connection failed: bad user name or password (140)", SEV_LOW, Dir::In).mitre(&["T1110", "T1021.001"]).method("RDP");
                    f.src_ip = ip;
                    f.outcome = Outcome::Fail;
                    out.findings.push(f);
                }
                _ => {}
            }
        } else if p.contains("clientactivexcore") || p.contains("rdpclient") {
            let v = e.f("Value").trim().to_string();
            let (title, sev) = match e.eid {
                1024 => ("Outbound RDP connection attempt (RDPClient 1024)", SEV_MED),
                1102 => ("Outbound RDP multi-transport connection (RDPClient 1102)", SEV_LOW),
                1029 => ("RDP client user name hash (RDPClient 1029)", SEV_INFO),
                1027 => ("RDP client connected to domain (RDPClient 1027)", SEV_LOW),
                1026 => ("RDP client disconnected (RDPClient 1026)", SEV_INFO),
                _ => return,
            };
            let mut f = self.mk(rec, Some(e), Cat::Rdp, "RDPCLIENT", title, sev, Dir::Out).mitre(&["T1021.001"]);
            match e.eid {
                1024 | 1102 => {
                    let ip = norm_ip(&v);
                    if !ip.is_empty() {
                        f.dst_ip = ip;
                    } else {
                        f.dst_host = norm_host(&v);
                        if malformed_ip(&v).is_some() {
                            f.reason(format!("the server name as entered ({}) is not a valid IP address", v));
                        }
                    }
                    f.method = "RDP";
                    f.target = v;
                }
                1029 => f.detail = format!("Base64(SHA256(user name)) = {}", e.f("TraceMessage")),
                1027 => f.target = v,
                _ => f.detail = e.joined(),
            }
            out.findings.push(f);
        } else if p.contains("openssh") || p == "sshd" {
            let payload = if !e.f("payload").is_empty() { e.f("payload").to_string() } else { e.joined() };
            self.ssh_text(rec, Some(e), &payload, out);
        } else if p.contains("winrm") {
            self.winrm(rec, e, out);
        } else if p.contains("microsoft-windows-powershell") || p == "powershell" {
            self.powershell(rec, e, out);
        } else if p.contains("wmi-activity") {
            self.wmi(rec, e, out);
        } else if p.contains("taskscheduler") {
            self.task_sched(rec, e, out);
        } else if p.contains("smbclient") || p.contains("smbserver") {
            self.smb_ops(rec, e, out);
        } else if p.contains("sysmon") {
            self.sysmon(rec, e, out);
        } else if p.contains("windows defender") {
            match e.eid {
                1116 | 1117 => {
                    let tn = if !e.f("Threat Name").is_empty() { e.f("Threat Name").to_string() } else { e.joined() };
                    let low = tn.to_ascii_lowercase();
                    let sev = if low.contains("mimikatz") || low.contains("cobalt") || low.contains("meterpreter") || low.contains("hacktool") || low.contains("lsass") { SEV_CRIT } else { SEV_HIGH };
                    let mut f = self.mk(rec, Some(e), Cat::Defense, "DEFENDER", format!("Defender {}: {}", if e.eid == 1116 { "detection" } else { "action" }, truncate(&tn, 120)), sev, Dir::Local);
                    f.target = e.f("Path").to_string();
                    f.process = e.f("Process Name").to_string();
                    f.user = e.f("Detection User").to_string();
                    out.findings.push(f);
                }
                5001 => out.findings.push(self.mk(rec, Some(e), Cat::Evasion, "DEFENDER", "Defender real-time protection disabled", SEV_HIGH, Dir::Local).mitre(&["T1562.001"])),
                5007 => {
                    let j = e.joined();
                    if icontains(&j, "exclusions") {
                        let mut f = self.mk(rec, Some(e), Cat::Evasion, "DEFENDER", "Defender exclusion configuration changed", SEV_MED, Dir::Local).mitre(&["T1562.001"]);
                        f.detail = truncate(&j, 600);
                        out.findings.push(f);
                    }
                }
                _ => {}
            }
        } else if p.contains("rasclient") || p.contains("remoteaccess") || p.contains("anyconnect") || p.contains("vpn") {
            self.vpn_evt(rec, e, out);
        } else if p.contains("microsoft-windows-ntlm") {
            match e.eid {
                8001 => {
                    let t = e.f("TargetName");
                    let hostpart = t.split('/').nth(1).unwrap_or(t);
                    let mut f = self.mk(rec, Some(e), Cat::Ntlm, "NTLM-OP", "Outgoing NTLM authentication (8001)", SEV_INFO, Dir::Out).mitre(&["T1078"]);
                    f.dst_host = norm_host(hostpart);
                    f.user = e.f("ClientUserName").to_string();
                    f.domain = e.f("ClientDomainName").to_string();
                    f.process = e.f("ProcessName").to_string();
                    f.target = t.to_string();
                    if !f.dst_host.is_empty() && !is_noise_user(&f.user) && !is_machine_account(&f.user) {
                        f.method = "NTLM";
                        out.findings.push(f);
                    }
                }
                8004 => {
                    let mut f = self.mk(rec, Some(e), Cat::Ntlm, "NTLM-OP", "NTLM authentication at domain controller (8004)", SEV_INFO, Dir::In);
                    f.src_host = norm_host(e.f("WorkstationName"));
                    f.user = e.f("UserName").to_string();
                    f.domain = e.f("DomainName").to_string();
                    if !is_machine_account(&f.user) && !f.user.is_empty() {
                        out.findings.push(f);
                    }
                }
                _ => {}
            }
        } else if p.contains("bits-client") {
            if e.eid == 59 || e.eid == 60 || e.eid == 3 {
                let j = e.joined();
                if let Some(m) = self.re_url.find(&j) {
                    let url = m.as_str();
                    let l = url.to_ascii_lowercase();
                    let benign = ["microsoft.com", "windowsupdate", "msedge", "office", "live.com", "bing.com", "windows.com", "msn.com", "skype", "azureedge", "onedrive", "gvt1.com", "google.com", "adobe.com", "mozilla"];
                    if !benign.iter().any(|b| l.contains(b)) {
                        let host = l.trim_start_matches("http://").trim_start_matches("https://").split(|c| c == '/' || c == ':').next().unwrap_or("").to_string();
                        let sev = if is_ip(&host) { SEV_HIGH } else { SEV_MED };
                        let mut f = self.mk(rec, Some(e), Cat::Transfer, "BITS", "BITS transfer from non-Microsoft URL", sev, Dir::Local).mitre(&["T1197", "T1105"]);
                        f.target = url.to_string();
                        out.findings.push(f);
                    }
                }
            }
        } else if p.contains("screenconnect") {
            let j = e.joined();
            let mut f = self.mk(rec, Some(e), Cat::Rat, "EXEC-ART", format!("ScreenConnect event {}", e.eid), SEV_MED, Dir::In).mitre(&["T1219"]);
            f.detail = truncate(&j, 600);
            if let Some(m) = self.re_ip.find(&j) {
                f.src_ip = norm_ip(m.as_str());
            }
            out.findings.push(f);
        } else if p.starts_with("mssql") && e.eid == 18456 {
            let j = e.joined();
            let mut f = self.mk(rec, Some(e), Cat::Auth, "SEC-4625", "SQL Server login failed (18456)", SEV_LOW, Dir::In).mitre(&["T1110"]);
            f.user = e.s(0).to_string();
            if let Some(c) = self.re_sql_client.captures(&j) {
                f.src_ip = norm_ip(c.get(1).unwrap().as_str());
            }
            f.outcome = Outcome::Fail;
            f.method = "MSSQL";
            out.findings.push(f);
        } else if p.contains("firewall with advanced security") {
            if matches!(e.eid, 2004 | 2005 | 2097 | 2099) {
                let j = e.joined();
                let l = j.to_ascii_lowercase();
                // ports are whole values: "2147483647" and GUIDs contain such digits by chance
                let ports = l.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| matches!(w, "3389" | "5985" | "5986"));
                let remote = ports || ["remote desktop", "winrm", "openssh", "anydesk", "teamviewer", "screenconnect", "ngrok"].iter().any(|k| l.contains(k)) || l.split(|c: char| !c.is_ascii_alphabetic()).any(|w| w.ends_with("vnc"));
                if remote {
                    let mut f = self.mk(rec, Some(e), Cat::Evasion, "CMD", "Firewall rule added/modified for remote access", SEV_MED, Dir::Local).mitre(&["T1562.004"]);
                    f.detail = truncate(&j, 600);
                    out.findings.push(f);
                }
            }
        }
    }

    pub(crate) fn external_bump(&self, f: &mut Finding) {
        if is_external_ip(&f.src_ip) && f.dir == Dir::In {
            f.bump(SEV_HIGH);
            f.reason("Source is a public (internet) IP address");
            f.add_mitre("T1133");
        }
    }

    fn security(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        let host = norm_host(&e.computer);
        match e.eid {
            4624 => self.logon_ok(rec, e, &host, out),
            4625 => self.logon_fail(rec, e, &host, out),
            4634 | 4647 => {
                let lid = parse_hex_u64(e.f("TargetLogonId"));
                if lid != 0 {
                    out.logoffs.push(Logoff { host, logon_id: lid, ts: rec.ts });
                }
            }
            4648 => {
                let server = e.f("TargetServerName");
                let sh = norm_host(server);
                let tuser = e.f("TargetUserName");
                if sh.is_empty() || sh == host || is_machine_account(tuser) || is_noise_user(tuser) {
                    return;
                }
                let mut f = self.mk(rec, Some(e), Cat::Auth, "SEC-4648", "Explicit credentials used for a remote server (4648)", SEV_MED, Dir::Out).mitre(&["T1078", "T1021"]).method("Explicit credentials");
                if is_ip(&sh) {
                    f.dst_ip = sh;
                } else {
                    f.dst_host = sh;
                }
                f.user = tuser.to_string();
                f.domain = e.f("TargetDomainName").to_string();
                f.process = e.f("ProcessName").to_string();
                f.target = e.f("TargetInfo").to_string();
                f.logon_id = parse_hex_u64(e.f("SubjectLogonId"));
                f.detail = format!("{}\\{} supplied credentials of {}\\{} for {} ({})", e.f("SubjectDomainName"), e.f("SubjectUserName"), f.domain, f.user, server, f.process);
                f.outcome = Outcome::Ok;
                let ip = norm_ip(e.f("IpAddress"));
                if !ip.is_empty() && f.dst_ip.is_empty() {
                    f.dst_ip = ip;
                }
                out.findings.push(f);
            }
            4672 => {
                let u = e.f("SubjectUserName");
                if !is_noise_user(u) && !is_machine_account(u) {
                    out.admin.push(AdminPriv { host, logon_id: parse_hex_u64(e.f("SubjectLogonId")), ts: rec.ts, user: u.to_string() });
                }
            }
            4768 => {
                let user = e.f("TargetUserName");
                if is_machine_account(user) {
                    return;
                }
                let status = e.f("Status");
                let enc = e.f("TicketEncryptionType");
                let ip = norm_ip(e.f("IpAddress"));
                let ok = zero_status(status);
                let mut f = if ok {
                    let mut f = self.mk(rec, Some(e), Cat::Kerberos, "SEC-4768", "Kerberos TGT issued (4768)", SEV_INFO, Dir::In).mitre(&["T1078"]);
                    if enc.trim().eq_ignore_ascii_case("0x17") {
                        f.bump(SEV_LOW);
                        f.reason("TGT requested with RC4-HMAC encryption (possible overpass-the-hash when AES is the norm)");
                        f.add_mitre("T1550.002");
                    }
                    if e.f("PreAuthType").trim() == "0" {
                        f.bump(SEV_MED);
                        f.reason("No Kerberos pre-authentication (AS-REP roastable account)");
                        f.add_mitre("T1558.004");
                    }
                    f.outcome = Outcome::Ok;
                    f
                } else {
                    let mut f = self.mk(rec, Some(e), Cat::Kerberos, "SEC-4768", format!("Kerberos TGT request failed: {}", code_label(kb::kerb_status(status), status)), SEV_LOW, Dir::In).mitre(&["T1110"]);
                    f.outcome = Outcome::Fail;
                    f
                };
                f.user = user.to_string();
                f.domain = e.f("TargetDomainName").to_string();
                f.src_ip = ip;
                f.status = status.to_string();
                f.auth = format!("Kerberos {}", nz(kb::kerb_enc(enc), enc));
                out.findings.push(f);
            }
            4769 => {
                let user_raw = e.f("TargetUserName");
                let user = user_raw.split('@').next().unwrap_or(user_raw);
                let svc = e.f("ServiceName");
                if is_machine_account(user) || svc.eq_ignore_ascii_case("krbtgt") || user.is_empty() {
                    return;
                }
                let status = e.f("Status");
                let ok = zero_status(status);
                if !ok {
                    return;
                }
                let enc = e.f("TicketEncryptionType");
                let ip = norm_ip(e.f("IpAddress"));
                let mut f = self.mk(rec, Some(e), Cat::Kerberos, "SEC-4769", "Kerberos service ticket issued (4769)", SEV_INFO, Dir::Local).mitre(&["T1078"]);
                if enc.trim().eq_ignore_ascii_case("0x17") && !svc.ends_with('$') {
                    f.bump(SEV_MED);
                    f.title = "RC4 service ticket for a user SPN (Kerberoasting indicator)".into();
                    f.reason("Service ticket with RC4-HMAC for a non-machine service account");
                    f.add_mitre("T1558.003");
                    f.tag("kerberoast");
                }
                f.user = user.to_string();
                f.domain = e.f("TargetDomainName").to_string();
                f.src_ip = ip;
                f.target = svc.to_string();
                if svc.ends_with('$') {
                    // ticket for a computer's services: user at src_ip accesses that computer
                    f.dst_host = norm_host(svc);
                    f.method = "Kerberos TGS";
                }
                f.auth = format!("Kerberos {}", nz(kb::kerb_enc(enc), enc));
                f.outcome = Outcome::Ok;
                out.findings.push(f);
            }
            4771 => {
                let user = e.f("TargetUserName");
                if is_machine_account(user) {
                    return;
                }
                let status = e.f("Status");
                let mut f = self.mk(rec, Some(e), Cat::Kerberos, "SEC-4771", format!("Kerberos pre-authentication failed: {}", code_label(kb::kerb_status(status), status)), SEV_LOW, Dir::In).mitre(&["T1110"]);
                f.user = user.to_string();
                f.src_ip = norm_ip(e.f("IpAddress"));
                f.status = status.to_string();
                f.outcome = Outcome::Fail;
                out.findings.push(f);
            }
            4776 => {
                let user = e.f("TargetUserName");
                if is_machine_account(user) || user.is_empty() {
                    return;
                }
                let status = e.f("Status");
                let ok = zero_status(status);
                let title = if ok { "NTLM credential validation succeeded (4776)".to_string() } else { format!("NTLM credential validation failed: {}", code_label(kb::ntstatus(status), status)) };
                let mut f = self.mk(rec, Some(e), Cat::Ntlm, "SEC-4776", title, if ok { SEV_INFO } else { SEV_LOW }, Dir::In).mitre(&[if ok { "T1078" } else { "T1110" }]);
                f.user = user.to_string();
                f.src_host = norm_host(e.f("Workstation"));
                if f.src_host == host {
                    f.src_host.clear();
                }
                f.status = status.to_string();
                f.outcome = if ok { Outcome::Ok } else { Outcome::Fail };
                f.auth = e.f("PackageName").to_string();
                out.findings.push(f);
            }
            4778 | 4779 => {
                let cn = e.f("ClientName");
                let ca = e.f("ClientAddress");
                let ip = norm_ip(ca);
                let ch = norm_host(cn);
                if ip.is_empty() && (ch.is_empty() || ch == "UNKNOWN") {
                    return;
                }
                let (title, sev) = if e.eid == 4778 { ("RDP session reconnected (4778)", SEV_LOW) } else { ("RDP session disconnected (4779)", SEV_INFO) };
                let mut f = self.mk(rec, Some(e), Cat::Rdp, "SEC-4778", title, sev, Dir::In).mitre(&["T1021.001"]).method("RDP");
                f.user = e.f("AccountName").to_string();
                f.domain = e.f("AccountDomain").to_string();
                f.src_ip = ip;
                f.src_host = if ch == "UNKNOWN" { String::new() } else { ch };
                f.logon_id = parse_hex_u64(e.f("LogonID"));
                f.target = e.f("SessionName").to_string();
                self.external_bump(&mut f);
                out.findings.push(f);
            }
            4720 | 4722 | 4724 | 4725 | 4726 | 4741 | 4767 => {
                let target = e.f("TargetUserName");
                let subj = e.f("SubjectUserName");
                let (title, sev, mitre): (&str, u8, &'static str) = match e.eid {
                    4720 => ("User account created", SEV_MED, "T1136"),
                    4722 => ("User account enabled", SEV_LOW, "T1098"),
                    4724 => ("Password reset by another account", SEV_LOW, "T1098"),
                    4725 => ("User account disabled", SEV_INFO, "T1098"),
                    4726 => ("User account deleted", SEV_LOW, "T1098"),
                    4741 => ("Computer account created", SEV_LOW, "T1136"),
                    _ => ("User account unlocked", SEV_INFO, "T1098"),
                };
                let mut f = self.mk(rec, Some(e), Cat::Account, "SEC-ACCOUNT", format!("{}: {}", title, target), sev, Dir::Local).mitre(&[mitre]);
                f.user = target.to_string();
                f.domain = e.f("TargetDomainName").to_string();
                f.target = target.to_string();
                f.logon_id = parse_hex_u64(e.f("SubjectLogonId"));
                f.detail = format!("by {}\\{}", e.f("SubjectDomainName"), subj);
                if e.eid == 4724 && subj.eq_ignore_ascii_case(target) {
                    return;
                }
                if e.eid == 4720 {
                    f.tag("account-created");
                }
                out.findings.push(f);
            }
            4728 | 4732 | 4756 | 4729 | 4733 | 4757 => {
                let group = e.f("TargetUserName");
                let member_dn = e.f("MemberName");
                let member = if let Some(p) = member_dn.find("CN=") {
                    member_dn[p + 3..].split(',').next().unwrap_or(member_dn).to_string()
                } else if member_dn.is_empty() || member_dn == "-" {
                    e.f("MemberSid").to_string()
                } else {
                    member_dn.to_string()
                };
                let added = matches!(e.eid, 4728 | 4732 | 4756);
                let privileged = kb::privileged_group(group);
                let sev = if added { if privileged { SEV_HIGH } else { SEV_MED } } else { SEV_LOW };
                let mut f = self.mk(rec, Some(e), Cat::Account, "SEC-ACCOUNT", format!("{} {} group '{}'", if added { "Member added to" } else { "Member removed from" }, if e.eid == 4732 || e.eid == 4733 { "local" } else { "domain" }, group), sev, Dir::Local).mitre(&["T1098"]);
                f.user = member.clone();
                f.target = group.to_string();
                f.logon_id = parse_hex_u64(e.f("SubjectLogonId"));
                f.detail = format!("member {} ({}) by {}\\{}", member, e.f("MemberSid"), e.f("SubjectDomainName"), e.f("SubjectUserName"));
                if added && privileged {
                    f.reason(format!("'{}' is a privileged / remote-access group", group));
                    f.tag("priv-group-add");
                }
                out.findings.push(f);
            }
            4740 => {
                let mut f = self.mk(rec, Some(e), Cat::Auth, "SEC-4740", format!("Account locked out: {}", e.f("TargetUserName")), SEV_LOW, Dir::In).mitre(&["T1110"]);
                f.user = e.f("TargetUserName").to_string();
                f.src_host = norm_host(e.f("TargetDomainName"));
                f.outcome = Outcome::Fail;
                out.findings.push(f);
            }
            4697 => self.service_install(rec, Some(e), e.f("ServiceName"), e.f("ServiceFileName"), e.f("ServiceAccount"), e.f("ServiceStartType"), "SVC-7045", out),
            4698 | 4699 | 4700 | 4701 | 4702 => self.sec_task(rec, e, out),
            5140 => {
                let share = e.f("ShareName");
                let ip = norm_ip(e.f("IpAddress"));
                let user = e.f("SubjectUserName");
                if ip.is_empty() || is_loopback(&ip) || is_machine_account(user) || is_noise_user(user) {
                    return;
                }
                let sl = share.to_ascii_lowercase();
                let leaf = sl.rsplit('\\').next().unwrap_or(&sl).to_string();
                let (title, sev) = if leaf == "ipc$" {
                    ("IPC$ share connection (5140)".to_string(), SEV_INFO)
                } else if leaf.ends_with('$') {
                    (format!("Administrative share accessed: {} (5140)", share), SEV_MED)
                } else {
                    (format!("Network share accessed: {} (5140)", share), SEV_LOW)
                };
                let mut f = self.mk(rec, Some(e), Cat::Smb, "SEC-5140", title, sev, Dir::In).mitre(&["T1021.002"]).method("SMB");
                f.src_ip = ip;
                f.user = user.to_string();
                f.domain = e.f("SubjectDomainName").to_string();
                f.target = share.to_string();
                f.logon_id = parse_hex_u64(e.f("SubjectLogonId"));
                f.outcome = Outcome::Ok;
                self.external_bump(&mut f);
                out.findings.push(f);
            }
            5145 => {
                let share = e.f("ShareName");
                let rel = e.f("RelativeTargetName");
                let ip = norm_ip(e.f("IpAddress"));
                let user = e.f("SubjectUserName");
                if ip.is_empty() || is_loopback(&ip) || is_machine_account(user) {
                    return;
                }
                let sl = share.to_ascii_lowercase();
                let rl = rel.to_ascii_lowercase();
                if sl.ends_with("ipc$") {
                    if let Some((cat, title, sev, mitre, method)) = kb::pipe_info(&rl) {
                        if sev == SEV_INFO {
                            return; // enumeration pipes: too common to report individually
                        }
                        let mut f = self.mk(rec, Some(e), cat, "SEC-5145", format!("{} (\\\\*\\IPC$\\{})", title, rel), sev, Dir::In).mitre(mitre).method(if method.is_empty() { "SMB" } else { method });
                        f.src_ip = ip;
                        f.user = user.to_string();
                        f.domain = e.f("SubjectDomainName").to_string();
                        f.target = format!("{}\\{}", share, rel);
                        f.logon_id = parse_hex_u64(e.f("SubjectLogonId"));
                        f.outcome = Outcome::Ok;
                        out.findings.push(f);
                    }
                    return;
                }
                let acc = format!("{} {}", e.f("AccessList"), e.f("AccessMask"));
                let write = acc.contains("%%4417") || acc.contains("%%4418") || acc.contains("%%4424") || icontains(&acc, "WriteData") || icontains(&acc, "AppendData") || {
                    let m = parse_hex_u64(e.f("AccessMask"));
                    m & 0x6 != 0
                };
                let exec = EXEC_EXT.iter().any(|x| rl.ends_with(x));
                let leaf = sl.rsplit('\\').next().unwrap_or(&sl).to_string();
                let admin = leaf.ends_with('$');
                if write && exec {
                    let sev = if admin { SEV_HIGH } else { SEV_MED };
                    let mut f = self.mk(rec, Some(e), Cat::Transfer, "SEC-5145", format!("Executable written to share {} (5145)", share), sev, Dir::In).mitre(&["T1570", "T1021.002"]).method("SMB");
                    f.src_ip = ip;
                    f.user = user.to_string();
                    f.domain = e.f("SubjectDomainName").to_string();
                    f.target = format!("{}\\{}", share, rel);
                    f.logon_id = parse_hex_u64(e.f("SubjectLogonId"));
                    f.outcome = Outcome::Ok;
                    let b = base_lower(rel);
                    if let Some(t) = kb::tool_by_exe(&b) {
                        f.reason(format!("Known tool: {}", t.name));
                        f.bump(SEV_HIGH);
                    }
                    out.findings.push(f);
                }
            }
            5156 => self.wfp(rec, e, out),
            4688 => {
                let image = e.f("NewProcessName").to_string();
                let cmd = e.f("CommandLine").to_string();
                let parent = e.f("ParentProcessName").to_string();
                let mut user = e.f("TargetUserName").to_string();
                let mut lid = parse_hex_u64(e.f("TargetLogonId"));
                if user.is_empty() || user == "-" {
                    user = e.f("SubjectUserName").to_string();
                }
                if lid == 0 {
                    lid = parse_hex_u64(e.f("SubjectLogonId"));
                }
                self.process(rec, Some(e), &image, &cmd, &parent, "", &user, lid, out);
            }
            4662 => {
                let j = e.joined().to_ascii_lowercase();
                let u = e.f("SubjectUserName");
                if (j.contains("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2") || j.contains("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") || j.contains("89e95b76-444d-4c62-991a-0facbeda640c")) && !is_machine_account(u) {
                    let mut f = self.mk(rec, Some(e), Cat::CredAccess, "SEC-4662-DCSYNC", "Directory replication requested by a user account (DCSync)", SEV_CRIT, Dir::Local).mitre(&["T1003.006"]);
                    f.user = u.to_string();
                    f.domain = e.f("SubjectDomainName").to_string();
                    f.logon_id = parse_hex_u64(e.f("SubjectLogonId"));
                    out.findings.push(f);
                }
            }
            4649 => out.findings.push(self.mk(rec, Some(e), Cat::Kerberos, "SEC-4768", "Kerberos replay attack detected (4649)", SEV_MED, Dir::Local).mitre(&["T1550.003"])),
            4765 | 4766 => {
                let mut f = self.mk(rec, Some(e), Cat::Account, "SEC-ACCOUNT", "SID History added to an account", SEV_HIGH, Dir::Local).mitre(&["T1134"]);
                f.detail = truncate(&e.joined(), 400);
                out.findings.push(f);
            }
            4794 => out.findings.push(self.mk(rec, Some(e), Cat::Account, "SEC-ACCOUNT", "DSRM administrator password set", SEV_HIGH, Dir::Local).mitre(&["T1098"])),
            _ => {}
        }
    }

    fn logon_ok(&self, rec: &Rec, e: &Evtx, host: &str, out: &mut Out) {
        let lt: u8 = e.f("LogonType").trim().parse().unwrap_or(0);
        let user = e.f("TargetUserName");
        let ip = norm_ip(e.f("IpAddress"));
        let ws = norm_host(e.f("WorkstationName"));
        let remote = (!ip.is_empty() && !is_loopback(&ip)) || (!ws.is_empty() && ws != host);
        if is_machine_account(user) {
            out.machine_logons += 1;
            return;
        }
        if is_noise_user(user) && lt != 10 {
            return;
        }
        let ap = e.f("AuthenticationPackageName").trim().to_string();
        let lp = e.f("LogonProcessName").trim().to_string();
        let kl = e.f("KeyLength").trim().to_string();
        let mut f = match lt {
            10 | 12 => self.mk(rec, Some(e), Cat::Rdp, "SEC-4624-RDP", format!("RDP logon (4624 type {})", lt), SEV_MED, Dir::In).mitre(&["T1021.001", "T1078"]).method("RDP"),
            7 if remote && !ip.is_empty() => self.mk(rec, Some(e), Cat::Rdp, "SEC-4624-RDPRECON", "RDP reconnect / unlock (4624 type 7)", SEV_LOW, Dir::In).mitre(&["T1021.001"]).method("RDP"),
            3 => {
                if !remote {
                    return;
                }
                if is_anonymous(user) {
                    let mut f = self.mk(rec, Some(e), Cat::Auth, "SEC-4624-NET", "Anonymous (NULL session) network logon", SEV_INFO, Dir::In).mitre(&["T1078"]);
                    f.src_ip = ip;
                    f.src_host = if ws != host { ws } else { String::new() };
                    f.user = user.to_string();
                    f.logon_type = 3;
                    f.auth = format!("{} / {}", ap, lp);
                    f.outcome = Outcome::Ok;
                    out.findings.push(f);
                    return;
                }
                let mut f = self.mk(rec, Some(e), Cat::Auth, "SEC-4624-NET", "Network logon (4624 type 3)", SEV_INFO, Dir::In).mitre(&["T1078", "T1021"]).method("Network logon");
                if ap.eq_ignore_ascii_case("NTLM") && lp.to_ascii_lowercase().starts_with("ntlmssp") && kl == "0" {
                    f.rule = "SEC-4624-PTH";
                    f.bump(SEV_MED);
                    f.title = "Network logon with NTLM, KeyLength 0 (pass-the-hash indicator)".into();
                    f.reason("NTLM network logon with KeyLength 0 via NtLmSsp (Sigma: Pass the Hash Activity)");
                    f.add_mitre("T1550.002");
                    f.tag("pth");
                }
                if e.f("LmPackageName").to_ascii_lowercase().contains("ntlm v1") {
                    f.bump(SEV_MED);
                    f.reason("NTLMv1 authentication (weak, relay/crack risk)");
                }
                f
            }
            8 => {
                if !remote {
                    return;
                }
                self.mk(rec, Some(e), Cat::Auth, "SEC-4624-CLEAR", "Cleartext network logon (4624 type 8)", SEV_LOW, Dir::In).mitre(&["T1078"]).method("Network logon")
            }
            9 => {
                let mut f = self.mk(rec, Some(e), Cat::CredAccess, "SEC-4624-NEWCRED", "Logon with new credentials (4624 type 9)", SEV_LOW, Dir::Local).mitre(&["T1134"]);
                if lp.eq_ignore_ascii_case("seclogo") {
                    f.bump(SEV_HIGH);
                    f.title = "NewCredentials logon via seclogo (runas /netonly or overpass-the-hash)".into();
                    f.reason("LogonType 9 + LogonProcess seclogo: matches Mimikatz sekurlsa::pth and runas /netonly (Sigma: Pass the Hash Activity 2)");
                    f.add_mitre("T1550.002");
                    f.tag("pth");
                }
                f.user = e.f("TargetOutboundUserName").to_string();
                f.domain = e.f("TargetOutboundDomainName").to_string();
                if f.user.is_empty() || f.user == "-" {
                    f.user = user.to_string();
                    f.domain = e.f("TargetDomainName").to_string();
                }
                f.logon_type = 9;
                f.logon_id = parse_hex_u64(e.f("TargetLogonId"));
                f.process = e.f("ProcessName").to_string();
                f.auth = format!("{} / {}", ap, lp);
                f.outcome = Outcome::Ok;
                f.detail = format!("logged-on user {}\\{} acting as {}\\{}", e.f("SubjectDomainName"), e.f("SubjectUserName"), f.domain, f.user);
                out.findings.push(f);
                return;
            }
            2 | 11 if !ip.is_empty() && !is_loopback(&ip) => {
                self.mk(rec, Some(e), Cat::Auth, "SEC-4624-NET", format!("Interactive logon (type {}) with a network source address", lt), SEV_LOW, Dir::In).mitre(&["T1078"]).method("Interactive")
            }
            _ => return,
        };
        f.src_ip = ip;
        f.src_host = if ws != host { ws } else { String::new() };
        f.user = user.to_string();
        f.domain = e.f("TargetDomainName").to_string();
        f.logon_type = lt;
        f.logon_id = parse_hex_u64(e.f("TargetLogonId"));
        f.process = e.f("ProcessName").to_string();
        f.auth = if lp.is_empty() { ap.clone() } else { format!("{} / {}", ap, lp) };
        f.outcome = Outcome::Ok;
        if e.f("RestrictedAdminMode").trim().eq_ignore_ascii_case("yes") || e.f("RestrictedAdminMode").trim() == "%%1842" {
            f.bump(SEV_HIGH);
            f.reason("RDP Restricted Admin mode: no credentials sent, pass-the-hash over RDP possible");
            f.add_mitre("T1550.002");
            f.tag("restricted-admin");
        }
        if e.f("ElevatedToken").contains("%%1842") || e.f("ElevatedToken").eq_ignore_ascii_case("yes") {
            f.tag("elevated");
        }
        self.external_bump(&mut f);
        out.findings.push(f);
    }

    fn logon_fail(&self, rec: &Rec, e: &Evtx, host: &str, out: &mut Out) {
        let lt: u8 = e.f("LogonType").trim().parse().unwrap_or(0);
        let user = e.f("TargetUserName");
        if is_machine_account(user) {
            return;
        }
        let ip = norm_ip(e.f("IpAddress"));
        let ws = norm_host(e.f("WorkstationName"));
        let remote = (!ip.is_empty() && !is_loopback(&ip)) || (!ws.is_empty() && ws != host);
        let status = e.f("Status");
        let sub = e.f("SubStatus");
        let why = {
            let a = kb::ntstatus(sub);
            if !a.is_empty() && a != "success" {
                a.to_string()
            } else {
                code_label(kb::ntstatus(status), status)
            }
        };
        let (cat, method) = if lt == 10 { (Cat::Rdp, "RDP") } else if lt == 3 && remote { (Cat::Auth, "Network logon") } else { (Cat::Auth, "") };
        let dir = if remote { Dir::In } else { Dir::Local };
        let mut f = self.mk(rec, Some(e), cat, "SEC-4625", format!("Failed logon (type {}): {}", lt, why), if remote { SEV_LOW } else { SEV_INFO }, dir).mitre(&["T1110"]).method(method);
        f.src_ip = ip;
        f.src_host = if ws != host { ws } else { String::new() };
        f.user = user.to_string();
        f.domain = e.f("TargetDomainName").to_string();
        f.logon_type = lt;
        f.status = if sub.is_empty() || zero_status(sub) { status.to_string() } else { format!("{} / {}", status, sub) };
        f.auth = format!("{} / {}", e.f("AuthenticationPackageName").trim(), e.f("LogonProcessName").trim());
        f.process = e.f("ProcessName").to_string();
        f.outcome = Outcome::Fail;
        if lt == 3 {
            f.detail = "With NLA enabled, failed RDP attempts are also logged as type 3".into();
        }
        out.findings.push(f);
    }

    fn sec_task(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        let name = e.f("TaskName").to_string();
        let content = if e.eid == 4702 && !e.f("TaskContentNew").is_empty() { e.f("TaskContentNew") } else { e.f("TaskContent") };
        let cmdtxt = xml_tag(content, "Command");
        let args = xml_tag(content, "Arguments");
        let runas = xml_tag(content, "UserId");
        let full = format!("{} {}", cmdtxt, args).trim().to_string();
        let (title, mut sev) = match e.eid {
            4698 => (format!("Scheduled task created: {}", name), SEV_LOW),
            4699 => (format!("Scheduled task deleted: {}", name), SEV_LOW),
            4700 => (format!("Scheduled task enabled: {}", name), SEV_INFO),
            4701 => (format!("Scheduled task disabled: {}", name), SEV_INFO),
            _ => (format!("Scheduled task updated: {}", name), SEV_LOW),
        };
        let susp = suspicious_action(&full);
        if susp && (e.eid == 4698 || e.eid == 4702) {
            sev = SEV_HIGH;
        }
        let mut f = self.mk(rec, Some(e), Cat::Task, "SEC-TASK", title, sev, Dir::Local).mitre(&["T1053.005"]);
        f.user = e.f("SubjectUserName").to_string();
        f.domain = e.f("SubjectDomainName").to_string();
        f.logon_id = parse_hex_u64(e.f("SubjectLogonId"));
        f.target = name.clone();
        f.cmdline = truncate(&full, 2000);
        if !runas.is_empty() {
            f.detail = format!("runs as {}", runas);
        }
        if susp {
            f.reason("Task action launches a shell / script host / user-writable binary");
        }
        if e.eid == 4698 {
            f.tag("task-created");
        }
        if e.eid == 4699 {
            f.tag("task-deleted");
        }
        out.findings.push(f);
        if !full.is_empty() {
            self.cmd_rules(rec, Some(e), &full, "", &e.f("SubjectUserName").to_string(), parse_hex_u64(e.f("SubjectLogonId")), out);
        }
    }

    fn wfp(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        let dir_s = e.f("Direction");
        let inbound = dir_s.contains("14592") || dir_s.eq_ignore_ascii_case("inbound");
        let outbound = dir_s.contains("14593") || dir_s.eq_ignore_ascii_case("outbound");
        let remote = norm_ip(e.f("DestAddress"));
        if remote.is_empty() || is_loopback(&remote) {
            return;
        }
        let app = e.f("Application");
        if inbound {
            let lport: u32 = e.f("SourcePort").trim().parse().unwrap_or(0);
            if let Some((label, method)) = port_service(lport) {
                if label == "SMB" || label == "RPC/DCOM/WMI" {
                    return; // too common to list individually
                }
                let mut f = self.mk(rec, Some(e), Cat::Network, "SEC-5156", format!("Inbound {} connection allowed (5156, port {})", label, lport), SEV_INFO, Dir::In).method(method);
                f.src_ip = remote;
                f.process = app.to_string();
                f.target = format!("local port {}", lport);
                f.mitre = vec![];
                self.external_bump(&mut f);
                out.findings.push(f);
            }
        } else if outbound {
            let rport: u32 = e.f("DestPort").trim().parse().unwrap_or(0);
            if let Some((label, method)) = port_service(rport) {
                if label == "SMB" || label == "RPC/DCOM/WMI" {
                    return;
                }
                if app.is_empty() || app.eq_ignore_ascii_case("system") {
                    return;
                }
                let mut f = self.mk(rec, Some(e), Cat::Network, "SEC-5156", format!("Outbound {} connection allowed (5156, port {})", label, rport), SEV_INFO, Dir::Out).method(method);
                f.dst_ip = remote;
                f.src_ip = norm_ip(e.f("SourceAddress"));
                f.process = app.to_string();
                f.target = format!("remote port {}", rport);
                out.findings.push(f);
            }
        }
    }

    fn lsm(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        let addr = e.f("Address").trim().to_string();
        let (title, sev, method): (&str, u8, &str) = match e.eid {
            21 => ("RDP session logon succeeded (LSM 21)", SEV_MED, "RDP"),
            22 => ("RDP shell start notification (LSM 22)", SEV_LOW, "RDP"),
            25 => ("RDP session reconnection succeeded (LSM 25)", SEV_LOW, "RDP"),
            24 => ("RDP session disconnected (LSM 24)", SEV_INFO, "RDP"),
            23 => ("RDP session logoff (LSM 23)", SEV_INFO, ""),
            39 => ("Session disconnected by another session (LSM 39)", SEV_INFO, ""),
            40 => ("Session disconnected, reason code (LSM 40)", SEV_INFO, ""),
            _ => return,
        };
        if matches!(e.eid, 21 | 22 | 24 | 25) && (addr.eq_ignore_ascii_case("LOCAL") || addr.is_empty()) {
            return; // console session
        }
        let mut f = self.mk(rec, Some(e), Cat::Rdp, "LSM", title, sev, Dir::In).mitre(&["T1021.001"]).method(method);
        let (d, u) = split_user(e.f("User"));
        f.user = u;
        f.domain = d;
        let ip = norm_ip(&addr);
        if !ip.is_empty() {
            f.src_ip = ip;
        } else {
            f.src_host = norm_host(&addr);
        }
        f.target = format!("session {}", if e.eid == 39 { e.f("TargetSession") } else if e.eid == 40 { e.f("Session") } else { e.f("SessionID") });
        if matches!(e.eid, 21 | 22 | 25) {
            f.outcome = Outcome::Ok;
        }
        if e.eid == 39 {
            let t = e.f("TargetSession");
            let s = e.f("Source");
            if !s.is_empty() && s != t {
                f.bump(SEV_LOW);
                f.detail = format!("session {} disconnected by session {} (possible tscon hijack if unexpected)", t, s);
                f.add_mitre("T1563.002");
            }
        }
        if e.eid == 40 {
            let r = e.f("Reason");
            f.detail = format!(
                "reason {}{}",
                r,
                match r.trim() {
                    "0" => " (no additional information)",
                    "5" => " (client connection replaced by another connection)",
                    "11" => " (user activity initiated disconnect)",
                    "12" => " (user initiated logoff)",
                    _ => "",
                }
            );
        }
        self.external_bump(&mut f);
        out.findings.push(f);
    }

    fn winrm(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        match e.eid {
            6 => {
                let c = e.f("connection").to_string();
                let c = if c.is_empty() { e.joined() } else { c };
                let h = c.trim().trim_start_matches("http://").trim_start_matches("https://");
                let h = h.split(|ch| ch == ':' || ch == '/' || ch == ' ').next().unwrap_or("").to_string();
                let nh = norm_host(&h);
                if nh.is_empty() || h.eq_ignore_ascii_case("localhost") {
                    return;
                }
                let mut f = self.mk(rec, Some(e), Cat::WinRm, "WINRM", "Outbound WinRM session created (WinRM 6)", SEV_MED, Dir::Out).mitre(&["T1021.006"]).method("WinRM");
                if is_ip(&nh) {
                    f.dst_ip = nh;
                } else {
                    f.dst_host = nh;
                }
                f.target = truncate(&c, 300);
                out.findings.push(f);
            }
            91 => {
                let mut f = self.mk(rec, Some(e), Cat::WinRm, "WINRM", "Inbound WSMan shell created (WinRM 91)", SEV_MED, Dir::In).mitre(&["T1021.006"]).method("WinRM");
                let uri = e.f("resourceUri").to_string();
                let uri = if uri.is_empty() { e.joined() } else { uri };
                // "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd (DOMAIN\user clientIP: 10.0.0.5)"
                if let Some((who, ip)) = winrm_client(&uri) {
                    let (d, u) = split_user(&who);
                    f.user = u;
                    f.domain = d;
                    if is_loopback(&ip) {
                        f.title = "Local WSMan shell created (WinRM 91, client is this host)".into();
                        f.sev = SEV_LOW;
                        f.method = "";
                    } else {
                        f.src_ip = ip;
                    }
                }
                f.target = uri;
                f.outcome = Outcome::Ok;
                out.findings.push(f);
            }
            169 => {
                let (d, u) = split_user(e.f("username"));
                let mut f = self.mk(rec, Some(e), Cat::WinRm, "WINRM", "WinRM user authenticated (WinRM 169)", SEV_MED, Dir::In).mitre(&["T1021.006"]).method("WinRM");
                f.user = u;
                f.domain = d;
                f.auth = e.f("authenticationMechanism").to_string();
                f.outcome = Outcome::Ok;
                if !f.user.is_empty() && !is_machine_account(&f.user) {
                    out.findings.push(f);
                }
            }
            _ => {}
        }
    }

    fn powershell(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        let start = out.findings.len();
        self.powershell_inner(rec, e, out);
        // Command-line knowledge-base hits on PowerShell log content are filed under PS-4104,
        // so they stay traceable to script block / module / pipeline logging.
        for f in &mut out.findings[start..] {
            if f.rule == "CMD" {
                f.rule = "PS-4104";
            }
        }
    }

    fn powershell_inner(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        let p = e.prov();
        if p == "powershell" {
            let details = if !e.f("HostApplicationDetails").is_empty() { e.f("HostApplicationDetails").to_string() } else { e.joined() };
            if e.eid == 400 {
                if icontains(&details, "ServerRemoteHost") || icontains(&details, "wsmprovhost") {
                    let mut f = self.mk(rec, Some(e), Cat::WinRm, "WINRM", "PowerShell remoting session started on this host (400 ServerRemoteHost)", SEV_MED, Dir::In).mitre(&["T1021.006"]).method("WinRM");
                    if let Some(u) = field_after(&details, "UserId=") {
                        let (d, uu) = split_user(&u);
                        f.user = uu;
                        f.domain = d;
                    }
                    f.outcome = Outcome::Ok;
                    f.agg_key = format!("ps400|{}|{}|{}", f.host, f.user, rec.ts / 600_000_000);
                    out.findings.push(f);
                }
                if let Some(app) = field_after(&details, "HostApplication=") {
                    self.cmd_rules(rec, Some(e), &app, "", "", 0, out);
                }
            } else if e.eid == 800 {
                self.cmd_rules(rec, Some(e), &details, "", "", 0, out);
            }
            return;
        }
        match e.eid {
            4104 => {
                let text = if !e.f("ScriptBlockText").is_empty() { e.f("ScriptBlockText").to_string() } else { e.joined() };
                self.cmd_rules(rec, Some(e), &text, "", "", 0, out);
            }
            4103 => {
                let ctx = e.f("ContextInfo").to_string();
                let payload = e.f("Payload").to_string();
                if icontains(&ctx, "wsmprovhost") || icontains(&ctx, "ServerRemoteHost") {
                    let mut f = self.mk(rec, Some(e), Cat::WinRm, "WINRM", "Command executed through PowerShell remoting (4103 wsmprovhost)", SEV_MED, Dir::In).mitre(&["T1021.006"]).method("WinRM");
                    if let Some(u) = field_after(&ctx, "User = ") {
                        let (d, uu) = split_user(&u);
                        f.user = uu;
                        f.domain = d;
                    }
                    f.cmdline = truncate(&payload, 1500);
                    f.outcome = Outcome::Ok;
                    f.agg_key = format!("ps4103|{}|{}|{}", f.host, f.user, rec.ts / 600_000_000);
                    out.findings.push(f);
                }
                let text = format!("{} {}", ctx, payload);
                self.cmd_rules(rec, Some(e), &text, "", "", 0, out);
            }
            _ => {}
        }
    }

    fn wmi(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        let host = norm_host(&e.computer);
        match e.eid {
            5858 => {
                let client = norm_host(e.f("ClientMachine"));
                let op = e.f("Operation");
                let create = icontains(op, "Win32_Process") && icontains(op, "Create");
                let remote = !client.is_empty() && client != host;
                if !remote && !create {
                    return;
                }
                let (title, sev) = if remote {
                    (if create { "Remote WMI process creation (WMI-Activity 5858)" } else { "Remote WMI operation (WMI-Activity 5858)" }, if create { SEV_HIGH } else { SEV_MED })
                } else {
                    ("Local WMI Win32_Process::Create (WMI-Activity 5858)", SEV_LOW)
                };
                let mut f = self.mk(rec, Some(e), Cat::Wmi, "WMI", title, sev, if remote { Dir::In } else { Dir::Local }).mitre(&["T1047"]);
                if remote {
                    f.method = "WMI";
                    if is_ip(&client) {
                        f.src_ip = client;
                    } else {
                        f.src_host = client;
                    }
                }
                let (d, u) = split_user(e.f("User"));
                f.user = u;
                f.domain = d;
                f.target = truncate(op, 400);
                out.findings.push(f);
            }
            5861 => {
                let t = e.joined();
                let l = t.to_ascii_lowercase();
                let bad = l.contains("commandlineeventconsumer") || l.contains("activescripteventconsumer");
                let mut f = self.mk(rec, Some(e), Cat::Wmi, "WMI", "Permanent WMI event subscription created (5861)", if bad { SEV_HIGH } else { SEV_MED }, Dir::Local).mitre(&["T1546.003"]);
                f.detail = truncate(&t, 1200);
                out.findings.push(f);
                self.cmd_rules(rec, Some(e), &t, "", "", 0, out);
            }
            5860 => {
                let m = norm_host(e.f("MachineName"));
                if !m.is_empty() && m != host {
                    let mut f = self.mk(rec, Some(e), Cat::Wmi, "WMI", "Temporary WMI subscription registered from remote machine (5860)", SEV_LOW, Dir::In).mitre(&["T1047"]);
                    f.src_host = m;
                    f.target = truncate(e.f("Query"), 400);
                    out.findings.push(f);
                }
            }
            _ => {}
        }
    }

    fn task_sched(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        match e.eid {
            106 | 141 => {
                let name = e.f("TaskName");
                let mut f = self.mk(rec, Some(e), Cat::Task, "TS-OP", format!("Scheduled task {}: {}", if e.eid == 106 { "registered" } else { "deleted" }, name), SEV_LOW, Dir::Local).mitre(&["T1053.005"]);
                let (d, u) = split_user(e.f("UserContext"));
                f.user = u;
                f.domain = d;
                f.target = name.to_string();
                out.findings.push(f);
            }
            200 | 129 => {
                let path = if e.eid == 200 { e.f("ActionName") } else { e.f("Path") };
                if suspicious_action(path) {
                    let mut f = self.mk(rec, Some(e), Cat::Task, "TS-OP", format!("Scheduled task launched suspicious action: {}", e.f("TaskName")), SEV_MED, Dir::Local).mitre(&["T1053.005"]);
                    f.process = path.to_string();
                    f.target = e.f("TaskName").to_string();
                    out.findings.push(f);
                }
            }
            _ => {}
        }
    }

    fn smb_ops(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        let p = e.prov();
        let j = e.joined();
        // "\\server\share" (some plaso versions render it with a single leading backslash)
        let unc = e.strings.iter().find_map(|s| {
            let t = s.trim();
            if !t.starts_with('\\') {
                return None;
            }
            let body = t.trim_start_matches('\\');
            let srv = body.split('\\').next().unwrap_or("");
            // a single leading backslash is also used for NT device paths (\Device\LanmanRedirector):
            // accept that form only for an IP address or a dotted DNS name
            if srv.is_empty() || (!t.starts_with("\\\\") && !is_ip(srv) && !(srv.contains('.') && !srv.contains(' '))) {
                return None;
            }
            Some((srv.to_string(), body.to_string()))
        });
        let ip = self.re_ip.find(&j).map(|m| norm_ip(m.as_str())).unwrap_or_default();
        if p.contains("smbclient") {
            // SMBClient/Connectivity: 30803 connect failed, 30804 connection dropped, 30805 / 30806 session
            // lost / re-established, 30807 / 30808 share connection lost / re-established
            let (title, sev, outcome) = match e.eid {
                31001 => ("SMB client: failed logon to share (31001)", SEV_LOW, Outcome::Fail),
                30803 => ("SMB client: could not connect to server (30803)", SEV_INFO, Outcome::Fail),
                30804 => ("SMB client: connection to server dropped (30804)", SEV_INFO, Outcome::Na),
                30805 => ("SMB client: session to server lost (30805)", SEV_INFO, Outcome::Na),
                30806 => ("SMB client: session to server re-established (30806)", SEV_INFO, Outcome::Na),
                30807 => ("SMB client: connection to share lost (30807)", SEV_INFO, Outcome::Na),
                30808 => ("SMB client: connection to share re-established (30808)", SEV_INFO, Outcome::Na),
                30800 => ("SMB client: server name cannot be resolved (30800)", SEV_INFO, Outcome::Fail),
                _ => return,
            };
            let mut f = self.mk(rec, Some(e), Cat::Smb, "SMB-CLIENT", title, sev, Dir::Out).mitre(&["T1021.002"]);
            match &unc {
                Some((srv, path)) => {
                    if is_ip(srv) {
                        f.dst_ip = norm_ip(srv);
                    } else {
                        f.dst_host = norm_host(srv);
                    }
                    f.target = format!("\\\\{}", path);
                }
                None => f.dst_ip = ip,
            }
            f.outcome = outcome;
            // a dropped or re-established share connection is routine client state, not a new logon:
            // keep it on the timeline but out of the movement graph and pivot chains
            if outcome == Outcome::Fail {
                f.method = "SMB";
            }
            f.detail = truncate(&j, 500);
            // connectivity noise: one finding per event type, server or share, status and day
            f.agg_key = format!("smbc|{}|{}|{}|{}|{}", e.eid, f.dst_ip, f.target.to_ascii_lowercase(), e.strings.first().map(|x| x.as_str()).unwrap_or(""), rec.ts.div_euclid(86_400_000_000));
            out.findings.push(f);
        } else {
            let (title, sev) = match e.eid {
                551 => ("SMB server: session authentication failure (551)", SEV_LOW),
                3000 => ("SMB1 access attempt (3000)", SEV_LOW),
                1006 | 1007 => ("SMB server: share access denied", SEV_INFO),
                _ => return,
            };
            let mut f = self.mk(rec, Some(e), Cat::Smb, "SMB-CLIENT", title, sev, Dir::In).mitre(&["T1021.002"]);
            f.src_ip = ip;
            if e.eid == 551 {
                f.outcome = Outcome::Fail;
                f.method = "SMB";
            }
            f.detail = truncate(&j, 500);
            out.findings.push(f);
        }
    }

    fn vpn_evt(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        let p = e.prov();
        let j = e.joined();
        let ip = self.re_ip.find(&j).map(|m| norm_ip(m.as_str())).unwrap_or_default();
        let user = e.strings.iter().find(|s| s.contains('\\') && !s.contains(':') && s.len() < 100).cloned().unwrap_or_default();
        let (title, sev, dir, outcome) = if p.contains("rasclient") {
            match e.eid {
                20225 => ("VPN/RAS connection established (RasClient 20225)", SEV_LOW, Dir::Out, Outcome::Ok),
                20226 => ("VPN/RAS connection terminated (RasClient 20226)", SEV_INFO, Dir::Out, Outcome::Na),
                20227 => ("VPN/RAS connection failed (RasClient 20227)", SEV_INFO, Dir::Out, Outcome::Fail),
                20221 | 20222 | 20223 => ("VPN/RAS dial-out activity (RasClient)", SEV_INFO, Dir::Out, Outcome::Na),
                _ => return,
            }
        } else if p.contains("remoteaccess") {
            match e.eid {
                20271 => ("RRAS: remote user failed authentication (20271)", SEV_LOW, Dir::In, Outcome::Fail),
                20272 => ("RRAS: remote VPN user session (20272)", SEV_LOW, Dir::In, Outcome::Ok),
                20274 | 20275 => ("RRAS: remote VPN user connected (address assigned)", SEV_LOW, Dir::In, Outcome::Ok),
                _ => return,
            }
        } else {
            ("VPN client event", SEV_INFO, Dir::Out, Outcome::Na)
        };
        let mut f = self.mk(rec, Some(e), Cat::Vpn, "VPN", title, sev, dir).mitre(&["T1133"]);
        let (d, u) = split_user(&user);
        f.user = u;
        f.domain = d;
        if dir == Dir::In {
            f.src_ip = ip;
            f.method = "VPN";
            self.external_bump(&mut f);
        } else {
            f.dst_ip = ip;
        }
        f.outcome = outcome;
        f.detail = truncate(&j, 500);
        out.findings.push(f);
    }

    fn sysmon(&self, rec: &Rec, e: &Evtx, out: &mut Out) {
        match e.eid {
            1 => {
                let lid = parse_hex_u64(e.f("LogonId"));
                self.process(rec, Some(e), e.f("Image"), e.f("CommandLine"), e.f("ParentImage"), e.f("ParentCommandLine"), e.f("User"), lid, out);
            }
            3 => {
                let initiated = e.f("Initiated").eq_ignore_ascii_case("true");
                let dport: u32 = e.f("DestinationPort").trim().parse().unwrap_or(0);
                let sport: u32 = e.f("SourcePort").trim().parse().unwrap_or(0);
                let image = e.f("Image");
                if initiated {
                    if let Some((label, method)) = port_service(dport) {
                        let ib = base_lower(image);
                        if label == "SMB" || label == "RPC/DCOM/WMI" {
                            if image.is_empty() || ib == "system" || ib == "svchost.exe" || ib == "lsass.exe" {
                                return;
                            }
                        }
                        let dst = norm_ip(e.f("DestinationIp"));
                        if dst.is_empty() || is_loopback(&dst) {
                            return;
                        }
                        let mut f = self.mk(rec, Some(e), Cat::Network, "SYSMON", format!("Outbound {} connection (Sysmon 3)", label), SEV_LOW, Dir::Out).method(method);
                        f.dst_ip = dst;
                        let dh = e.f("DestinationHostname");
                        if !dh.is_empty() && dh != "-" {
                            f.dst_host = norm_host(dh);
                        }
                        f.src_ip = norm_ip(e.f("SourceIp"));
                        f.process = image.to_string();
                        f.user = e.f("User").to_string();
                        f.target = format!("{}:{}", e.f("DestinationIp"), dport);
                        if label == "SMB" || label == "RPC/DCOM/WMI" {
                            f.sev = SEV_INFO;
                            f.method = "";
                        }
                        out.findings.push(f);
                    }
                } else if let Some((label, method)) = port_service(sport) {
                    let src = norm_ip(e.f("DestinationIp"));
                    if src.is_empty() || is_loopback(&src) || label == "SMB" || label == "RPC/DCOM/WMI" {
                        return;
                    }
                    let mut f = self.mk(rec, Some(e), Cat::Network, "SYSMON", format!("Inbound {} connection (Sysmon 3)", label), SEV_LOW, Dir::In).method(method);
                    f.src_ip = src;
                    f.process = image.to_string();
                    self.external_bump(&mut f);
                    out.findings.push(f);
                }
            }
            8 => {
                if base_lower(e.f("TargetImage")) == "lsass.exe" {
                    let mut f = self.mk(rec, Some(e), Cat::CredAccess, "SYSMON", "Remote thread created in LSASS (Sysmon 8)", SEV_HIGH, Dir::Local).mitre(&["T1003.001"]);
                    f.process = e.f("SourceImage").to_string();
                    out.findings.push(f);
                }
            }
            10 => {
                if base_lower(e.f("TargetImage")) != "lsass.exe" {
                    return;
                }
                let src = base_lower(e.f("SourceImage"));
                let allow = [
                    "msmpeng.exe", "csrss.exe", "wininit.exe", "svchost.exe", "lsm.exe", "wmiprvse.exe", "vmtoolsd.exe", "mrt.exe", "taskmgr.exe", "procexp64.exe", "procexp.exe", "sysmon.exe",
                    "sysmon64.exe", "services.exe", "msiexec.exe", "smartscreen.exe", "mssense.exe", "senseir.exe", "googleupdate.exe", "lsaiso.exe", "werfault.exe", "vssvc.exe",
                ];
                if allow.contains(&src.as_str()) {
                    return;
                }
                let ga = e.f("GrantedAccess").to_ascii_lowercase();
                let bad = ["0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x1f1fff", "0x1f3fff", "0x40", "0x1418", "0x1f0fff"];
                if bad.contains(&ga.trim()) {
                    let mut f = self.mk(rec, Some(e), Cat::CredAccess, "SYSMON", format!("LSASS memory access by {} (Sysmon 10, access {})", src, ga), SEV_HIGH, Dir::Local).mitre(&["T1003.001"]);
                    f.process = e.f("SourceImage").to_string();
                    f.user = e.f("SourceUser").to_string();
                    out.findings.push(f);
                }
            }
            11 => {
                let tf = e.f("TargetFilename");
                self.file_path_rules(rec, Some(e), tf, out);
            }
            12 | 13 | 14 => {
                let t = format!("[{}] {}: {}", e.f("TargetObject"), e.f("TargetObject").rsplit('\\').next().unwrap_or(""), e.f("Details"));
                self.registry_text(rec, Some(e), &t, out);
            }
            17 | 18 => {
                let pipe = e.f("PipeName").to_ascii_lowercase();
                if let Some((cat, title, sev, mitre, method)) = kb::pipe_info(&pipe) {
                    if sev == SEV_INFO {
                        return;
                    }
                    let mut f = self.mk(rec, Some(e), cat, "SYSMON", format!("{} ({}, Sysmon {})", title, e.f("PipeName"), e.eid), sev, Dir::Local).mitre(mitre);
                    f.process = e.f("Image").to_string();
                    f.target = e.f("PipeName").to_string();
                    if !method.is_empty() {
                        f.dir = Dir::In;
                        f.method = method;
                    }
                    out.findings.push(f);
                }
            }
            _ => {}
        }
    }

    // =====================================================================
    // Shared: services, processes, command lines
    // =====================================================================

    #[allow(clippy::too_many_arguments)]
    fn service_install(&self, rec: &Rec, e: Option<&Evtx>, name: &str, image: &str, account: &str, start: &str, rule: &'static str, out: &mut Out) {
        let mut f = if let Some((cat, title, sev, method)) = kb::service_verdict(name, image) {
            let mut f = self.mk(rec, e, cat, rule, format!("{}: {}", title, name), sev, Dir::In).mitre(&["T1543.003", "T1569.002"]);
            if method != "RAT" && cat != Cat::Rat && cat != Cat::Tunnel {
                f.method = method;
                f.add_mitre("T1021.002");
            } else {
                f.add_mitre("T1219");
                f.dir = Dir::Local;
            }
            f.reason(title);
            f
        } else {
            self.mk(rec, e, Cat::Service, rule, format!("Service installed: {}", name), SEV_LOW, Dir::Local).mitre(&["T1543.003"])
        };
        f.target = name.to_string();
        f.process = image.to_string();
        f.user = account.to_string();
        f.detail = if start.is_empty() { String::new() } else { format!("start type {}", start) };
        f.tag("service-install");
        out.findings.push(f);
        self.cmd_rules(rec, e, image, "", "", 0, out);
    }

    #[allow(clippy::too_many_arguments)]
    fn process(&self, rec: &Rec, e: Option<&Evtx>, image: &str, cmd: &str, parent: &str, parent_cmd: &str, user: &str, lid: u64, out: &mut Out) {
        let ib = base_lower(image);
        let pb = base_lower(parent);
        let host = e.map(|x| norm_host(&x.computer)).unwrap_or_default();
        // keep for session correlation (skip SYSTEM / LOCAL SERVICE / NETWORK SERVICE logon ids)
        if lid != 0 && lid != 0x3e7 && lid != 0x3e4 && lid != 0x3e5 {
            out.procs.push(ProcRec {
                host: host.clone(),
                host_from_file: host.is_empty(),
                logon_id: lid,
                ts: rec.ts,
                image: image.to_string(),
                cmdline: truncate(cmd, 4000),
                parent: parent.to_string(),
                user: user.to_string(),
                eid: e.map(|x| x.eid).unwrap_or(0),
                provider: e.map(|x| x.provider.clone()).unwrap_or_default(),
                ev: rec.evidence(),
            });
        }
        let shellish = SHELLS.contains(&ib.as_str());
        let mut pf: Option<(Cat, &str, u8, &[&str], &str)> = None;
        if pb == "wmiprvse.exe" && shellish {
            pf = Some((Cat::Wmi, "Process spawned by WMI provider host (wmiprvse.exe)", SEV_HIGH, &["T1047"], "WMI"));
        } else if pb == "wsmprovhost.exe" {
            pf = Some((Cat::WinRm, "Process spawned by WinRM plugin host (wsmprovhost.exe)", SEV_HIGH, &["T1021.006"], "WinRM"));
        } else if pb == "winrshost.exe" {
            pf = Some((Cat::WinRm, "Process spawned by WinRS host (winrshost.exe)", SEV_HIGH, &["T1021.006"], "WinRM"));
        } else if pb == "psexesvc.exe" || pb == "remcomsvc.exe" || pb == "csexecsvc.exe" || pb.starts_with("paexec") || pb == "winexesvc.exe" {
            pf = Some((Cat::PsExec, "Process spawned by PsExec-style service", SEV_HIGH, &["T1569.002", "T1021.002"], "PsExec"));
        } else if pb == "services.exe" && (ib == "cmd.exe" || ib == "powershell.exe" || ib == "pwsh.exe" || ib == "rundll32.exe" || ib == "mshta.exe") {
            pf = Some((Cat::Service, "Shell spawned directly by services.exe (service-based execution)", SEV_HIGH, &["T1569.002"], "Service (SCM)"));
        } else if pb == "mmc.exe" && shellish && (parent_cmd.is_empty() || icontains(parent_cmd, "-embedding")) {
            pf = Some((Cat::Dcom, "Shell spawned by mmc.exe (MMC20.Application DCOM)", if parent_cmd.is_empty() { SEV_MED } else { SEV_HIGH }, &["T1021.003"], "DCOM"));
        } else if (pb == "excel.exe" || pb == "outlook.exe" || pb == "winword.exe" || pb == "explorer.exe") && shellish && icontains(parent_cmd, "-embedding") {
            pf = Some((Cat::Dcom, "Shell spawned by a DCOM-activated application (-Embedding)", SEV_MED, &["T1021.003"], "DCOM"));
        }
        if let Some((cat, title, sev, mitre, method)) = pf {
            let mut f = self.mk(rec, e, cat, if e.map(|x| x.prov().contains("sysmon")).unwrap_or(false) { "SYSMON" } else { "SEC-4688" }, title, sev, Dir::In).mitre(mitre).method(method);
            f.process = image.to_string();
            f.cmdline = truncate(cmd, 4000);
            let (d, u) = split_user(user);
            f.user = u;
            f.domain = d;
            f.logon_id = lid;
            f.target = parent.to_string();
            f.tag("remote-exec-child");
            out.findings.push(f);
        }
        if let Some(t) = kb::tool_by_exe(&ib) {
            if !t.builtin || t.sev >= SEV_MED {
                self.tool_finding(rec, e, t, "process creation", image, out);
                if let Some(last) = out.findings.last_mut() {
                    last.cmdline = truncate(cmd, 4000);
                    let (d, u) = split_user(user);
                    last.user = u;
                    last.domain = d;
                    last.logon_id = lid;
                }
            }
        }
        let text = if cmd.is_empty() { image.to_string() } else { cmd.to_string() };
        self.cmd_rules(rec, e, &text, image, user, lid, out);
    }

    pub(crate) fn tool_finding(&self, rec: &Rec, e: Option<&Evtx>, t: &Tool, artifact: &str, path: &str, out: &mut Out) {
        let mut f = self.mk(rec, e, t.cat, "EXEC-ART", format!("{} — {} evidence", t.name, artifact), t.sev, t.dir).mitre(t.mitre);
        f.process = path.to_string();
        f.target = t.name.to_string();
        if t.dir == Dir::In && !t.method.is_empty() {
            f.method = t.method;
        }
        f.user = self.rec_user(rec);
        f.agg_key = format!("tool|{}|{}|{}|{}", t.exe, artifact, path.to_ascii_lowercase(), f.user.to_ascii_lowercase());
        f.tag("tool");
        if t.exe == "rdpclip.exe" || t.exe == "tstheme.exe" {
            f.tag("rdp-in");
        }
        out.findings.push(f);
    }

    pub(crate) fn cmd_rules(&self, rec: &Rec, e: Option<&Evtx>, text: &str, image: &str, user: &str, lid: u64, out: &mut Out) {
        if text.len() < 3 {
            return;
        }
        let hits = self.cmd_set.matches(text);
        if hits.matched_any() {
            for i in hits.iter() {
                let r = &self.cmd[i];
                let caps = match r.re.captures(text) {
                    Some(c) => c,
                    None => continue,
                };
                let mut f = self.mk(rec, e, r.cat, "CMD", r.title, r.sev, r.dir).mitre(r.mitre);
                f.rule = "CMD";
                f.tag(r.id);
                f.cmdline = truncate(text, 4000);
                f.process = image.to_string();
                if !user.is_empty() {
                    let (d, u) = split_user(user);
                    f.user = u;
                    f.domain = d;
                }
                f.logon_id = lid;
                if r.host_group > 0 {
                    if let Some(m) = caps.get(r.host_group) {
                        let hraw = m.as_str().trim_matches(|c| c == '"' || c == '\'');
                        let h = norm_host(hraw);
                        if !h.is_empty() && hraw != "*" {
                            if is_ip(&h) {
                                f.dst_ip = h;
                            } else {
                                f.dst_host = h;
                            }
                            f.method = r.method;
                            f.target = hraw.to_string();
                        } else if hraw == "*" {
                            f.target = "all computers in domain (\\\\*)".into();
                        }
                    }
                }
                if r.id == "CMD-NETUSE" {
                    if let Some(sh) = caps.get(2) {
                        let s = sh.as_str();
                        if s.ends_with('$') && !s.eq_ignore_ascii_case("ipc$") {
                            f.bump(SEV_HIGH);
                            f.reason(format!("administrative share {}", s));
                        }
                        f.target = format!("\\\\{}\\{}", caps.get(1).map(|m| m.as_str()).unwrap_or(""), s);
                    }
                }
                f.agg_key = format!("cmd|{}|{}|{}|{}", r.id, f.host, f.dst_host, truncate(&text.to_ascii_lowercase(), 300));
                out.findings.push(f);
            }
        }
        // SSH client command lines (argument parsing rather than regex)
        self.ssh_client_cmd(rec, e, text, user, out);
    }

    fn ssh_client_cmd(&self, rec: &Rec, e: Option<&Evtx>, text: &str, user: &str, out: &mut Out) {
        let low = text.to_ascii_lowercase();
        if !(low.contains("ssh") || low.contains("scp") || low.contains("sftp") || low.contains("plink") || low.contains("putty") || low.contains("pscp")) {
            return;
        }
        // tokenise (simple quotes handling)
        let toks: Vec<String> = shell_split(text);
        for (i, t) in toks.iter().enumerate() {
            let b = base_lower(t);
            let prog = b.trim_end_matches(".exe");
            if !["ssh", "scp", "sftp", "plink", "putty", "pscp", "psftp", "kitty"].contains(&prog) {
                continue;
            }
            let needs_arg = ["-p", "-i", "-l", "-L", "-R", "-D", "-o", "-F", "-J", "-b", "-c", "-e", "-m", "-O", "-S", "-W", "-w", "-P", "-pw", "-i", "-port", "-load", "-hostkey", "-sshlog", "-B", "-E", "-Q"];
            let mut j = i + 1;
            let mut target = String::new();
            let mut login = String::new();
            while j < toks.len() {
                let a = &toks[j];
                if a == "&&" || a == "|" || a == ";" {
                    break;
                }
                if a.starts_with('-') {
                    if a == "-l" && j + 1 < toks.len() {
                        login = toks[j + 1].clone();
                    }
                    if needs_arg.contains(&a.as_str()) {
                        j += 1;
                    }
                    j += 1;
                    continue;
                }
                // candidate
                let cand = a.as_str();
                let (u, h) = if let Some(p) = cand.rfind('@') { (&cand[..p], &cand[p + 1..]) } else { ("", cand) };
                let h = if prog == "scp" || prog == "pscp" { h.split(':').next().unwrap_or("") } else { h };
                if prog == "scp" || prog == "pscp" {
                    if !cand.contains(':') || cand.starts_with('/') || cand.len() > 1 && cand.as_bytes()[1] == b':' {
                        j += 1;
                        continue;
                    }
                }
                let h = h.trim_matches(|c| c == '"' || c == '\'');
                if !h.is_empty() && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == ':') && h.len() < 254 && !h.contains("..") {
                    target = h.to_string();
                    if !u.is_empty() {
                        login = u.to_string();
                    }
                }
                break;
            }
            if target.is_empty() || target.eq_ignore_ascii_case("localhost") || target == "127.0.0.1" {
                continue;
            }
            let transfer = prog == "scp" || prog == "pscp" || prog == "sftp" || prog == "psftp";
            let mut f = self.mk(rec, e, if transfer { Cat::Transfer } else { Cat::Ssh }, "CMD", if transfer { "File transfer over SSH (scp/sftp)" } else { "Outbound SSH command" }, SEV_MED, Dir::Out)
                .mitre(if transfer { &["T1570", "T1021.004"] } else { &["T1021.004"] })
                .method("SSH");
            f.tag("CMD-SSH");
            let h = norm_host(&target);
            if is_ip(&h) {
                f.dst_ip = h;
            } else {
                f.dst_host = h;
            }
            f.target = target.clone();
            f.user = if !login.is_empty() { login } else { split_user(user).1 };
            f.cmdline = truncate(text, 4000);
            if is_external_ip(&f.dst_ip) {
                f.bump(SEV_HIGH);
                f.reason("SSH to a public IP address");
            }
            f.agg_key = format!("ssh|{}|{}|{}", f.host, target, truncate(&low, 200));
            out.findings.push(f);
            break;
        }
    }

    // =====================================================================
    // Linux / SSH text logs
    // =====================================================================

    fn ssh_text(&self, rec: &Rec, e: Option<&Evtx>, text: &str, out: &mut Out) {
        for (re, kind) in &self.re_ssh {
            let Some(c) = re.captures(text) else { continue };
            let g = |i: usize| c.get(i).map(|m| m.as_str()).unwrap_or("").to_string();
            let (title, sev, user, ip, outcome, method, detail): (String, u8, String, String, Outcome, &str, String) = match kind {
                SshKind::Accept => (format!("SSH login accepted ({})", g(1)), SEV_MED, g(2), g(3), Outcome::Ok, "SSH", format!("port {}{}", g(4), g(5).trim_end())),
                SshKind::Fail => (format!("SSH authentication failed ({})", g(1)), SEV_LOW, g(2), g(3), Outcome::Fail, "SSH", if text.contains("invalid user") { "invalid user".into() } else { String::new() }),
                SshKind::Invalid => ("SSH login attempt for invalid user".into(), SEV_LOW, g(1), g(2), Outcome::Fail, "SSH", String::new()),
                SshKind::PreauthClose => ("SSH connection closed before authentication".into(), SEV_INFO, g(1), g(2), Outcome::Fail, "", String::new()),
                SshKind::Disconnect => ("SSH session disconnected".into(), SEV_INFO, g(1), g(2), Outcome::Na, "", String::new()),
                SshKind::RecvDisconnect => ("SSH disconnect received".into(), SEV_INFO, String::new(), g(1), Outcome::Na, "", String::new()),
                SshKind::PamFail => (format!("PAM authentication failure ({})", g(1)), SEV_LOW, g(3), g(2), Outcome::Fail, if g(1) == "sshd" { "SSH" } else { "" }, String::new()),
                SshKind::MaxAuth => ("SSH maximum authentication attempts exceeded".into(), SEV_MED, g(1), g(2), Outcome::Fail, "SSH", String::new()),
                SshKind::NoIdent => ("SSH connection without identification (scanner)".into(), SEV_INFO, String::new(), g(1), Outcome::Na, "", String::new()),
                SshKind::PlasoLogin => (format!("SSH login accepted ({})", g(4)), SEV_MED, g(1), g(2), Outcome::Ok, "SSH", String::new()),
                SshKind::PlasoFail => ("SSH authentication failed".into(), SEV_LOW, g(1), g(2), Outcome::Fail, "SSH", String::new()),
                SshKind::PlasoInvalid => ("SSH login attempt for invalid user".into(), SEV_LOW, g(1), g(2), Outcome::Fail, "SSH", String::new()),
                SshKind::PlasoOpen => ("SSH connection opened".into(), SEV_INFO, String::new(), g(1), Outcome::Na, "", String::new()),
            };
            let ipn = norm_ip(&ip);
            let mut f = self.mk(rec, e, Cat::Ssh, "SSH", title, sev, Dir::In).mitre(&["T1021.004"]).method(method);
            if outcome == Outcome::Fail {
                f.add_mitre("T1110");
            }
            if ipn.is_empty() {
                f.src_host = norm_host(&ip);
            } else {
                f.src_ip = ipn;
            }
            f.user = user;
            f.outcome = outcome;
            f.detail = detail;
            if *kind == SshKind::Accept && text.contains("publickey") {
                f.auth = "publickey".into();
            } else if matches!(kind, SshKind::Accept | SshKind::Fail) {
                f.auth = g(1);
            }
            self.external_bump(&mut f);
            if f.user == "root" && f.outcome == Outcome::Ok {
                f.reason("Direct root login over SSH");
                f.bump(SEV_MED);
            }
            out.findings.push(f);
            return;
        }
        // account management in auth logs
        if let Some(c) = self.re_linux_acct.captures(text) {
            let mut f = self.mk(rec, e, Cat::Account, "SSH", format!("Linux user account created: {}", &c[1]), SEV_MED, Dir::Local).mitre(&["T1136.001"]);
            f.user = c[1].to_string();
            f.tag("account-created");
            out.findings.push(f);
        } else if let Some(c) = self.re_linux_group.captures(text) {
            let user = c.get(1).or(c.get(3)).map(|m| m.as_str()).unwrap_or("").to_string();
            let group = c.get(2).or(c.get(4)).map(|m| m.as_str()).unwrap_or("").to_string();
            let priv_ = ["sudo", "wheel", "admin", "root", "adm", "docker"].contains(&group.as_str());
            let mut f = self.mk(rec, e, Cat::Account, "SSH", format!("Linux user added to group '{}'", group), if priv_ { SEV_HIGH } else { SEV_MED }, Dir::Local).mitre(&["T1098"]);
            f.user = user;
            f.target = group;
            out.findings.push(f);
        }
    }

    // =====================================================================
    // Non-event-log artefacts
    // =====================================================================

    fn artifact_rules(&self, rec: &Rec, out: &mut Out) {
        if self.native_rules(rec, out) {
            return;
        }
        let dt = rec.data_type.to_ascii_lowercase();
        // the native reader's record types are exact; timelines need the parser and source too
        let native = matches!(rec.raw_src, crate::input::RawSrc::Native(_));
        let pc = if native { String::new() } else { rec.parser.to_ascii_lowercase() };
        let sl = if native { String::new() } else { rec.source_long.to_ascii_lowercase() };
        let msg = rec.message.as_str();
        let any = |keys: &[&str]| keys.iter().any(|k| dt.contains(k) || pc.contains(k) || sl.contains(k));

        // registry values that record programs, not settings
        let ran = ["appcompatcache", "amcache", "bam", "userassist", "programscache", "featureusage", "recentapps", "pca_store", "lastvisited", "muicache"];
        if any(&["utmp", "wtmp", "btmp"]) {
            self.utmp(rec, out);
        } else if dt.starts_with("syslog") || dt.starts_with("systemd") || any(&["syslog", "systemd", "journal", "selinux", "auth.log"]) {
            if dt == "syslog:sudo:command" || msg.contains("COMMAND=") {
                let cmd = rec.attr("command_line").unwrap_or_else(|| msg.split("COMMAND=").nth(1).unwrap_or(msg).to_string());
                self.cmd_rules(rec, None, &cmd, "", &rec.attr("username").unwrap_or_default(), 0, out);
            } else {
                self.ssh_text(rec, None, msg, out);
            }
        } else if any(&["history", "bash", "zsh", "fish"]) {
            let cmd = rec.attr("command").unwrap_or_else(|| msg.trim_start_matches("Command executed: ").to_string());
            self.cmd_rules(rec, None, &cmd, "", &rec.username, 0, out);
        } else if any(&["teamviewer"]) {
            self.teamviewer(rec, out);
        } else if any(&["user_access_logging"]) {
            self.ual(rec, out);
        } else if any(&["firewall"]) {
            self.fw_log(rec, out);
        } else if any(&["powershell"]) {
            self.cmd_rules(rec, None, msg, "", &rec.username, 0, out);
        } else if (dt.starts_with("windows:registry") || pc.contains("winreg") || sl.contains("registry key")) && !any(&ran) {
            self.registry_text(rec, None, msg, out);
        } else if any(&["prefetch", "amcache", "appcompatcache", "shimcache", "bam", "userassist", "srum", "pca", "lnk", "olecf", "destinations", "jump", "shell_item", "windows:timeline", "windows_timeline", "mplog"]) || any(&ran) {
            self.exec_artifact(rec, out);
        } else if dt.starts_with("fs:") || any(&["filestat", "mft", "usnjrnl", "ntfs", "file stat", "file entry", "fs:stat", "$mft", "usn"]) {
            let path = if rec.display_name.is_empty() || matches!(rec.raw_src, crate::input::RawSrc::Native(_)) { msg.to_string() } else { format!("{} {}", rec.display_name, msg) };
            self.file_path_rules(rec, None, &path, out);
        }
    }

    fn utmp(&self, rec: &Rec, out: &mut Out) {
        let msg = &rec.message;
        let user = rec.attr("username").or_else(|| field_after(msg, "User: ")).unwrap_or_default();
        let status = rec.attr("login_type").or_else(|| field_after(msg, "Status: ")).unwrap_or_default();
        let ipaddr = rec.attr("ip_address").or_else(|| field_after(msg, "IP Address: ")).unwrap_or_default();
        let hostname = rec.attr("hostname").or_else(|| field_after(msg, "Hostname: ")).unwrap_or_default();
        let term = rec.attr("terminal").or_else(|| field_after(msg, "Terminal: ")).unwrap_or_default();
        let failed = icontains(&rec.display_name, "btmp");
        if !failed && !(status.contains("USER_PROCESS") || status == "7") {
            return;
        }
        let mut ip = norm_ip(&ipaddr);
        if ip.is_empty() || ip == "0.0.0.0" {
            ip = norm_ip(&hostname);
        }
        let remote_name = if ip.is_empty() { norm_host(&hostname) } else { String::new() };
        if ip.is_empty() && (remote_name.is_empty() || hostname.starts_with(':') || hostname.starts_with("tty")) {
            return;
        }
        let mut f = self.mk(rec, None, Cat::Ssh, "SSH", if failed { "Failed remote login (btmp)" } else { "Remote login session (utmp/wtmp)" }, if failed { SEV_LOW } else { SEV_MED }, Dir::In).mitre(&["T1021.004"]).method("SSH");
        f.user = user;
        f.src_ip = ip;
        f.src_host = remote_name;
        f.target = term;
        f.outcome = if failed { Outcome::Fail } else { Outcome::Ok };
        self.external_bump(&mut f);
        out.findings.push(f);
    }

    fn teamviewer(&self, rec: &Rec, out: &mut Out) {
        let dt = rec.data_type.to_ascii_lowercase();
        let msg = &rec.message;
        let incoming = dt.contains("incoming") || msg.contains("Source TeamViewer identifier") || icontains(&rec.display_name, "incoming");
        let outgoing = dt.contains("outgoing") || msg.contains("Destination TeamViewer identifier");
        if !incoming && !outgoing {
            return;
        }
        let mut f = self.mk(rec, None, Cat::Rat, "TV", if incoming { "TeamViewer incoming connection" } else { "TeamViewer outgoing connection" }, if incoming { SEV_MED } else { SEV_LOW }, if incoming { Dir::In } else { Dir::Out })
            .mitre(&["T1219"]);
        f.user = rec.attr("local_account").or_else(|| field_after(msg, "Local account: ")).unwrap_or_default();
        f.target = rec.attr("source_identifier").or_else(|| rec.attr("destination_identifier")).unwrap_or_default();
        f.detail = truncate(msg, 400);
        if incoming {
            let id = if f.target.is_empty() { field_after(msg, "identifier: ").unwrap_or_default() } else { f.target.clone() };
            if !id.is_empty() {
                f.src_host = format!("TV-{}", id.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>());
                f.method = "TeamViewer";
            }
        }
        out.findings.push(f);
    }

    fn ual(&self, rec: &Rec, out: &mut Out) {
        let msg = &rec.message;
        let user = rec.attr("authenticated_username").or_else(|| field_after(msg, "Account: ")).unwrap_or_default();
        let ip = norm_ip(&rec.attr("source_ip_address").or_else(|| field_after(msg, "Source IP address: ")).unwrap_or_default());
        let role = rec.attr("role_name").or_else(|| field_after(msg, "Service name: ")).unwrap_or_default();
        if ip.is_empty() || is_loopback(&ip) {
            return;
        }
        let rl = role.to_ascii_lowercase();
        let (cat, method) = if rl.contains("file") {
            (Cat::Smb, "SMB")
        } else if rl.contains("remote access") || rl.contains("vpn") {
            (Cat::Vpn, "VPN")
        } else if rl.contains("remote desktop") || rl.contains("terminal") {
            (Cat::Rdp, "RDP")
        } else {
            (Cat::Auth, "")
        };
        let mut f = self.mk(rec, None, cat, "UAL", format!("User Access Logging: {} accessed role '{}'", if user.is_empty() { "?" } else { &user }, role), SEV_INFO, Dir::In).method(method);
        let (d, u) = split_user(&user);
        f.user = u;
        f.domain = d;
        f.src_ip = ip;
        f.target = role;
        f.outcome = Outcome::Ok;
        self.external_bump(&mut f);
        out.findings.push(f);
    }

    fn fw_log(&self, rec: &Rec, out: &mut Out) {
        let msg = &rec.message;
        let Some(c) = self.re_fw.captures(msg) else { return };
        let action = c[1].to_ascii_uppercase();
        let path = c.get(3).map(|m| m.as_str().to_ascii_uppercase()).unwrap_or_default();
        let src = norm_ip(&c[4]);
        let dst = norm_ip(&c[6]);
        let dport: u32 = c[7].parse().unwrap_or(0);
        let Some((label, method)) = port_service(dport) else { return };
        if label == "SMB" || label == "RPC/DCOM/WMI" {
            return;
        }
        let inbound = path != "SEND";
        let mut f = self.mk(rec, None, Cat::Network, "FW-LOG", format!("Firewall log: {} {} {} port {}", action, if inbound { "inbound" } else { "outbound" }, label, dport), SEV_INFO, if inbound { Dir::In } else { Dir::Out });
        if inbound {
            f.src_ip = src;
            if action == "ALLOW" {
                f.method = method;
            }
        } else {
            f.dst_ip = dst;
            if action == "ALLOW" {
                f.method = method;
            }
        }
        f.outcome = if action == "ALLOW" { Outcome::Na } else { Outcome::Fail };
        self.external_bump(&mut f);
        out.findings.push(f);
    }

    fn registry_text(&self, rec: &Rec, e: Option<&Evtx>, text: &str, out: &mut Out) {
        let low = text.to_ascii_lowercase();
        let key = if text.starts_with('[') { text[1..].split(']').next().unwrap_or("").to_string() } else { String::new() };
        let kl = key.to_ascii_lowercase();
        if kl.contains("\\tcpip\\parameters\\interfaces\\") || (key.is_empty() && low.contains("tcpip\\parameters\\interfaces")) {
            for (kind, ip) in interface_ips(text) {
                out.netcfg.push(NetCfg { host: norm_host(&rec.hostname), file: rec.file, ip, kind, ts: rec.ts });
            }
        }
        if kl.ends_with("\\control\\timezoneinformation") || (key.is_empty() && low.contains("control\\timezoneinformation")) {
            if let Some((name, bias)) = tz_info(text) {
                out.tzcfg.push(TzCfg { host: norm_host(&rec.hostname), file: rec.file, name, bias, source: "registry" });
            }
        }
        if self.registry_extra(rec, e, &key, text, out) {
            return;
        }
        let user_from_key = || -> String {
            // HKEY_CURRENT_USER is ambiguous; use NTUSER path from display_name when available
            let d = rec.display_name.to_ascii_lowercase();
            if let Some(p) = d.find("/users/").or_else(|| d.find("\\users\\")) {
                let r = &rec.display_name[p + 7..];
                return r.split(|c| c == '/' || c == '\\').next().unwrap_or("").to_string();
            }
            String::new()
        };

        // 1. RDP client history
        if let Some(p) = low.find("terminal server client\\servers\\") {
            let rest = &text[p + 31..];
            let srv = rest.split(|c| c == '\\' || c == ']').next().unwrap_or("").trim().to_string();
            if !srv.is_empty() {
                let mut f = self.mk(rec, e, Cat::Rdp, "REG", "RDP client history: server in Terminal Server Client\\Servers", SEV_LOW, Dir::Out).mitre(&["T1021.001"]).method("RDP");
                let h = norm_host(&srv);
                if is_ip(&h) {
                    f.dst_ip = h;
                } else {
                    f.dst_host = h;
                }
                f.target = srv.clone();
                f.user = user_from_key();
                if let Some(u) = field_after_ci(text, "usernamehint: ").or_else(|| field_after_ci(text, "username hint: ")) {
                    f.detail = format!("UsernameHint: {}", u.trim_start_matches("[REG_SZ]").trim());
                }
                f.agg_key = format!("tsc|{}|{}|{}", f.host, f.user, srv.to_ascii_lowercase());
                out.findings.push(f);
            }
            return;
        }
        if kl.ends_with("terminal server client\\default") || low.contains("terminal server client\\default]") {
            for c in self.re_mru.captures_iter(text) {
                let srv = c[1].to_string();
                let mut f = self.mk(rec, e, Cat::Rdp, "REG", "RDP client MRU entry (Terminal Server Client\\Default)", SEV_LOW, Dir::Out).mitre(&["T1021.001"]).method("RDP");
                let h = norm_host(srv.split(':').next().unwrap_or(&srv));
                if is_ip(&h) {
                    f.dst_ip = h;
                } else {
                    f.dst_host = h;
                }
                f.target = srv.clone();
                f.user = user_from_key();
                // the key's time belongs to its newest entry, MRU0
                if !c[0].contains("MRU0") {
                    f.tag("untimed");
                }
                f.agg_key = format!("tscmru|{}|{}|{}", f.host, f.user, srv.to_ascii_lowercase());
                out.findings.push(f);
            }
            return;
        }
        // 2. Sysinternals EULA
        if let Some(p) = low.find("software\\sysinternals\\") {
            let tool = low[p + 22..].split(|c| c == '\\' || c == ']').next().unwrap_or("").to_string();
            let (cat, sev, title, mitre): (Cat, u8, String, &[&str]) = match tool.as_str() {
                "psexec" | "psexec64" => (Cat::PsExec, SEV_MED, "PsExec EULA accepted (PsExec executed by this user)".into(), &["T1569.002", "T1021.002"]),
                "procdump" | "procdump64" => (Cat::CredAccess, SEV_MED, "ProcDump EULA accepted".into(), &["T1003.001"]),
                "sdelete" | "sdelete64" => (Cat::Evasion, SEV_MED, "SDelete EULA accepted (secure deletion tool)".into(), &["T1070.004"]),
                "psloggedon" | "psinfo" | "psservice" | "pslist" | "psfile" | "psgetsid" | "adexplorer" | "adinsight" => (Cat::Discovery, SEV_LOW, format!("Sysinternals {} EULA accepted", tool), &["T1018"]),
                "pskill" | "pspasswd" | "psshutdown" | "pssuspend" => (Cat::Exec, SEV_LOW, format!("Sysinternals {} EULA accepted", tool), &["T1569.002"]),
                _ => return,
            };
            let mut f = self.mk(rec, e, cat, "REG", title, sev, if cat == Cat::PsExec { Dir::Out } else { Dir::Local }).mitre(mitre);
            f.user = user_from_key();
            f.target = tool.clone();
            f.agg_key = format!("sysint|{}|{}|{}", f.host, tool, f.user);
            out.findings.push(f);
            return;
        }
        // 3. Services
        if let Some(p) = low.find("\\services\\") {
            let name = text[p + 10..].split(|c| c == '\\' || c == ']').next().unwrap_or("").to_string();
            if low.contains("controlset") || low.contains("currentcontrolset") {
                let image = self.re_imagepath.captures(text).map(|c| c[1].trim().trim_end_matches(']').to_string()).unwrap_or_default();
                // RemoteRegistry start type
                if name.eq_ignore_ascii_case("remoteregistry") {
                    if let Some(v) = self.dword(text, "start") {
                        if v == 2 {
                            out.findings.push(self.mk(rec, e, Cat::RemoteRegistry, "REG", "Remote Registry service set to automatic start", SEV_MED, Dir::Local).mitre(&["T1112"]));
                        }
                    }
                    return;
                }
                if let Some((cat, title, sev, method)) = kb::service_verdict(&name, &image) {
                    let mut f = self.mk(rec, e, cat, "REG", format!("{} (registry Services key): {}", title, name), sev, if method == "RAT" || cat == Cat::Rat { Dir::Local } else { Dir::In }).mitre(&["T1543.003"]);
                    if cat != Cat::Rat && method != "RAT" {
                        f.method = method;
                    }
                    f.target = name.clone();
                    f.process = image.clone();
                    f.agg_key = format!("svc|{}|{}", f.host, name.to_ascii_lowercase());
                    out.findings.push(f);
                }
                return;
            }
        }
        // 4. Network shares used (MountPoints2, network drives, Map Network Drive MRU)
        let mut shares: Vec<(String, String)> = Vec::new();
        if low.contains("mountpoints2") {
            for c in self.re_mount.captures_iter(text) {
                shares.push((c[1].to_string(), c[2].to_string()));
            }
        }
        if low.contains("remote_server:") || low.contains("remoteserver:") || low.contains("map network drive") || low.contains("\\network\\") || low.contains("remotepath") || low.contains("runmru") || low.contains("typedpaths") || low.contains("bagmru") || low.contains("mrulist") {
            // the Run dialog's history ends each entry with "\1"
            let clean;
            let t = if low.contains("runmru") {
                clean = text.replace("\\1 ", " ");
                clean.trim_end_matches("\\1")
            } else {
                text
            };
            for c in self.re_unc.captures_iter(t) {
                // "a: [REG_SZ] \\srv\share b: [REG_SZ] ...": the next value's name is not part of it
                let mut sh = c[2].trim();
                if t[c.get(0).unwrap().end()..].starts_with(": [REG_") {
                    sh = sh.rsplit_once(' ').map(|x| x.0.trim()).unwrap_or("");
                }
                if !sh.is_empty() {
                    shares.push((c[1].to_string(), sh.to_string()));
                }
            }
            if shares.is_empty() {
                if let (Some(s), Some(sh)) = (field_after_ci(text, "remote_server: ").or_else(|| field_after_ci(text, "remoteserver: ")), field_after_ci(text, "share_name: ").or_else(|| field_after_ci(text, "sharename: "))) {
                    shares.push((s, sh));
                }
            }
        }
        if !shares.is_empty() {
            for (srv, sh) in shares {
                let h = norm_host(&srv);
                if h.eq_ignore_ascii_case("tsclient") {
                    self.share(rec, e, &srv, &sh, "opened or mapped by this user", "REG", out);
                    continue;
                }
                if h.is_empty() {
                    continue;
                }
                let admin = sh.ends_with('$') && !sh.eq_ignore_ascii_case("ipc$");
                let mut f = self.mk(rec, e, Cat::Smb, "REG", format!("Remote share used by this user: \\\\{}\\{}", srv, sh), if admin { SEV_MED } else { SEV_LOW }, Dir::Out).mitre(&["T1021.002"]).method("SMB");
                if is_ip(&h) {
                    f.dst_ip = h;
                } else {
                    f.dst_host = h;
                }
                f.target = format!("\\\\{}\\{}", srv, sh);
                f.user = user_from_key();
                f.agg_key = format!("share|{}|{}|{}", f.host, srv.to_ascii_lowercase(), sh.to_ascii_lowercase());
                out.findings.push(f);
            }
            if low.contains("runmru") || low.contains("typedpaths") {
                self.cmd_rules(rec, e, text, "", "", 0, out);
            }
            return;
        }
        if low.contains("runmru") || low.contains("typedpaths") || low.contains("wordwheelquery") {
            self.cmd_rules(rec, e, text, "", "", 0, out);
            return;
        }
        // 5. PuTTY / WinSCP
        if low.contains("simontatham\\putty\\sshhostkeys") {
            for c in self.re_putty.captures_iter(text) {
                let srv = c[2].to_string();
                let mut f = self.mk(rec, e, Cat::Ssh, "REG", "PuTTY cached SSH host key (outbound SSH)", SEV_LOW, Dir::Out).mitre(&["T1021.004"]).method("SSH");
                let h = norm_host(&srv);
                if is_ip(&h) {
                    f.dst_ip = h;
                } else {
                    f.dst_host = h;
                }
                f.target = format!("{}:{}", srv, &c[1]);
                f.user = user_from_key();
                f.agg_key = format!("putty|{}|{}", f.host, srv.to_ascii_lowercase());
                out.findings.push(f);
            }
            return;
        }
        if low.contains("simontatham\\putty\\sessions") || low.contains("martin prikryl\\winscp 2\\sessions") {
            if let Some(c) = self.re_kv_host.captures(text) {
                let srv = c[1].to_string();
                let winscp = low.contains("winscp");
                let mut f = self.mk(rec, e, if winscp { Cat::Transfer } else { Cat::Ssh }, "REG", if winscp { "WinSCP saved session (outbound SFTP/SCP)" } else { "PuTTY saved session (outbound SSH)" }, SEV_LOW, Dir::Out).mitre(&["T1021.004"]).method("SSH");
                let h = norm_host(srv.rsplit('@').next().unwrap_or(&srv));
                if is_ip(&h) {
                    f.dst_ip = h;
                } else {
                    f.dst_host = h;
                }
                f.target = srv.clone();
                f.user = user_from_key();
                f.tag("saved");
                f.reason("A saved session shows that this user set up the connection, not that it was made");
                f.agg_key = format!("puttysess|{}|{}|{}", f.host, f.user, srv.to_ascii_lowercase());
                out.findings.push(f);
            }
            return;
        }
        // 6. RDP / security configuration values
        let mut did = false;
        if low.contains("terminal server") || low.contains("winstations") || low.contains("\\lsa") || low.contains("wdigest") || low.contains("policies\\system") {
            for c in self.re_regdword.captures_iter(text) {
                let name = c[1].to_ascii_lowercase();
                let v: u64 = c[2].parse().unwrap_or(0);
                let (cat, title, sev, mitre): (Cat, String, u8, &[&str]) = match name.as_str() {
                    "fdenytsconnections" if v == 0 && low.contains("terminal server") => (Cat::Rdp, "RDP enabled (fDenyTSConnections = 0)".into(), SEV_LOW, &["T1021.001", "T1112"]),
                    "portnumber" if low.contains("rdp-tcp") && v != 3389 && v != 0 => (Cat::Rdp, format!("RDP listening port changed to {}", v), SEV_MED, &["T1021.001", "T1112"]),
                    "userauthentication" if low.contains("rdp-tcp") && v == 0 => (Cat::Rdp, "Network Level Authentication disabled for RDP".into(), SEV_MED, &["T1021.001", "T1112"]),
                    "securitylayer" if low.contains("rdp-tcp") && v == 0 => (Cat::Rdp, "RDP security layer set to native RDP (no TLS)".into(), SEV_LOW, &["T1112"]),
                    "disablerestrictedadmin" if v == 0 => (Cat::CredAccess, "RDP Restricted Admin enabled (DisableRestrictedAdmin = 0)".into(), SEV_HIGH, &["T1550.002", "T1112"]),
                    "localaccounttokenfilterpolicy" if v == 1 => (Cat::Evasion, "Remote UAC disabled (LocalAccountTokenFilterPolicy = 1)".into(), SEV_HIGH, &["T1548.002", "T1112"]),
                    "uselogoncredential" if v == 1 && low.contains("wdigest") => (Cat::CredAccess, "WDigest cleartext credential caching enabled".into(), SEV_HIGH, &["T1003.001", "T1112"]),
                    "fallowtogethelp" if v == 1 => (Cat::Rat, "Remote Assistance enabled".into(), SEV_LOW, &["T1219"]),
                    _ => continue,
                };
                let mut f = self.mk(rec, e, cat, "REG", title, sev, Dir::Local).mitre(mitre);
                f.target = key.clone();
                f.agg_key = format!("regval|{}|{}|{}", f.host, name, v);
                out.findings.push(f);
                did = true;
            }
        }
        if did {
            return;
        }
        // 7. Run keys with remote access / tunnelling tools
        if low.contains("currentversion\\run") {
            let found: Vec<&'static Tool> = self.tools_in(text).into_iter().filter(|t| t.cat == Cat::Rat || t.cat == Cat::Tunnel || t.cat == Cat::CredAccess).collect();
            for t in found {
                let mut f = self.mk(rec, e, t.cat, "REG", format!("{} configured to start automatically (Run key)", t.name), t.sev.max(SEV_MED), Dir::Local).mitre(t.mitre);
                f.target = key.clone();
                f.agg_key = format!("run|{}|{}", f.host, t.exe);
                out.findings.push(f);
            }
            return;
        }
        // 8. VPN network profiles
        if (rec.data_type.contains("registry:network") || low.contains("networklist\\profiles")) && (low.contains("vpn") || low.contains("nametype: [reg_dword_le] 23") || low.contains("nametype: 23")) {
            let mut f = self.mk(rec, e, Cat::Vpn, "VPN", "VPN network profile on host", SEV_INFO, Dir::Out).mitre(&["T1133"]);
            f.detail = truncate(text, 300);
            f.agg_key = format!("vpnprof|{}|{}", f.host, truncate(&low, 120));
            out.findings.push(f);
            return;
        }
        // 9. SAM account creation
        if rec.data_type.contains("sam_users") && (icontains(&rec.ts_desc, "creat")) {
            let u = rec.attr("username").or_else(|| field_after(text, "Username: ")).unwrap_or_default();
            let mut f = self.mk(rec, e, Cat::Account, "REG", format!("Local account created (SAM): {}", u), SEV_LOW, Dir::Local).mitre(&["T1136.001"]);
            f.user = u;
            out.findings.push(f);
        }
    }

    fn dword(&self, text: &str, name: &str) -> Option<u64> {
        for c in self.re_regdword.captures_iter(text) {
            if c[1].eq_ignore_ascii_case(name) {
                return c[2].parse().ok();
            }
        }
        None
    }

    pub(crate) fn tools_in(&self, text: &str) -> Vec<&'static Tool> {
        let mut v: Vec<&'static Tool> = Vec::new();
        let b = text.as_bytes();
        for m in self.ac_tools.find_iter(text) {
            let ok_before = m.start() == 0 || !(b[m.start() - 1].is_ascii_alphanumeric() || b[m.start() - 1] == b'_' || b[m.start() - 1] == b'-');
            let ok_after = m.end() >= b.len() || !(b[m.end()].is_ascii_alphanumeric() || b[m.end()] == b'_');
            if ok_before && ok_after {
                let t = &kb::TOOLS[m.pattern().as_usize()];
                if !v.iter().any(|x| std::ptr::eq(*x, t)) {
                    v.push(t);
                }
            }
        }
        v
    }

    fn exec_artifact(&self, rec: &Rec, out: &mut Out) {
        let dt = rec.data_type.to_ascii_lowercase();
        let native = matches!(rec.raw_src, crate::input::RawSrc::Native(_));
        let pc = if native { String::new() } else { rec.parser.to_ascii_lowercase() };
        let sl = if native { String::new() } else { rec.source_long.to_ascii_lowercase() };
        let k = |s: &str| dt.contains(s) || pc.contains(s) || sl.contains(s);
        let (artifact, proves_exec) = if k("prefetch") {
            ("Prefetch", true)
        } else if k("amcache") {
            ("Amcache", false)
        } else if k("appcompatcache") || k("shimcache") {
            ("ShimCache", false)
        } else if k("bam") {
            ("BAM", true)
        } else if k("userassist") {
            ("UserAssist", true)
        } else if k("srum") {
            ("SRUM", true)
        } else if k("featureusage") {
            ("Taskbar usage", true)
        } else if k("recentapps") {
            ("RecentApps", true)
        } else if k("pca_store") {
            ("Compatibility Assistant", true)
        } else if k("lastvisited") {
            ("File dialog history", true)
        } else if k("muicache") {
            ("MuiCache", true)
        } else if k("timeline") {
            ("Windows Timeline", true)
        } else if k("mplog") {
            ("Defender log (MPLog)", false)
        } else if k("pca") {
            ("PCA", true)
        } else if k("destinations") || k("olecf") || k("jump") {
            ("Jump list", true)
        } else if k("lnk") || k("shell_item") {
            ("LNK", true)
        } else {
            ("execution artefact", false)
        };
        let text = &rec.message;
        // Only the shortcuts Windows makes in the Recent folder show that something was opened;
        // those in the Start menu, on the desktop and in Quick Launch come with the program.
        let place = rec.display_name.to_ascii_lowercase().replace('/', "\\");
        let menu = artifact == "LNK" && ["\\start menu\\", "\\desktop\\", "\\quick launch\\", "\\winx\\", "\\sendto\\"].iter().any(|x| place.contains(x));
        let proves_exec = proves_exec && !menu;
        // the Remote Desktop client's own list of destinations
        let server = self.re_mstsc.captures(text).map(|c| c[1].to_string()).or_else(|| rec.attr("arguments").and_then(|a| self.re_mstsc.captures(&a).map(|c| c[1].to_string())));
        if let (Some(s), true) = (server, matches!(artifact, "Jump list" | "LNK")) {
            let mut f = self.mk(rec, None, Cat::Rdp, "RDP-OUT-ART", format!("RDP connection to {} ({} of the Remote Desktop client)", s, artifact), SEV_MED, Dir::Out).mitre(&["T1021.001"]).method("RDP");
            crate::rules_art::set_dst(&mut f, &s);
            f.target = s.clone();
            f.user = self.rec_user(rec);
            f.agg_key = format!("rdpjump|{}|{}", f.user, s.to_ascii_lowercase());
            out.findings.push(f);
            return;
        }
        // programs and files a program loaded from another computer
        for p in rec.attr("remote_files").unwrap_or_default().split('|').take(8) {
            if let Some(c) = self.re_unc.captures(p) {
                self.share(rec, None, &c[1], c[2].trim(), "program loaded files from it (Prefetch)", "EXEC-ART", out);
            }
        }
        for t in self.tools_in(text) {
            if t.builtin && !proves_exec {
                continue;
            }
            let path = extract_path_for(text, t.exe).unwrap_or_else(|| t.exe.to_string());
            self.tool_finding(rec, None, t, artifact, &path, out);
            if let Some(last) = out.findings.last_mut() {
                // these times are the program file's own, often years older than its arrival
                if artifact == "ShimCache" || rec.ts_desc.contains("Link Time") {
                    last.tag("file-time");
                }
                if menu {
                    last.reason("A shortcut in the Start menu or on the desktop shows that the program is installed; it does not prove execution");
                } else if !proves_exec {
                    last.reason(format!("{} records presence/registration; it does not prove execution", artifact));
                }
            }
        }
        if artifact == "LNK" || artifact == "Jump list" {
            for c in self.re_unc.captures_iter(text) {
                let srv = c[1].to_string();
                let sh = c[2].trim().to_string();
                let h = norm_host(&srv);
                if h.eq_ignore_ascii_case("tsclient") {
                    self.share(rec, None, &srv, &sh, if artifact == "LNK" { "file opened (shortcut)" } else { "file opened (jump list)" }, "EXEC-ART", out);
                    continue;
                }
                if h.is_empty() {
                    continue;
                }
                let admin = sh.ends_with('$') && !sh.eq_ignore_ascii_case("ipc$");
                let mut f = self.mk(rec, None, Cat::Smb, "EXEC-ART", format!("File opened from remote share ({}): \\\\{}\\{}", artifact, srv, sh), if admin { SEV_MED } else { SEV_LOW }, Dir::Out).mitre(&["T1021.002"]).method("SMB");
                if is_ip(&h) {
                    f.dst_ip = h;
                } else {
                    f.dst_host = h;
                }
                f.target = format!("\\\\{}\\{}", srv, sh);
                f.user = self.rec_user(rec);
                f.agg_key = format!("lnkshare|{}|{}|{}|{}", f.host, f.user.to_ascii_lowercase(), srv.to_ascii_lowercase(), sh.to_ascii_lowercase());
                out.findings.push(f);
            }
        }
    }

    fn file_path_rules(&self, rec: &Rec, e: Option<&Evtx>, text: &str, out: &mut Out) {
        let low = text.to_ascii_lowercase().replace('/', "\\");
        // the file's own name when the record has one: a path can contain spaces
        let pathkey = if e.is_none() && !rec.display_name.is_empty() { rec.display_name.to_ascii_lowercase().replace('/', "\\") } else { low.split_whitespace().next().unwrap_or(&low).to_string() };
        let first = out.findings.len();
        self.file_rules(rec, e, text, &low, &pathkey, out);
        for f in &mut out.findings[first..] {
            if rec.ts_desc.starts_with("File name entry") {
                f.reason(format!("The file's own creation time says {}: older times come from installers and archives, or were set back to hide the file (timestomping)", rec.attr("created").unwrap_or_default()));
            }
            if rec.attr("deleted").is_some() {
                f.reason("The file was deleted; its MFT record still describes it");
            }
        }
    }

    fn file_rules(&self, rec: &Rec, e: Option<&Evtx>, text: &str, low: &str, pathkey: &str, out: &mut Out) {
        let pathkey = pathkey.to_string();
        let mut push = |me: &Self, cat: Cat, title: &str, sev: u8, dir: Dir, mitre: &[&'static str], key: String, method: &'static str| {
            let mut f = me.mk(rec, e, cat, "FILE", title, sev, dir).mitre(mitre).method(method);
            f.target = truncate(text, 400);
            f.agg_key = format!("file|{}|{}", title, key);
            out.findings.push(f);
        };
        if low.contains("psexesvc") || low.contains("remcomsvc") || low.contains("csexecsvc") || (low.contains("\\windows\\paexec") && low.contains(".exe")) {
            push(self, Cat::PsExec, "PsExec service binary on disk", SEV_HIGH, Dir::In, &["T1569.002", "T1021.002"], pathkey.clone(), "PsExec");
            return;
        }
        if low.contains("\\terminal server client\\cache\\") {
            let user = low.split("\\users\\").nth(1).map(|s| s.split('\\').next().unwrap_or("").to_string()).unwrap_or_default();
            push(self, Cat::Rdp, "RDP bitmap cache present (this user ran outbound RDP)", SEV_LOW, Dir::Out, &["T1021.001"], format!("bcache|{}", user), "");
            return;
        }
        if pathkey.ends_with(".rdp") {
            push(self, Cat::Rdp, "RDP connection file (.rdp)", SEV_LOW, Dir::Out, &["T1021.001"], pathkey.clone(), "");
            return;
        }
        if low.contains("\\.ssh\\known_hosts") {
            push(self, Cat::Ssh, "SSH known_hosts file (outbound SSH by this user)", SEV_LOW, Dir::Out, &["T1021.004"], pathkey.clone(), "");
            return;
        }
        if low.contains("\\.ssh\\authorized_keys") || low.contains("\\administrators_authorized_keys") {
            push(self, Cat::Ssh, "SSH authorized_keys file changed (key-based access / persistence)", SEV_MED, Dir::In, &["T1098.004"], pathkey.clone(), "");
            return;
        }
        if low.contains("\\anydesk\\") && (low.contains("ad.trace") || low.contains("ad_svc.trace") || low.contains("connection_trace.txt")) {
            push(self, Cat::Rat, "AnyDesk trace / connection log present", SEV_MED, Dir::Local, &["T1219"], pathkey.clone(), "");
            return;
        }
        if low.contains("teamviewer") && (low.contains("connections_incoming.txt") || low.contains("connections.txt")) {
            push(self, Cat::Rat, "TeamViewer connection log present", SEV_MED, Dir::Local, &["T1219"], pathkey.clone(), "");
            return;
        }
        if low.contains("\\screenconnect client (") || low.contains("\\connectwisecontrol\\") {
            push(self, Cat::Rat, "ScreenConnect client files present", SEV_MED, Dir::Local, &["T1219"], "screenconnect".into(), "");
            return;
        }
        if low.contains("lsass") && low.contains(".dmp") {
            push(self, Cat::CredAccess, "LSASS memory dump file", SEV_CRIT, Dir::Local, &["T1003.001"], pathkey.clone(), "");
            return;
        }
        if low.contains("ntds.dit") && !low.contains("\\windows\\ntds\\") {
            push(self, Cat::CredAccess, "NTDS.dit copy outside the NTDS directory", SEV_HIGH, Dir::Local, &["T1003.003"], pathkey.clone(), "");
            return;
        }
        for t in self.tools_in(text) {
            if t.builtin {
                continue;
            }
            let mut mitre: Vec<&'static str> = t.mitre.to_vec();
            mitre.push("T1105");
            let title = format!("{} binary on disk", t.name);
            let mut f = self.mk(rec, e, t.cat, "FILE", title.clone(), t.sev.max(SEV_LOW), Dir::Local);
            for m in mitre {
                f.add_mitre(m);
            }
            f.target = truncate(text, 400);
            f.process = extract_path_for(text, t.exe).unwrap_or_default();
            f.agg_key = format!("file|{}|{}", title, pathkey);
            f.tag("tool");
            out.findings.push(f);
        }
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// NTSTATUS / Kerberos status of zero (success), however it is rendered:
/// "0x0" by Windows and the native reader, "0x00000000" by plaso, "0" in text.
pub(crate) fn zero_status(s: &str) -> bool {
    let t = s.trim();
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => !h.is_empty() && h.bytes().all(|c| c == b'0'),
        None => t == "0",
    }
}

/// Description of a status code, or the code itself in its canonical spelling.
fn code_label(desc: &str, code: &str) -> String {
    if desc.is_empty() {
        kb::canon_hex(code)
    } else {
        desc.to_string()
    }
}

fn nz<'a>(a: &'a str, b: &'a str) -> &'a str {
    if a.is_empty() {
        b
    } else {
        a
    }
}

fn xml_tag(xml: &str, tag: &str) -> String {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    if let Some(p) = xml.find(&open) {
        let r = &xml[p + open.len()..];
        if let Some(e) = r.find(&close) {
            return r[..e].replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").trim().to_string();
        }
    }
    String::new()
}

pub(crate) fn suspicious_action(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    [
        "cmd.exe", "cmd /c", "powershell", "pwsh", "rundll32", "mshta", "regsvr32", "wscript", "cscript", "certutil", "bitsadmin", "\\temp\\", "\\appdata\\", "\\users\\public\\", "\\programdata\\",
        "\\perflogs\\", "-enc", "frombase64", "http://", "https://", "\\\\",
    ]
    .iter()
    .any(|k| l.contains(k))
}

/// Value after a label up to the next "Label: " style token or end.
fn field_after(text: &str, label: &str) -> Option<String> {
    let p = text.find(label)?;
    let r = &text[p + label.len()..];
    let mut end = r.len();
    // stop at two spaces, newline, or a following "Word: " label
    for (i, ch) in r.char_indices() {
        if ch == '\n' || ch == '\r' || ch == '\t' {
            end = i;
            break;
        }
        if ch == ' ' {
            let rest = &r[i + 1..];
            let word: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ' ').collect();
            if let Some(colon) = rest.find(": ") {
                if colon <= word.len().min(40) && colon > 0 && rest[..colon].chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ' ') && rest.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
                    end = i;
                    break;
                }
            }
        }
    }
    let v = r[..end].trim().trim_end_matches(';').trim();
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

fn field_after_ci(text: &str, label_lower: &str) -> Option<String> {
    let low = text.to_ascii_lowercase();
    let p = low.find(label_lower)?;
    field_after(&text[p..], &text[p..p + label_lower.len()])
}

fn extract_path_for(text: &str, exe: &str) -> Option<String> {
    let low = text.to_ascii_lowercase();
    let p = low.find(exe)?;
    let end = p + exe.len();
    // walk back to the start of the path
    let b = text.as_bytes();
    let mut s = p;
    // a path with spaces: back to the nearest drive, device or variable, unless another
    // program or a quote lies between
    let mut head = low[..p].rfind(":\\").map(|q| {
        // "C:\..." keeps its letter, "NTFS:\..." is a volume and not part of the path
        let letter = q > 0 && b[q - 1].is_ascii_alphabetic() && (q == 1 || !b[q - 2].is_ascii_alphanumeric());
        if letter { q - 1 } else { q + 1 }
    });
    if head.is_none() && low.starts_with('\\') {
        head = Some(0);
    }
    for m in ["\\device\\", "\\??\\", "%", "\\\\"] {
        let q = low[..p].rfind(m).map(|q| if m == "%" { low[..q].rfind('%').unwrap_or(q) } else { q });
        head = head.max(q);
    }
    if let Some(h) = head {
        let t = &low[h..p];
        if t.ends_with('\\') && !t.contains(['"', '|', '\t', '<', '>', '[', ']']) && ![".exe", ".dll", ".lnk", ": "].iter().any(|x| t.contains(x)) && text.is_char_boundary(h) {
            return Some(text[h..end].to_string());
        }
    }
    while s > 0 {
        let c = b[s - 1];
        if c == b' ' || c == b'[' || c == b'"' || c == b'\'' || c == b'(' || c == b'=' || c == b',' || c == b';' || c == b'|' {
            // allow spaces inside Windows paths like "C:\Program Files\..."
            if c == b' ' && s >= 2 && (text[..s - 1].ends_with("Program") || text[..s - 1].ends_with("Files") || text[..s - 1].ends_with("(x86)")) {
                s -= 1;
                continue;
            }
            break;
        }
        s -= 1;
    }
    Some(text[s..end].to_string())
}

fn shell_split(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q: Option<char> = None;
    for c in s.chars() {
        match q {
            Some(qc) if c == qc => q = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => q = Some(c),
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(c),
        }
        if out.len() > 400 {
            break;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `... (DOMAIN\\user clientIP: 10.0.0.5)` in a WinRM 91 resourceUri -> (account, client IP)
pub(crate) fn winrm_client(uri: &str) -> Option<(String, String)> {
    let p = uri.rfind("clientIP:")?;
    let ip = uri[p + 9..].trim_start().split(|c: char| c == ')' || c.is_whitespace()).next().unwrap_or("").trim().to_string();
    let open = uri[..p].rfind('(')?;
    let who = uri[open + 1..p].trim().replace("\\\\", "\\");
    if ip.is_empty() {
        return None;
    }
    Some((who, ip.trim_start_matches("::ffff:").to_string()))
}

/// One value of a registry key text: `Name: [REG_SZ] value` (CSV/l2tcsv message) or
/// `["Name", "REG_SZ", "value"]` (json_line / .plaso values). Whole names only.
pub(crate) fn reg_value(text: &str, name: &str) -> Option<String> {
    let mut from = 0;
    while let Some(p) = text[from..].find(name) {
        let at = from + p;
        from = at + name.len();
        if at > 0 && text.as_bytes()[at - 1].is_ascii_alphanumeric() {
            continue;
        }
        let rest = &text[from..];
        if rest.as_bytes().first().map(|c| c.is_ascii_alphanumeric()).unwrap_or(true) {
            continue;
        }
        let sep = |c: char| c == ':' || c == '"' || c == ',' || c == ' ' || c == '\'';
        let mut rest = rest.trim_start_matches(sep);
        if let Some(r) = rest.strip_prefix("[REG_") {
            rest = &r[r.find(']').map(|i| i + 1).unwrap_or(0)..];
        } else if rest.starts_with("REG_") {
            rest = &rest[rest.find(|c: char| c == '"' || c == '\'' || c == ' ').unwrap_or(rest.len())..];
        }
        let rest = rest.trim_start_matches(sep);
        let mut end = rest.len().min(200);
        for m in ["\"", "'", "  "] {
            if let Some(i) = rest.find(m) {
                end = end.min(i);
            }
        }
        if let Some(i) = rest.find(": [REG_") {
            end = end.min(rest[..i].rfind(' ').unwrap_or(0));
        }
        while end > 0 && !rest.is_char_boundary(end) {
            end -= 1;
        }
        let v = rest[..end].trim().trim_end_matches(']').trim();
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

/// A host's time zone from its `Control\\TimeZoneInformation` key: key name and standard bias.
pub(crate) fn tz_info(text: &str) -> Option<(String, Option<i32>)> {
    let name = reg_value(text, "TimeZoneKeyName").or_else(|| reg_value(text, "StandardName").filter(|s| !s.starts_with('@')))?;
    let bias = reg_value(text, "Bias").and_then(|v| {
        let v = v.trim();
        let n = if let Some(h) = v.strip_prefix("0x") { i64::from_str_radix(h, 16).ok() } else { v.parse::<i64>().ok() }?;
        Some(n as u32 as i32)
    });
    Some((name, bias))
}

/// IPv4 addresses configured on an interface, from a registry key text such as
/// `[..\\Tcpip\\Parameters\\Interfaces\\{guid}] IPAddress: [REG_MULTI_SZ] [10.0.0.5]  DefaultGateway: [REG_MULTI_SZ] [10.0.0.1] ...`
/// (CSV/l2tcsv) or the JSON `values` list of json_line / .plaso.
pub(crate) fn interface_ips(text: &str) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for (name, kind) in [("DhcpIPAddress", "dhcp"), ("IPAddress", "static"), ("DhcpDefaultGateway", "gateway"), ("DefaultGateway", "gateway")] {
        let mut from = 0;
        while let Some(p) = text[from..].find(name) {
            let at = from + p;
            from = at + name.len();
            // whole value name only ("IPAddress" must not match inside "DhcpIPAddress")
            if at > 0 {
                let prev = text.as_bytes()[at - 1];
                if prev.is_ascii_alphanumeric() {
                    continue;
                }
            }
            let rest = &text[from..];
            let mut end = ["  ", "],", "\"]"].iter().filter_map(|m| rest.find(m)).min().unwrap_or(rest.len()).min(160);
            while end > 0 && !rest.is_char_boundary(end) {
                end -= 1;
            }
            let seg = &rest[..end];
            for tok in seg.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
                if tok.split('.').count() == 4 && tok.split('.').all(|o| !o.is_empty() && o.len() <= 3 && o.parse::<u16>().map(|v| v < 256).unwrap_or(false)) {
                    if tok == "0.0.0.0" || tok.starts_with("127.") || tok.starts_with("169.254.") || tok.starts_with("255.") {
                        continue;
                    }
                    if !out.iter().any(|(k, i)| *k == kind && i == tok) {
                        out.push((kind, tok.to_string()));
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn time_zone_key() {
        let csv = "[HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Control\\TimeZoneInformation] ActiveTimeBias: [REG_DWORD_LE] 4294966966 Bias: [REG_DWORD_LE] 4294966966 DaylightBias: [REG_DWORD_LE] 4294967236 DaylightName: [REG_SZ] @tzres.dll,-491 DynamicDaylightTimeDisabled: [REG_DWORD_LE] 0 StandardBias: [REG_DWORD_LE] 0 StandardName: [REG_SZ] @tzres.dll,-492 TimeZoneKeyName: [REG_SZ] India Standard Time";
        assert_eq!(tz_info(csv), Some(("India Standard Time".to_string(), Some(-330))));
        let js = r#"[["ActiveTimeBias", "REG_DWORD_LE", "420"], ["Bias", "REG_DWORD_LE", "480"], ["TimeZoneKeyName", "REG_SZ", "Pacific Standard Time"]]"#;
        assert_eq!(tz_info(js), Some(("Pacific Standard Time".to_string(), Some(480))));
    }
    #[test]
    fn status_codes() {
        assert!(zero_status("0x0") && zero_status("0x00000000") && zero_status(" 0 "));
        assert!(!zero_status("0xc000006a") && !zero_status("0x") && !zero_status(""));
        assert_eq!(kb::canon_hex("0x00000018"), "0x18");
        assert_eq!(kb::canon_hex("0xC000006A"), "0xc000006a");
        assert_eq!(kb::kerb_status("0x00000018"), kb::kerb_status("0x18"));
        assert_eq!(kb::ntstatus("0xC000006A"), "bad password");
        assert_eq!(code_label("", "0x00000044"), "0x44");
    }
}
