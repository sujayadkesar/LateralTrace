//! What registry hives say about remote access: RDP client history, execution
//! traces (UserAssist, BAM, ShimCache, Amcache, FeatureUsage ...), shares and
//! folders opened on other computers, services, tasks, accounts and the settings
//! an intruder changes. Records use plaso's data types and wording where plaso has
//! a parser for the key, so the same rules read a timeline and an image.

use super::winfmt::{id_list, join_path, shell_item};
use super::{Ctx, Kind, NRec};
use crate::disk::{guid, le16, le32, le64, utf16, utf16z};
use crate::evtxfile::filetime_us;
use crate::regf::{value_text, Hive, Key};
use crate::util::{fmt_ts, NO_TS};

const REG: &str = "windows:registry:key_value";

fn ft(t: u64) -> i64 {
    if t == 0 || t == u64::MAX {
        NO_TS
    } else {
        filetime_us(t)
    }
}

struct Hv<'a> {
    h: &'a Hive,
    root: Key,
    prefix: &'static str,
    out: &'a mut Vec<NRec>,
}

impl Hv<'_> {
    fn key(&self, p: &str) -> Option<Key> {
        let mut k = self.root;
        for s in p.split('\\') {
            k = self.h.subkey(k, s)?;
        }
        Some(k)
    }

    fn time(&self, k: Key) -> i64 {
        ft(self.h.written(k))
    }

    /// One record for a key with all (or the named) values.
    fn emit(&mut self, dt: &'static str, path: &str, k: Key, only: &[&str]) {
        let mut m = format!("[{}\\{}]", self.prefix, path);
        let mut n = 0;
        for (name, ty, d) in self.h.values(k) {
            if !only.is_empty() && !only.iter().any(|o| o.eq_ignore_ascii_case(&name)) {
                continue;
            }
            let name = if name.is_empty() { "(default)" } else { &name };
            m.push_str(&format!(" {}: {}", name, value_text(ty, &d)));
            n += 1;
            if m.len() > 60_000 {
                break;
            }
        }
        if n == 0 {
            m.push_str(" (empty)");
        }
        self.out.push(NRec::new(dt, self.time(k), "Content Modification Time", m));
    }

    fn emit_at(&mut self, path: &str, only: &[&str]) {
        if let Some(k) = self.key(path) {
            self.emit(REG, path, k, only);
        }
    }

    fn rec(&mut self, dt: &'static str, ts: i64, desc: &'static str, msg: String) -> &mut NRec {
        self.out.push(NRec::new(dt, ts, desc, msg));
        self.out.last_mut().unwrap()
    }

    /// Subkeys below a key, any depth up to `depth`.
    fn each(&self, path: &str, depth: usize, f: &mut dyn FnMut(String, Key)) {
        fn go(h: &Hive, p: &str, k: Key, depth: usize, left: &mut usize, f: &mut dyn FnMut(String, Key)) {
            for s in h.subkeys(k) {
                if *left == 0 {
                    return;
                }
                *left -= 1;
                let q = format!("{}\\{}", p, h.name(s));
                f(q.clone(), s);
                if depth > 1 {
                    go(h, &q, s, depth - 1, left, f);
                }
            }
        }
        if let Some(k) = self.key(path) {
            go(self.h, path, k, depth, &mut 200_000, f);
        }
    }

    fn list(&self, path: &str, depth: usize) -> Vec<(String, Key)> {
        let mut v = Vec::new();
        self.each(path, depth, &mut |p, k| v.push((p, k)));
        v
    }
}

/// Everything of interest in one hive.
pub fn hive(kind: Kind, h: &Hive, ctx: &Ctx, out: &mut Vec<NRec>) -> Result<(), String> {
    let root = h.root().ok_or("its root key is unreadable")?;
    let prefix = match kind {
        Kind::NtUser => "HKEY_CURRENT_USER",
        Kind::UsrClass => "HKEY_CURRENT_USER\\Software\\Classes",
        Kind::Software => "HKEY_LOCAL_MACHINE\\Software",
        Kind::System => "HKEY_LOCAL_MACHINE\\System",
        Kind::Sam => "HKEY_LOCAL_MACHINE\\SAM",
        _ => "",
    };
    let mut v = Hv { h, root, prefix, out };
    match kind {
        Kind::NtUser => user(&mut v),
        Kind::UsrClass => {
            bags(&mut v, "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU");
            mui(&mut v, "Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache");
        }
        Kind::Software => software(&mut v),
        Kind::System => system(&mut v, ctx),
        Kind::Sam => sam(&mut v),
        Kind::Amcache => amcache(&mut v),
        _ => {}
    }
    deleted(&mut v, kind);
    Ok(())
}

// ---------------------------------------------------------------- user hive

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => ((c as u8 - b'a' + 13) % 26 + b'a') as char,
            'A'..='Z' => ((c as u8 - b'A' + 13) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}

/// Known folder GUIDs at the start of UserAssist names.
pub fn known_folder(s: &str) -> String {
    let g: [(&str, &str); 8] = [
        ("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", "C:\\Windows\\System32"),
        ("{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}", "C:\\Windows\\SysWOW64"),
        ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", "C:\\Windows"),
        ("{6D809377-6AF0-444B-8957-A3773F02200E}", "C:\\Program Files"),
        ("{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}", "C:\\Program Files (x86)"),
        ("{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs"),
        ("{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}", "Start Menu\\Programs"),
        ("{9E3995AB-1F9C-4F13-B827-48B24B6C7174}", "User Pinned"),
    ];
    for (k, p) in g {
        if s.len() >= k.len() && s.is_char_boundary(k.len()) && s[..k.len()].eq_ignore_ascii_case(k) {
            return format!("{}{}", p, &s[k.len()..]);
        }
    }
    s.to_string()
}

fn user(v: &mut Hv) {
    let ts = "Software\\Microsoft\\Terminal Server Client";
    v.emit_at(&format!("{}\\Default", ts), &[]);
    for (p, k) in v.list(&format!("{}\\Servers", ts), 1) {
        v.emit(REG, &p, k, &[]);
    }
    // servers this user allowed to use local drives, clipboard, ... (value name = server)
    if let Some(k) = v.key(&format!("{}\\LocalDevices", ts)) {
        let t = v.time(k);
        for (name, _, d) in v.h.values(k) {
            if !name.is_empty() {
                let m = format!("[HKEY_CURRENT_USER\\{}\\LocalDevices] Remote server allowed to use local devices: {} flags: 0x{:x}", ts, name, le32(&d, 0));
                v.rec("lt:rdp:localdevices", t, "Content Modification Time", m).attr("server", &name).attr("flags", format!("0x{:x}", le32(&d, 0)));
            }
        }
    }
    let ex = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer";
    for (p, k) in v.list(&format!("{}\\MountPoints2", ex), 1) {
        if p.contains("##") {
            v.emit(REG, &p, k, &["_LabelFromReg"]);
        }
    }
    for (p, k) in v.list("Network", 1) {
        v.emit(REG, &p, k, &["RemotePath", "UserName", "ProviderName"]);
    }
    for s in ["Map Network Drive MRU", "RunMRU", "TypedPaths"] {
        v.emit_at(&format!("{}\\{}", ex, s), &[]);
    }
    userassist(v, ex);
    for sub in ["AppLaunch", "AppSwitched", "ShowJumpView", "AppBadgeUpdated"] {
        let p = format!("{}\\FeatureUsage\\{}", ex.replace("\\Explorer", "\\Explorer"), sub);
        if let Some(k) = v.key(&p) {
            let t = v.time(k);
            for (name, _, d) in v.h.values(k) {
                let m = format!("[HKEY_CURRENT_USER\\{}] FeatureUsage {}: {} Count: {}", p, sub, known_folder(&name), le32(&d, 0));
                v.rec("windows:registry:featureusage", t, "Key last written (time of the latest change to any entry)", m).attr("count", le32(&d, 0).to_string());
            }
        }
    }
    for (p, k) in v.list("Software\\Microsoft\\Windows\\CurrentVersion\\Search\\RecentApps", 1) {
        let t = v.h.value(k, "LastAccessedTime").map(|x| ft(le64(&x.1, 0))).unwrap_or(NO_TS);
        let app = v.h.string(k, "AppId").unwrap_or_default();
        let n = v.h.dword(k, "LaunchCount").unwrap_or(0);
        if !app.is_empty() {
            let m = format!("[HKEY_CURRENT_USER\\{}] RecentApps: {} Launch count: {}", p, known_folder(&app), n);
            v.rec("windows:registry:recentapps", t, "Last Access Time", m);
        }
    }
    let store = "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store";
    if let Some(k) = v.key(store) {
        let t = v.time(k);
        for (name, _, _) in v.h.values(k) {
            let m = format!("[HKEY_CURRENT_USER\\{}] Compatibility Assistant: {}", store, name);
            v.rec("windows:registry:pca_store", t, "Key last written (time of the latest change to any entry)", m);
        }
    }
    for ext in [".rdp", ".rdg"] {
        let p = format!("{}\\RecentDocs\\{}", ex, ext);
        if let Some(k) = v.key(&p) {
            let t = v.time(k);
            for (name, _, d) in v.h.values(k) {
                if name.starts_with("MRUList") {
                    continue;
                }
                let doc = utf16z(&d);
                let m = format!("[HKEY_CURRENT_USER\\{}] Recently opened: {}", p, doc);
                v.rec("lt:rdp:recent", t, "Key last written (time of the latest entry)", m).attr("name", doc);
            }
        }
    }
    for ext in ["rdp", "rdg"] {
        let p = format!("{}\\ComDlg32\\OpenSavePidlMRU\\{}", ex, ext);
        if let Some(k) = v.key(&p) {
            let t = v.time(k);
            for (name, _, d) in v.h.values(k) {
                if name.starts_with("MRUList") {
                    continue;
                }
                let path = id_list(&d).iter().fold(String::new(), |a, i| join_path(&a, &shell_item(i)));
                let m = format!("[HKEY_CURRENT_USER\\{}] Opened or saved in a file dialog: {}", p, path);
                v.rec("lt:rdp:recent", t, "Key last written (time of the latest entry)", m).attr("name", path);
            }
        }
    }
    let lv = format!("{}\\ComDlg32\\LastVisitedPidlMRU", ex);
    if let Some(k) = v.key(&lv) {
        let t = v.time(k);
        for (name, _, d) in v.h.values(k) {
            if name.starts_with("MRUList") {
                continue;
            }
            let exe = utf16z(&d);
            let at = (exe.encode_utf16().count() + 1) * 2;
            let path = id_list(d.get(at..).unwrap_or(&[])).iter().fold(String::new(), |a, i| join_path(&a, &shell_item(i)));
            let m = format!("[HKEY_CURRENT_USER\\{}] File dialog used by: {} folder: {}", lv, exe, path);
            v.rec("windows:registry:lastvisited", t, "Key last written (time of the latest entry)", m).attr("folder", path);
        }
    }
    for (p, k) in v.list("Software\\Sysinternals", 1) {
        v.emit(REG, &p, k, &["EulaAccepted"]);
    }
    v.emit_at("Software\\SimonTatham\\PuTTY\\SshHostKeys", &[]);
    for (p, k) in v.list("Software\\SimonTatham\\PuTTY\\Sessions", 1) {
        v.emit(REG, &p, k, &["HostName", "UserName", "PortNumber", "Protocol", "PortForwardings"]);
    }
    for (p, k) in v.list("Software\\Martin Prikryl\\WinSCP 2\\Sessions", 1) {
        v.emit(REG, &p, k, &["HostName", "UserName", "PortNumber"]);
    }
    // VNC viewers keep one key or value per server
    for p in ["Software\\TightVNC\\Viewer\\History", "Software\\ORL\\VNCviewer\\History", "Software\\RealVNC\\VNCViewer4\\MRU", "Software\\RealVNC\\vncviewer\\MRU"] {
        let Some(k) = v.key(p) else { continue };
        let mut hosts: Vec<(String, i64)> = v.h.subkeys(k).into_iter().map(|s| (v.h.name(s), v.time(s))).collect();
        let t = v.time(k);
        for (name, ty, d) in v.h.values(k) {
            if ty == 1 && name != "Order" && name != "MRUList" {
                hosts.push((utf16z(&d), t));
            }
        }
        for (s, t) in hosts {
            let m = format!("[HKEY_CURRENT_USER\\{}] VNC viewer connected to: {}", p, s);
            v.rec("lt:vnc:history", t, "Content Modification Time", m).attr("server", s);
        }
    }
    for s in ["Run", "RunOnce"] {
        v.emit_at(&format!("Software\\Microsoft\\Windows\\CurrentVersion\\{}", s), &[]);
    }
    bags(v, "Software\\Microsoft\\Windows\\Shell\\BagMRU");
    bags(v, "Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU");
}

fn userassist(v: &mut Hv, ex: &str) {
    for (p, k) in v.list(&format!("{}\\UserAssist", ex), 2) {
        if !p.ends_with("\\Count") {
            continue;
        }
        for (name, _, d) in v.h.values(k) {
            let name = known_folder(&rot13(&name));
            if name.starts_with("UEME_CTL") {
                continue;
            }
            let (count, t, focus) = if d.len() >= 72 {
                (le32(&d, 4), le64(&d, 60), le32(&d, 12))
            } else if d.len() >= 16 {
                (le32(&d, 4).saturating_sub(5), le64(&d, 8), 0)
            } else {
                continue;
            };
            let mut m = format!("[HKEY_CURRENT_USER\\{}] Value name: {} Count: {}", p, name, count);
            if focus > 0 {
                m.push_str(&format!(" Application focus duration: {} s", focus / 1000));
            }
            v.rec("windows:registry:userassist", ft(t), "Last Time Executed", m).attr("run_count", count.to_string()).attr("focus_seconds", (focus / 1000).to_string());
        }
    }
}

/// Folders opened in Explorer (shellbags): only locations on other computers.
fn bags(v: &mut Hv, path: &str) {
    let Some(k) = v.key(path) else { return };
    let mut found: Vec<(String, i64, bool, i64)> = Vec::new();
    fn go(h: &Hive, k: Key, base: &str, depth: usize, left: &mut usize, out: &mut Vec<(String, i64, bool, i64)>) {
        let order = h.value(k, "MRUListEx").map(|x| x.1).unwrap_or_default();
        let newest = le32(&order, 0);
        let kt = ft(h.written(k));
        for (name, _, d) in h.values(k) {
            let Ok(n) = name.parse::<u32>() else { continue };
            if *left == 0 || depth > 40 {
                return;
            }
            *left -= 1;
            let Some(it) = id_list(&d).first().copied() else { continue };
            let p = join_path(base, &shell_item(it));
            let sub = h.subkey(k, &name);
            if p.starts_with("\\\\") {
                // the key's time is the time its first entry was used
                let t = if n == newest { kt } else { NO_TS };
                let created = sub.map(|s| ft(h.written(s))).unwrap_or(NO_TS);
                out.push((p.clone(), t, n == newest, created));
            }
            if let Some(s) = sub {
                go(h, s, &p, depth + 1, left, out);
            }
        }
    }
    go(v.h, k, "", 0, &mut 50_000, &mut found);
    for (p, t, exact, sub) in found {
        let (t, desc) = if exact { (t, "Last opened") } else { (sub, "Last change below this folder") };
        let m = format!("[{}\\{}] Shell item path: {}", v.prefix, path, p);
        v.rec("lt:shellbag", t, desc, m).attr("path", p);
    }
}

fn mui(v: &mut Hv, path: &str) {
    let Some(k) = v.key(path) else { return };
    let t = v.time(k);
    for (name, _, d) in v.h.values(k) {
        if name.to_ascii_lowercase().ends_with(".friendlyappname") {
            let exe = &name[..name.len() - 16];
            let m = format!("[{}\\{}] MuiCache: {} ({})", v.prefix, path, exe, utf16z(&d));
            v.rec("windows:registry:muicache", t, "Key last written (time of the latest change to any entry)", m);
        }
    }
}

// ---------------------------------------------------------------- SOFTWARE

/// Programs whose Image File Execution Options debugger gives a shell before logon.
pub const ACCESS_TOOLS: &[&str] = &["sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"];

/// Event channels that are on by default and matter for remote access.
pub const CHANNELS: &[&str] = &[
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "Microsoft-Windows-TerminalServices-RDPClient/Operational",
    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-WinRM/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-SMBServer/Security",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-Bits-Client/Operational",
    "Microsoft-Windows-Sysmon/Operational",
];

fn software(v: &mut Hv) {
    let nt = "Microsoft\\Windows NT\\CurrentVersion";
    if let Some(k) = v.key(nt) {
        let g = |n: &str| v.h.string(k, n).unwrap_or_default();
        let inst = v.h.value(k, "InstallTime").map(|x| ft(le64(&x.1, 0))).or_else(|| v.h.dword(k, "InstallDate").map(|d| d as i64 * 1_000_000)).unwrap_or(NO_TS);
        let m = format!("{} {} build {} installed", g("ProductName"), g("DisplayVersion"), g("CurrentBuild"));
        v.rec("lt:os:install", inst, "Installation Time", m);
    }
    for (p, k) in v.list(&format!("{}\\ProfileList", nt), 1) {
        let sid = p.rsplit('\\').next().unwrap_or("").to_string();
        if !sid.starts_with("S-1-5-21-") && !sid.starts_with("S-1-12-1-") {
            continue;
        }
        let img = v.h.string(k, "ProfileImagePath").unwrap_or_default();
        let user = img.rsplit('\\').next().unwrap_or("").to_string();
        let pair = |a: &str, b: &str| ft((v.h.dword(k, a).unwrap_or(0) as u64) << 32 | v.h.dword(k, b).unwrap_or(0) as u64);
        let on = pair("LocalProfileLoadTimeHigh", "LocalProfileLoadTimeLow");
        let off = pair("LocalProfileUnloadTimeHigh", "LocalProfileUnloadTimeLow");
        let base = format!("[HKEY_LOCAL_MACHINE\\Software\\{}] profile {} of {}", p, img, sid);
        for (t, what) in [(on, "Profile last loaded (logon)"), (off, "Profile last unloaded (logoff)")] {
            if t != NO_TS {
                v.rec("lt:profile", t, what, base.clone()).user(&user).attr("sid", &sid);
            }
        }
    }
    for root in [nt.to_string(), "WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion".to_string()] {
        for (p, k) in v.list(&format!("{}\\Image File Execution Options", root), 1) {
            let exe = p.rsplit('\\').next().unwrap_or("").to_ascii_lowercase();
            if let Some(d) = v.h.string(k, "Debugger") {
                if ACCESS_TOOLS.contains(&exe.as_str()) {
                    let t = v.time(k);
                    let m = format!("[HKEY_LOCAL_MACHINE\\Software\\{}] Debugger: [REG_SZ] {}", p, d);
                    v.rec("lt:ifeo", t, "Content Modification Time", m).attr("exe", exe).attr("debugger", d);
                }
            }
        }
    }
    let ul = format!("{}\\Winlogon\\SpecialAccounts\\UserList", nt);
    if let Some(k) = v.key(&ul) {
        let t = v.time(k);
        for (name, _, d) in v.h.values(k) {
            if le32(&d, 0) == 0 && !name.is_empty() {
                let m = format!("[HKEY_LOCAL_MACHINE\\Software\\{}] {}: [REG_DWORD_LE] 0", ul, name);
                v.rec("lt:account:hidden", t, "Content Modification Time", m).user(&name);
            }
        }
    }
    for r in ["", "WOW6432Node\\"] {
        for s in ["Run", "RunOnce"] {
            v.emit_at(&format!("{}Microsoft\\Windows\\CurrentVersion\\{}", r, s), &[]);
        }
        for (p, k) in v.list(&format!("{}Microsoft\\Windows\\CurrentVersion\\Uninstall", r), 1) {
            let name = v.h.string(k, "DisplayName").unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let t = v.time(k);
            let m = format!("[HKEY_LOCAL_MACHINE\\Software\\{}] Installed program: {} {} InstallDate: {}", p, name, v.h.string(k, "DisplayVersion").unwrap_or_default(), v.h.string(k, "InstallDate").unwrap_or_default());
            v.rec("lt:installed", t, "Content Modification Time", m).attr("name", name);
        }
    }
    v.emit_at("Microsoft\\Windows\\CurrentVersion\\Policies\\System", &["LocalAccountTokenFilterPolicy", "EnableLUA", "FilterAdministratorToken"]);
    let pol = "Policies\\Microsoft\\Windows NT\\Terminal Services";
    v.emit_at(pol, &[]);
    if let Some(k) = v.key(pol) {
        if let Some(s) = v.h.dword(k, "Shadow") {
            if s == 2 || s == 4 {
                let t = v.time(k);
                let m = format!("[HKEY_LOCAL_MACHINE\\Software\\{}] Shadow: [REG_DWORD_LE] {}", pol, s);
                v.rec("lt:rdp:shadow", t, "Content Modification Time", m);
            }
        }
    }
    for c in CHANNELS {
        let p = format!("Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\{}", c);
        if let Some(k) = v.key(&p) {
            if v.h.dword(k, "Enabled") == Some(0) {
                let t = v.time(k);
                let m = format!("[HKEY_LOCAL_MACHINE\\Software\\{}] Enabled: [REG_DWORD_LE] 0", p);
                v.rec("lt:evtlog:channel", t, "Content Modification Time", m).attr("channel", *c);
            }
        }
    }
    for (p, k) in v.list(&format!("{}\\NetworkList\\Profiles", nt), 1) {
        v.emit(REG, &p, k, &["ProfileName", "Description", "NameType"]);
    }
    tasks(v, &format!("{}\\Schedule\\TaskCache", nt));
}

/// Scheduled tasks as the registry knows them: action, times, and tasks hidden from the tools.
fn tasks(v: &mut Hv, base: &str) {
    let tree: Vec<_> = v.list(&format!("{}\\Tree", base), 12).into_iter().filter(|(_, k)| v.h.value(*k, "Id").is_some()).collect();
    // Windows 7 and older keep no security descriptor there at all
    let with_sd = tree.iter().filter(|(_, k)| v.h.value(*k, "SD").is_some()).count() * 2 > tree.len();
    for (p, k) in tree {
        let Some(id) = v.h.string(k, "Id") else { continue };
        let name = p[base.len() + 5..].to_string();
        let hidden = if with_sd && v.h.value(k, "SD").is_none() {
            "its security descriptor (SD) is missing"
        } else if v.h.dword(k, "Index") == Some(0) {
            "its Index value is 0"
        } else {
            ""
        };
        let Some(t) = v.key(&format!("{}\\Tasks\\{}", base, id)) else { continue };
        let act = v.h.value(t, "Actions").map(|x| actions(&x.1)).unwrap_or_default();
        let dynamic = v.h.value(t, "DynamicInfo").map(|x| x.1).unwrap_or_default();
        let (created, ran) = (ft(le64(&dynamic, 4)), ft(le64(&dynamic, 12)));
        if hidden.is_empty() && act.is_empty() {
            continue;
        }
        let m = format!("Task: {} Action: {} Registered: {} Last run: {}", name, act, fmt_ts(created), fmt_ts(ran));
        let r = v.rec("lt:task:registry", created, "Task registered", m);
        r.attr("name", name).attr("action", act).attr("hidden", hidden);
        if ran != NO_TS {
            r.attr("last_run", fmt_ts(ran));
        }
    }
}

fn actions(b: &[u8]) -> String {
    let mut p = 2;
    let s = |p: &mut usize| -> Option<String> {
        let n = le32(b, *p) as usize;
        let t = b.get(*p + 4..(*p + 4).checked_add(n)?)?;
        *p += 4 + n;
        Some(utf16(t))
    };
    if le16(b, 0) == 3 && s(&mut p).is_none() {
        return String::new();
    }
    let mut out = Vec::new();
    while p + 6 <= b.len() && out.len() < 32 {
        let magic = le16(b, p);
        p += 2;
        if s(&mut p).is_none() {
            break;
        }
        match magic {
            0x6666 => {
                let (Some(c), Some(a), Some(_)) = (s(&mut p), s(&mut p), s(&mut p)) else { break };
                p += 2;
                out.push(format!("{} {}", c, a).trim().to_string());
            }
            0x7777 => {
                let Some(g) = b.get(p..p + 16) else { break };
                p += 16;
                let Some(d) = s(&mut p) else { break };
                out.push(format!("COM handler {} {}", guid(g), d).trim().to_string());
            }
            _ => break,
        }
    }
    out.join(" ; ")
}

// ---------------------------------------------------------------- SYSTEM

fn system(v: &mut Hv, ctx: &Ctx) {
    let n = v.key("Select").and_then(|k| v.h.dword(k, "Current")).unwrap_or(1);
    let mut cs = format!("ControlSet{:03}", n);
    if v.key(&cs).is_none() {
        cs = "ControlSet001".into();
    }
    for (p, k) in v.list(&format!("{}\\Services", cs), 1) {
        if v.h.value(k, "ImagePath").is_some() || p.to_ascii_lowercase().ends_with("\\remoteregistry") {
            v.emit(REG, &p, k, &["ImagePath", "DisplayName", "Start", "Type", "ObjectName"]);
        }
    }
    let c = |p: &str| format!("{}\\{}", cs, p);
    v.emit_at(&c("Control\\Terminal Server"), &["fDenyTSConnections", "fSingleSessionPerUser", "fAllowToGetHelp"]);
    v.emit_at(&c("Control\\Terminal Server\\WinStations\\RDP-Tcp"), &["PortNumber", "UserAuthentication", "SecurityLayer"]);
    v.emit_at(&c("Control\\Lsa"), &["DisableRestrictedAdmin", "RunAsPPL", "LmCompatibilityLevel"]);
    v.emit_at(&c("Control\\SecurityProviders\\WDigest"), &["UseLogonCredential"]);
    for svc in ["bam", "dam"] {
        for st in ["State\\UserSettings", "UserSettings"] {
            for (p, k) in v.list(&c(&format!("Services\\{}\\{}", svc, st)), 1) {
                let sid = p.rsplit('\\').next().unwrap_or("").to_string();
                let user = ctx.user_of(&sid);
                for (name, _, d) in v.h.values(k) {
                    if d.len() < 8 || name == "Version" || name == "SequenceNumber" {
                        continue;
                    }
                    let m = format!("{} [{}]", name, sid);
                    v.rec("windows:registry:bam", ft(le64(&d, 0)), "Last Time Executed", m).user(&user).attr("sid", &sid);
                }
            }
        }
    }
    shimcache(v, &c("Control\\Session Manager\\AppCompatCache"));
    for (p, k) in v.list(&c("Services\\PortProxy"), 2) {
        let t = v.time(k);
        for (name, _, d) in v.h.values(k) {
            let to = utf16z(&d);
            let m = format!("[HKEY_LOCAL_MACHINE\\System\\{}] {} forwards to {}", p, name, to);
            v.rec("lt:portproxy", t, "Content Modification Time", m).attr("listen", name.replace('/', ":")).attr("connect", to.replace('/', ":"));
        }
    }
    let fw = c("Services\\SharedAccess\\Parameters\\FirewallPolicy");
    if let Some(k) = v.key(&format!("{}\\FirewallRules", fw)) {
        let t = v.time(k);
        for (name, _, d) in v.h.values(k) {
            let r = utf16z(&d);
            // rules added by hand or by a command have a GUID as name; Windows' own have words
            if name.starts_with('{') && r.contains("Action=Allow") && r.contains("Dir=In") && r.contains("Active=TRUE") {
                v.rec("lt:fwrule", t, "Key last written (time of the latest change to any rule)", format!("Firewall rule {}: {}", name, r)).attr("rule", r);
            }
        }
    }
    for prof in ["DomainProfile", "StandardProfile", "PublicProfile"] {
        let p = format!("{}\\{}", fw, prof);
        if let Some(k) = v.key(&p) {
            if v.h.dword(k, "EnableFirewall") == Some(0) {
                let t = v.time(k);
                v.rec("lt:fwoff", t, "Content Modification Time", format!("[HKEY_LOCAL_MACHINE\\System\\{}] EnableFirewall: [REG_DWORD_LE] 0", p)).attr("profile", prof);
            }
        }
    }
    // settings that stop event logging
    if let Some(k) = v.key(&c("Services\\EventLog")) {
        if v.h.dword(k, "Start") == Some(4) {
            let t = v.time(k);
            v.rec("lt:evtlog:off", t, "Content Modification Time", format!("[HKEY_LOCAL_MACHINE\\System\\{}] Start: [REG_DWORD_LE] 4", c("Services\\EventLog"))).attr("how", "the Windows Event Log service is disabled");
        }
    }
    if let Some(k) = v.key(&c("Control\\MiniNt")) {
        let t = v.time(k);
        v.rec("lt:evtlog:off", t, "Content Modification Time", format!("[HKEY_LOCAL_MACHINE\\System\\{}] key exists", c("Control\\MiniNt"))).attr("how", "the MiniNt key makes Windows stop writing the Security log");
    }
    for a in ["EventLog-Security", "EventLog-System", "EventLog-Application"] {
        let p = c(&format!("Control\\WMI\\Autologger\\{}", a));
        if let Some(k) = v.key(&p) {
            if v.h.dword(k, "Start") == Some(0) {
                let t = v.time(k);
                v.rec("lt:evtlog:off", t, "Content Modification Time", format!("[HKEY_LOCAL_MACHINE\\System\\{}] Start: [REG_DWORD_LE] 0", p)).attr("how", format!("the {} trace session is switched off", a));
            }
        }
    }
    // keyboards and mice Windows creates for incoming Remote Desktop sessions
    for (p, k) in v.list(&c("Enum\\TERMINPUT_BUS"), 2) {
        if v.h.value(k, "ClassGUID").is_none() && v.h.value(k, "HardwareID").is_none() {
            continue;
        }
        let dev = p.rsplit('\\').next().unwrap_or("").to_string();
        let mut times = vec![(v.time(k), "Device key last written")];
        for (prop, what) in [("0064", "Device installed"), ("0065", "Device first installed"), ("0066", "Device last connected"), ("0067", "Device last removed")] {
            for sub in ["", "\\00000000"] {
                if let Some(q) = v.key(&format!("{}\\Properties\\{{83da6326-97a6-4088-9453-a1923f573b29}}\\{}{}", p, prop, sub)) {
                    if let Some((_, d)) = v.h.value(q, "").or_else(|| v.h.value(q, "Data")) {
                        if d.len() == 8 {
                            times.push((ft(le64(&d, 0)), what));
                        }
                    }
                }
            }
        }
        for (t, what) in times {
            v.rec("lt:rdp:inputdevice", t, what, format!("[HKEY_LOCAL_MACHINE\\System\\{}] Remote Desktop input device {}", p, dev)).attr("device", dev.clone());
        }
    }
}

fn shimcache(v: &mut Hv, path: &str) {
    let Some(k) = v.key(path) else { return };
    let Some((_, d)) = v.h.value(k, "AppCompatCache") else { return };
    let kt = v.time(k);
    let mut ents: Vec<(String, i64)> = Vec::new();
    let head = le32(&d, 0) as usize;
    if le32(&d, 0) == 0xbadc_0fee {
        // Windows 7 / 2008 R2: 64-bit entries of 48 bytes, 32-bit ones of 32
        let n = (le32(&d, 4) as usize).min(4096);
        let x64 = le32(&d, 128 + 4) == 0;
        for i in 0..n {
            let e = 128 + i * if x64 { 48 } else { 32 };
            let (len, o, t) = if x64 { (le16(&d, e), le64(&d, e + 8) as usize, le64(&d, e + 16)) } else { (le16(&d, e), le32(&d, e + 4) as usize, le64(&d, e + 8)) };
            if let Some(b) = d.get(o..o.saturating_add(len as usize)) {
                ents.push((utf16(b), ft(t)));
            }
        }
    } else {
        // Windows 8 and later: "00ts" / "10ts" entries
        let mut p = if head == 0x80 || head == 0x30 || head == 0x34 { head } else { 0 };
        while p + 14 <= d.len() && (&d[p..p + 4] == b"10ts" || &d[p..p + 4] == b"00ts") {
            let n = le32(&d, p + 8) as usize;
            let Some(e) = d.get(p + 12..(p + 12).saturating_add(n)) else { break };
            let len = le16(e, 0) as usize;
            if let Some(b) = e.get(2..2 + len) {
                let mut q = 2 + len;
                if head == 0x80 {
                    // 8.0/8.1: package name, flags
                    q += 2 + le16(e, q) as usize + 8;
                }
                ents.push((utf16(b), ft(le64(e, q))));
            }
            p += 12 + n;
        }
    }
    for (i, (p, t)) in ents.into_iter().enumerate() {
        let m = format!("[HKEY_LOCAL_MACHINE\\System\\{}] Cached entry: {} Path: {} (written with the shutdown at {})", path, i + 1, p, fmt_ts(kt));
        v.rec("windows:registry:appcompatcache", t, "File modification time (not a run time)", m).attr("entry", (i + 1).to_string());
    }
}

// ---------------------------------------------------------------- SAM

fn sam(v: &mut Hv) {
    let base = "SAM\\Domains\\Account\\Users";
    // names: the "type" of the default value is the account's RID
    let mut created = std::collections::HashMap::new();
    for (p, k) in v.list(&format!("{}\\Names", base), 1) {
        let rid = v.h.values(k).first().map(|x| x.1).unwrap_or(0);
        created.insert(rid, (p.rsplit('\\').next().unwrap_or("").to_string(), v.time(k)));
    }
    let mut names = std::collections::HashMap::new();
    for (p, k) in v.list(base, 1) {
        let Ok(rid) = u32::from_str_radix(p.rsplit('\\').next().unwrap_or(""), 16) else { continue };
        let f = v.h.value(k, "F").map(|x| x.1).unwrap_or_default();
        let vv = v.h.value(k, "V").map(|x| x.1).unwrap_or_default();
        let (o, n) = (le32(&vv, 12) as usize + 0xcc, le32(&vv, 16) as usize);
        let mut user = vv.get(o..o.saturating_add(n)).map(utf16).unwrap_or_default();
        let made = created.get(&rid).cloned().unwrap_or_default();
        if user.is_empty() {
            user = made.0.clone();
        }
        if f.len() < 68 {
            continue;
        }
        names.insert(rid, user.clone());
        let (last, pw, frid, flags, logons) = (ft(le64(&f, 8)), ft(le64(&f, 24)), le32(&f, 48), le16(&f, 56), le16(&f, 66));
        let base = format!("Username: {} RID: {} Login count: {} Account: {}", user, rid, logons, if flags & 1 != 0 { "disabled" } else { "enabled" });
        if !made.0.is_empty() {
            v.rec("windows:registry:sam_users", made.1, "Creation Time", base.clone()).user(&user).attr("username", &user);
        }
        for (t, d) in [(last, "Last Login Time"), (pw, "Last Password Reset")] {
            if t != NO_TS {
                v.rec("windows:registry:sam_users", t, d, base.clone()).user(&user).attr("username", &user);
            }
        }
        if frid != rid {
            let t = v.time(k);
            v.rec("lt:account:ridhijack", t, "Content Modification Time", format!("{} but its F value carries RID {}", base, frid)).user(&user).attr("rid", rid.to_string()).attr("f_rid", frid.to_string());
        }
    }
    for (alias, what) in [("0000022B", "Remote Desktop Users"), ("00000220", "Administrators"), ("00000244", "Remote Management Users")] {
        let p = format!("SAM\\Domains\\Builtin\\Aliases\\{}", alias);
        let Some(k) = v.key(&p) else { continue };
        let Some((_, c)) = v.h.value(k, "C") else { continue };
        let (o, n, cnt) = (le32(&c, 40) as usize + 52, le32(&c, 44) as usize, le32(&c, 48));
        let Some(mut b) = c.get(o..o.saturating_add(n)) else { continue };
        let mut m = Vec::new();
        for _ in 0..cnt.min(1000) {
            let subs = b.get(1).copied().unwrap_or(0) as usize;
            let len = 8 + subs * 4;
            let Some(s) = b.get(..len) else { break };
            let sid = sid_text(s);
            let rid = le32(s, len - 4);
            m.push(match names.get(&rid) {
                Some(u) if sid.starts_with("S-1-5-21-") => format!("{} ({})", u, sid),
                _ => sid,
            });
            b = &b[len..];
        }
        if !m.is_empty() {
            let t = v.time(k);
            v.rec("lt:account:group", t, "Content Modification Time", format!("Local group {}: {}", what, m.join(", "))).attr("group", what).attr("members", m.join(", "));
        }
    }
}

pub fn sid_text(b: &[u8]) -> String {
    if b.len() < 8 {
        return String::new();
    }
    let auth = b[2..8].iter().fold(0u64, |a, &x| a << 8 | x as u64);
    let mut s = format!("S-{}-{}", b[0], auth);
    for i in 0..b[1] as usize {
        if 12 + i * 4 > b.len() {
            break;
        }
        s.push_str(&format!("-{}", le32(b, 8 + i * 4)));
    }
    s
}

// ---------------------------------------------------------------- Amcache

fn amcache(v: &mut Hv) {
    for (p, k) in v.list("Root\\InventoryApplicationFile", 1) {
        let path = v.h.string(k, "LowerCaseLongPath").unwrap_or_default();
        if path.is_empty() {
            continue;
        }
        let g = |n: &str| v.h.string(k, n).unwrap_or_default();
        let id = g("FileId");
        let sha1 = id.strip_prefix("0000").unwrap_or(&id).to_string();
        let t = v.time(k);
        let m = format!("path: {} SHA-1: {} publisher: {} product: {} version: {} linked: {}", path, sha1, g("Publisher"), g("ProductName"), g("Version"), g("LinkDate"));
        let _ = p;
        v.rec("windows:registry:amcache", t, "Content Modification Time", m).attr("sha1", sha1);
    }
    for (_, k) in v.list("Root\\File", 2) {
        let Some(path) = v.h.string(k, "15") else { continue };
        let id = v.h.string(k, "101").unwrap_or_default();
        let sha1 = id.strip_prefix("0000").unwrap_or(&id).to_string();
        let t = v.time(k);
        let m = format!("path: {} SHA-1: {}", path, sha1);
        v.rec("windows:registry:amcache", t, "Content Modification Time", m).attr("sha1", sha1);
    }
}

// ---------------------------------------------------------------- deleted keys

fn deleted(v: &mut Hv, kind: Kind) {
    let want: &[&str] = match kind {
        Kind::NtUser => &["terminal server client\\servers\\", "terminal server client\\default", "\\sysinternals\\", "mountpoints2\\##", "putty\\sessions\\"],
        Kind::System => &["\\services\\"],
        _ => return,
    };
    let mut seen = std::collections::HashSet::new();
    for (path, k) in v.h.deleted_keys() {
        let low = path.to_ascii_lowercase();
        if !want.iter().any(|w| low.contains(w)) || !seen.insert(low.clone()) {
            continue;
        }
        let path = path.trim_start_matches('\\').to_string();
        // still present as a live key: only an old copy
        if v.key(&path).is_some() {
            continue;
        }
        if kind == Kind::System {
            let Some(name) = low.split("\\services\\").nth(1) else { continue };
            if name.contains('\\') || v.h.value(k, "ImagePath").is_none() {
                continue;
            }
        }
        v.emit(REG, &path, k, &["ImagePath", "DisplayName", "Start", "ObjectName", "UsernameHint", "MRU0", "MRU1", "MRU2", "MRU3", "MRU4", "MRU5", "MRU6", "MRU7", "MRU8", "MRU9", "EulaAccepted", "HostName", "UserName"]);
        if let Some(r) = v.out.last_mut() {
            r.attr("recovered", "deleted registry key, recovered from free space in the hive");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert_eq!(known_folder(&rot13("{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\\zfgfp.rkr")), "C:\\Windows\\System32\\mstsc.exe");
        assert_eq!(sid_text(&[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x2b, 2, 0, 0]), "S-1-5-32-555");
    }
    #[test]
    fn task_actions() {
        let s = |t: &str| {
            let b: Vec<u8> = t.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
            let mut v = (b.len() as u32).to_le_bytes().to_vec();
            v.extend(b);
            v
        };
        let mut b = vec![3u8, 0];
        b.extend(s("Author"));
        b.extend(0x6666u16.to_le_bytes());
        b.extend(s(""));
        b.extend(s("cmd.exe"));
        b.extend(s("/c whoami"));
        b.extend(s(""));
        b.extend([0, 0]);
        assert_eq!(actions(&b), "cmd.exe /c whoami");
        for i in 0..b.len() {
            actions(&b[..i]);
        }
    }
}
