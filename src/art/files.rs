//! Parsers for the artifacts that are files of their own (everything but the registry).

use super::ese::{Db, Val};
use super::winfmt::{self, Jump, Lnk};
use super::{Ctx, FileMeta, Kind, NRec};
use crate::disk::{guid, le16, le32, le64, utf16, utf16z, Src};
use crate::evtxfile::filetime_us;
use crate::util::{fmt_ts, human_bytes, parse_iso, NO_TS};
use std::collections::{BTreeMap, HashMap};

type Res = Result<(), String>;

fn ft(t: u64) -> i64 {
    if t == 0 {
        NO_TS
    } else {
        filetime_us(t)
    }
}

/// Text in UTF-16 (with or without a mark) or UTF-8 / ANSI.
pub fn text(b: &[u8]) -> String {
    if b.starts_with(&[0xff, 0xfe]) {
        return utf16(&b[2..]);
    }
    if b.starts_with(&[0xfe, 0xff]) {
        let s: Vec<u8> = b[2..].chunks_exact(2).flat_map(|c| [c[1], c[0]]).collect();
        return utf16(&s);
    }
    let b = b.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(b);
    let probe = &b[..b.len().min(400)];
    if probe.len() >= 4 && probe.chunks_exact(2).filter(|c| c[1] == 0 && c[0] != 0).count() * 10 > probe.len() * 3 {
        return utf16(b);
    }
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => b.iter().map(|&c| if c < 0x80 { c as char } else { char::from_u32(c as u32).unwrap_or('?') }).collect(),
    }
}

/// Account name in a `\Users\<name>\` path.
pub fn user_in(path: &str) -> String {
    let low = path.to_ascii_lowercase().replace('/', "\\");
    for k in ["\\users\\", "\\documents and settings\\"] {
        if let Some(p) = low.find(k) {
            if let Some(u) = path.get(p + k.len()..) {
                return u.split(['\\', '/']).next().unwrap_or("").to_string();
            }
        }
    }
    String::new()
}

pub fn parse(kind: Kind, b: &[u8], m: &FileMeta, ctx: &Ctx, out: &mut Vec<NRec>) -> Res {
    match kind {
        Kind::Prefetch => prefetch(b, out),
        Kind::Lnk => {
            let l = winfmt::lnk(b)?;
            lnk_rec(&l, "windows:lnk:link", "", m, out);
            Ok(())
        }
        Kind::AutoDest => jumps(winfmt::auto_dest(b)?, m, out),
        Kind::CustomDest => jumps(winfmt::custom_dest(b), m, out),
        Kind::RdpFile => rdp_file(b, m, out),
        Kind::RdpCache => rdp_cache(b, m, out),
        Kind::Task => task(b, m, out),
        Kind::Job => job(b, m, out),
        Kind::PsHistory => history(b, m, out),
        Kind::PsTranscript => transcript(b, m, ctx, out),
        Kind::Pca => pca(b, out),
        Kind::FwLog => fwlog(b, ctx, out),
        Kind::KnownHosts => known_hosts(b, m, out),
        Kind::AuthKeys => auth_keys(b, m, out),
        Kind::SshdLog => sshd_log(b, ctx, out),
        Kind::TvIn | Kind::TvOut => teamviewer(b, kind == Kind::TvIn, out),
        Kind::AnyDesk => anydesk(b, m, out),
        Kind::RustDesk => rustdesk(b, out),
        Kind::UltraViewer => ultraviewer(b, ctx, out),
        Kind::ConnFile => conn_file(b, m, out),
        Kind::DefenderLog => mplog(b, out),
        Kind::Recycled => recycled(b, m, out),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------- execution

/// `\DEVICE\MUP\SERVER\SHARE\X` -> `\\SERVER\SHARE\X`
fn unc_of(p: &str) -> Option<String> {
    let up = p.to_ascii_uppercase();
    for k in ["\\DEVICE\\MUP\\", "\\DEVICE\\LANMANREDIRECTOR\\", "\\DEVICE\\RDPDR\\"] {
        if up.starts_with(k) {
            // redirector sessions put ";X:0000…\" before the server name
            let r: Vec<&str> = p[k.len()..].split('\\').filter(|s| !s.starts_with(';') && !s.is_empty()).collect();
            return (r.len() >= 2).then(|| format!("\\\\{}", r.join("\\")));
        }
    }
    None
}

fn prefetch(b: &[u8], out: &mut Vec<NRec>) -> Res {
    let p = winfmt::prefetch(b)?;
    let own = p.files.iter().find(|f| f.to_ascii_uppercase().ends_with(&format!("\\{}", p.exe.to_ascii_uppercase()))).cloned().unwrap_or_default();
    let mut remote: Vec<String> = p.files.iter().filter_map(|f| unc_of(f)).collect();
    remote.dedup();
    let rdp: Vec<&String> = p.files.iter().filter(|f| f.to_ascii_uppercase().ends_with(".RDP")).collect();
    let mut m = format!("Prefetch [{}] was executed - run count {} path hints: {} hash: 0x{:08X} version: {}", p.exe, p.runs, own, p.hash, p.version);
    for v in &p.volumes {
        m.push_str(&format!(" volume: {} serial {:04X}-{:04X}", v.0, v.1 >> 16, v.1 & 0xffff));
    }
    if !rdp.is_empty() {
        m.push_str(&format!(" connection files read: {}", rdp.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
    }
    if !remote.is_empty() {
        m.push_str(&format!(" files used from other computers: {}", remote.iter().take(40).cloned().collect::<Vec<_>>().join(", ")));
    }
    let times: Vec<u64> = if p.times.is_empty() { vec![0] } else { p.times.clone() };
    for (i, t) in times.iter().enumerate() {
        let mut r = NRec::new("windows:prefetch:execution", ft(*t), if i == 0 { "Last Time Executed" } else { "Previous Last Time Executed" }, m.clone());
        r.attr("executable", &p.exe).attr("run_count", p.runs.to_string());
        if i == 0 && !remote.is_empty() {
            r.attr("remote_files", remote.iter().take(40).cloned().collect::<Vec<_>>().join("|"));
        }
        out.push(r);
    }
    Ok(())
}

fn lnk_msg(l: &Lnk) -> String {
    let mut m = String::new();
    let mut add = |k: &str, v: &str| {
        if !v.is_empty() {
            m.push_str(&format!("{}: {} ", k, v));
        }
    };
    add("Target", &l.path);
    add("Arguments", &l.args);
    add("Working directory", &l.workdir);
    add("Relative path", &l.relative);
    add("Network share", &l.net);
    add("Mapped as", &l.device);
    add("Description", &l.name);
    add("Volume label", &l.label);
    add("Target computer", &l.machine);
    m.trim_end().to_string()
}

fn lnk_rec(l: &Lnk, dt: &'static str, extra: &str, m: &FileMeta, out: &mut Vec<NRec>) {
    let msg = format!("{}{}", extra, lnk_msg(l));
    let mut r = NRec::new(dt, m.modified, "Shortcut last written (target last opened)", msg);
    r.user(&user_in(m.path)).attr("path", &l.path).attr("arguments", &l.args).attr("network_share", &l.net).attr("machine", &l.machine);
    for (k, t) in [("target_created", l.created), ("target_modified", l.modified)] {
        if t != 0 {
            r.attr(k, fmt_ts(ft(t)));
        }
    }
    if l.size > 0 {
        r.attr("target_size", l.size.to_string());
    }
    out.push(r);
}

fn jumps(v: Vec<Jump>, m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    let file = m.path.rsplit(['\\', '/']).next().unwrap_or("");
    let id = file.split('.').next().unwrap_or("").to_ascii_lowercase();
    let app = winfmt::app_of(&id);
    for (i, j) in v.into_iter().enumerate() {
        let l = j.lnk.clone().unwrap_or_default();
        let mut msg = format!("Jump list of {}: entry {} ", if app.is_empty() { format!("application {}", id) } else { app.to_string() }, i + 1);
        if !j.path.is_empty() && j.path != l.path {
            msg.push_str(&format!("Path: {} ", j.path));
        }
        msg.push_str(&lnk_msg(&l));
        if j.pinned {
            msg.push_str(" (pinned)");
        }
        let (t, d) = if j.time != 0 { (ft(j.time), "Last Access Time") } else { (m.modified, "Jump list last written") };
        let mut r = NRec::new("windows:jumplist:entry", t, d, msg);
        r.user(&user_in(m.path)).attr("app_id", &id).attr("application", app).attr("path", if j.path.is_empty() { &l.path } else { &j.path }).attr("arguments", &l.args).attr("machine", if j.host.is_empty() { &l.machine } else { &j.host });
        if j.count > 0 {
            r.attr("count", j.count.to_string());
        }
        out.push(r);
    }
    Ok(())
}

fn pca(b: &[u8], out: &mut Vec<NRec>) -> Res {
    for (i, l) in text(b).lines().enumerate() {
        let f: Vec<&str> = l.split('|').collect();
        if f.len() < 2 {
            continue;
        }
        let (t, p) = if let Some(t) = parse_iso(f[0]) { (t, f[2.min(f.len() - 1)]) } else { (parse_iso(f[1]).unwrap_or(NO_TS), f[0]) };
        let mut r = NRec::new("windows:pca:entry", t, "Last Time Executed", format!("{} {}", p, f.get(7).copied().unwrap_or("")).trim().to_string());
        r.at_line(i as u64 + 1).user(&user_in(p));
        out.push(r);
    }
    Ok(())
}

/// Defender's support log names programs that ran and files it scanned.
fn mplog(b: &[u8], out: &mut Vec<NRec>) -> Res {
    for (i, l) in text(b).lines().enumerate() {
        let low = l.to_ascii_lowercase();
        if !low.contains(".exe") && !low.contains("threat") {
            continue;
        }
        let t = l.get(..24).and_then(|s| parse_iso(s.trim())).unwrap_or(NO_TS);
        let known = super::hunt::known_tool(&low) || low.contains("psexesvc");
        if known && low.contains("processimagename") {
            out.push(NRec::new("windows:defender:mplog", t, "Log entry", l.trim().to_string()));
            out.last_mut().unwrap().at_line(i as u64 + 1);
        }
    }
    Ok(())
}

pub fn timeline(src: &Src, out: &mut Vec<NRec>) -> Result<String, String> {
    let db = crate::sqlite::Db::from_src(src.clone()).map_err(|e| e.to_string())?;
    let ts = db.tables().map_err(|e| e.to_string())?;
    let Some(t) = ts.iter().find(|t| t.name == "Activity") else { return Err("it has no Activity table".into()) };
    let c = |n: &str| t.columns.iter().position(|x| x.eq_ignore_ascii_case(n));
    let (app, pay, start, end) = (c("AppId"), c("Payload"), c("StartTime"), c("EndTime"));
    let g = |v: &[crate::sqlite::Val], i: Option<usize>| i.and_then(|i| v.get(i)).and_then(|x| x.as_str()).unwrap_or("").to_string();
    db.scan(t.root, |_, v| {
        let (a, p) = (g(&v, app), g(&v, pay));
        let mut names = Vec::new();
        if let Ok(serde_json::Value::Array(l)) = serde_json::from_str(&a) {
            for x in &l {
                if let Some(s) = x.get("application").and_then(|s| s.as_str()) {
                    let s = super::reg::known_folder(s);
                    if !names.contains(&s) {
                        names.push(s);
                    }
                }
            }
        }
        let mut msg = format!("Windows Timeline: {}", names.join(", "));
        if let Ok(serde_json::Value::Object(m)) = serde_json::from_str(&p) {
            for k in ["displayText", "description", "appDisplayName", "contentUri", "activationUri"] {
                if let Some(s) = m.get(k).and_then(|s| s.as_str()).filter(|s| !s.is_empty()) {
                    msg.push_str(&format!(" {}: {}", k, s));
                }
            }
        }
        for (i, d) in [(start, "Start Time"), (end, "End Time")] {
            let t = i.and_then(|i| v.get(i)).and_then(|x| x.as_i64()).unwrap_or(0);
            if t > 0 {
                out.push(NRec::new("windows:timeline:generic", t * 1_000_000, d, msg.clone()));
            }
        }
        true
    })
    .map_err(|e| e.to_string())?;
    Ok(String::new())
}

// ---------------------------------------------------------------- SRUM and UAL

pub fn srum(src: &Src, ctx: &Ctx, out: &mut Vec<NRec>) -> Result<String, String> {
    let db = Db::open(src.clone())?;
    let mut ids: HashMap<i64, String> = HashMap::new();
    let mut sids: HashMap<i64, String> = HashMap::new();
    let map = db.table("SruDbIdMapTable").ok_or("it has no ID map table")?;
    db.rows(map, &["IdType", "IdIndex", "IdBlob"], &mut |v| {
        let i = v[1].int();
        if v[0].int() == 3 {
            sids.insert(i, super::reg::sid_text(v[2].bytes()));
        } else {
            ids.insert(i, utf16z(v[2].bytes()));
        }
        true
    });
    let tables: [(&str, &str, [&str; 6]); 2] = [
        ("{973F5D5C-1D90-4944-BE8E-24B94231A174}", "network", ["TimeStamp", "AppId", "UserId", "BytesSent", "BytesRecvd", ""]),
        ("{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}", "application", ["TimeStamp", "AppId", "UserId", "ForegroundCycleTime", "ForegroundBytesRead", "ForegroundBytesWritten"]),
    ];
    for (name, what, cols) in tables {
        let Some(t) = db.table(name) else { continue };
        // one record per program, user and day: SRUM writes a row every hour
        let mut days: BTreeMap<(i64, i64, i64), (i64, i64, u64, i64, i64)> = BTreeMap::new();
        db.rows(t, &cols, &mut |v| {
            let ts = v[0].time();
            let app = v[1].int();
            let Some(p) = ids.get(&app) else { return true };
            if ts == NO_TS || !super::hunt::known_tool(&p.to_ascii_lowercase()) {
                return true;
            }
            let e = days.entry((app, v[2].int(), ts.div_euclid(86_400_000_000))).or_insert((ts, ts, 0, 0, 0));
            e.0 = e.0.min(ts);
            e.1 = e.1.max(ts);
            e.2 += 1;
            if what == "network" {
                e.3 += v[3].int();
                e.4 += v[4].int();
            }
            true
        });
        for ((app, user, _), (a, z, n, sent, recv)) in days {
            let sid = sids.get(&user).cloned().unwrap_or_default();
            let p = &ids[&app];
            let mut m = format!("Application: {} SID: {}", p, sid);
            if what == "network" {
                m.push_str(&format!(" sent {} received {}", human_bytes(sent.max(0) as u64), human_bytes(recv.max(0) as u64)));
            }
            m.push_str(&format!(" ({} hourly entries, last at {})", n, fmt_ts(z)));
            let mut r = NRec::new(if what == "network" { "windows:srum:network_usage" } else { "windows:srum:application_usage" }, a, "SRUM entry written (program ran in the hour before)", m);
            r.user(&ctx.user_of(&sid)).attr("application", p).attr("sid", &sid);
            if what == "network" {
                r.attr("bytes_sent", sent.to_string()).attr("bytes_received", recv.to_string());
            }
            out.push(r);
        }
    }
    Ok(db_note(&db))
}

fn db_note(db: &Db) -> String {
    let mut n = String::new();
    if db.dirty {
        n.push_str("the database was not closed cleanly (copied while in use): its last minutes can be missing");
    }
    if db.bad_pages.get() > 0 {
        n.push_str(&format!("{}{} damaged page(s) skipped", if n.is_empty() { "" } else { "; " }, db.bad_pages.get()));
    }
    n
}

const ROLES: &[(&str, &str)] = &[
    ("{10A9226F-50EE-49D8-A393-9A501D47CE04}", "File Server"),
    ("{AD495FC3-0EAA-413D-BA7D-8B13FA7EC598}", "Active Directory Domain Services"),
    ("{D8DC1C8E-EA13-49CE-9A68-C9DCA8DB8B33}", "Windows Server Update Services"),
    ("{48EED6B2-9CDC-4358-B5A5-8DEA3B2F3F6A}", "DHCP Server"),
    ("{C50FCC83-BC8D-4DF5-8A3D-89D7F80F074B}", "Active Directory Certificate Services"),
    ("{7FB09BD3-7FE6-435E-8348-7D8AEFB6CEA3}", "Print and Document Services"),
    ("{952285D9-EDB7-4B6B-9D85-0C09E3DA0BBD}", "Remote Access"),
    ("{BD7F7C0D-7C36-4721-AFA8-0BA700E26D9E}", "SQL Server Database Engine"),
];

/// Role names of a server, from SystemIdentity.mdb.
pub fn ual_roles(src: &Src) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Ok(db) = Db::open(src.clone()) {
        if let Some(t) = db.table("ROLE_IDS") {
            db.rows(t, &["RoleGuid", "RoleName"], &mut |v| {
                m.insert(guid(v[0].bytes()), v[1].text());
                true
            });
        }
    }
    m
}

fn addr(b: &[u8]) -> String {
    match b.len() {
        4 => format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            let ip = std::net::Ipv6Addr::from(a);
            ip.to_ipv4_mapped().map(|v| v.to_string()).unwrap_or_else(|| ip.to_string())
        }
        _ => String::new(),
    }
}

pub fn ual(src: &Src, ctx: &Ctx, out: &mut Vec<NRec>) -> Result<String, String> {
    let db = Db::open(src.clone())?;
    if let Some(t) = db.table("CLIENTS") {
        db.rows(t, &["RoleGuid", "TotalAccesses", "InsertDate", "LastAccess", "Address", "AuthenticatedUserName", "ClientName"], &mut |v| {
            let g = guid(v[0].bytes());
            let role = ctx.roles.get(&g).cloned().or_else(|| ROLES.iter().find(|r| r.0 == g).map(|r| r.1.to_string())).unwrap_or(g);
            let (ip, user) = (addr(v[4].bytes()), v[5].text());
            let m = format!("Authenticated username: {} Source IP address: {} Service name: {} Accesses: {} First: {} Last: {}", user, ip, role, v[1].int(), fmt_ts(v[2].time()), fmt_ts(v[3].time()));
            for (t, d) in [(v[2].time(), "First access of the year"), (v[3].time(), "Last access of the year")] {
                if t != NO_TS && (d.starts_with("First") || v[2].time() != v[3].time()) {
                    let mut r = NRec::new("windows:user_access_logging:clients", t, d, m.clone());
                    r.attr("authenticated_username", &user).attr("source_ip_address", &ip).attr("role_name", &role).attr("access_count", v[1].int().to_string()).attr("client_name", v[6].text());
                    out.push(r);
                }
            }
            true
        });
    }
    if let Some(t) = db.table("DNS") {
        db.rows(t, &["LastSeen", "Address", "HostName"], &mut |v| {
            let (ip, h) = (v[1].text(), v[2].text());
            if !ip.is_empty() && !h.is_empty() {
                let mut r = NRec::new("lt:ual:dns", v[0].time(), "Last Seen Time", format!("DNS name seen by User Access Logging: {} = {}", ip, h));
                r.attr("ip", &ip).attr("host", &h);
                out.push(r);
            }
            true
        });
    }
    let _ = Val::Null;
    Ok(db_note(&db))
}

// ---------------------------------------------------------------- RDP client files

fn rdp_file(b: &[u8], m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    let t = text(b);
    let mut kv: HashMap<String, String> = HashMap::new();
    for l in t.lines() {
        let mut p = l.trim().splitn(3, ':');
        if let (Some(k), Some(_), Some(v)) = (p.next(), p.next(), p.next()) {
            kv.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    if kv.is_empty() || m.path.ends_with(" (deleted)") && !kv.contains_key("full address") {
        return Err("no settings found in it".into());
    }
    let g = |k: &str| kv.get(k).cloned().unwrap_or_default();
    let server = [g("full address"), g("alternate full address")].into_iter().find(|s| !s.is_empty()).unwrap_or_default();
    let mut msg = format!("RDP connection file: server {} user {}", if server.is_empty() { "(none)" } else { &server }, g("username"));
    let mut r = NRec::new("lt:rdp:file", m.modified, "File last written", String::new());
    r.user(&user_in(m.path)).attr("server", &server).attr("remote_user", g("username")).attr("domain", g("domain")).attr("path", m.path);
    if !g("gatewayhostname").is_empty() {
        r.attr("gateway", g("gatewayhostname"));
        msg.push_str(&format!(" gateway {}", g("gatewayhostname")));
    }
    let drives = g("drivestoredirect");
    if !drives.is_empty() || g("redirectdrives") == "1" {
        r.attr("drives", if drives.is_empty() { "all" } else { &drives });
        msg.push_str(&format!(" drives shared with the server: {}", if drives.is_empty() || drives == "*" { "all" } else { &drives }));
    }
    for (k, a) in [("remoteapplicationprogram", "remote_app"), ("alternate shell", "start_program")] {
        if !g(k).is_empty() {
            r.attr(a, g(k));
            msg.push_str(&format!(" {}: {}", k, g(k)));
        }
    }
    if !g("password 51").is_empty() {
        r.attr("saved_password", "yes");
        msg.push_str(" (password saved in the file)");
    }
    if !g("signature").is_empty() {
        r.attr("signed", "yes");
        msg.push_str(" (signed)");
    }
    r.msg = msg;
    if m.created != NO_TS && m.created != m.modified {
        let mut c = r.clone();
        c.ts = m.created;
        c.desc = "File created";
        out.push(c);
    }
    out.push(r);
    Ok(())
}

/// Tiles of an RDP 8+ bitmap cache: width, height, offset of the BGRX pixels.
pub fn cache_tiles(b: &[u8]) -> Vec<(u16, u16, usize)> {
    let mut v = Vec::new();
    if !b.starts_with(b"RDP8bmp\0") {
        return v;
    }
    let mut p = 12;
    while p + 12 <= b.len() {
        let (w, h) = (le16(b, p + 8), le16(b, p + 10));
        let n = w as usize * h as usize * 4;
        if n == 0 || w > 64 || h > 64 || p + 12 + n > b.len() {
            break;
        }
        v.push((w, h, p + 12));
        p += 12 + n;
    }
    v
}

fn rdp_cache(b: &[u8], m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    let user = user_in(m.path);
    let n = cache_tiles(b).len();
    let name = m.path.rsplit(['\\', '/']).next().unwrap_or("");
    if n == 0 && b.len() < 1000 {
        return Ok(());
    }
    let what = if n > 0 { format!("{} screen tiles of remote sessions", n) } else { format!("{} of cached remote screen content", human_bytes(b.len() as u64)) };
    for (t, d) in [(m.created, "Cache file created"), (m.modified, "Cache file last written (end of an outgoing RDP session)")] {
        if t == NO_TS || (d.starts_with("Cache file created") && m.created == m.modified) {
            continue;
        }
        let mut r = NRec::new("lt:rdp:cache", t, d, format!("RDP bitmap cache {}: {}", name, what));
        r.user(&user).attr("tiles", n.to_string()).attr("path", m.path);
        out.push(r);
    }
    Ok(())
}

// ---------------------------------------------------------------- tasks, PowerShell

fn tag<'a>(x: &'a str, t: &str) -> &'a str {
    let o = format!("<{}>", t);
    x.find(&o).map(|p| &x[p + o.len()..]).and_then(|r| r.find("</").map(|e| &r[..e])).unwrap_or("").trim()
}

fn unxml(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn task(b: &[u8], m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    let x = text(b);
    if !x.contains("<Task") {
        return Ok(());
    }
    let mut act = Vec::new();
    for e in x.split("<Exec>").skip(1) {
        act.push(unxml(&format!("{} {}", tag(e, "Command"), tag(e, "Arguments"))).trim().to_string());
    }
    let low = m.path.to_ascii_lowercase();
    let name = low.find("\\system32\\tasks").map(|p| m.path[p + 15..].to_string()).unwrap_or_else(|| m.path.to_string());
    let name = name.trim_start_matches("_Migrated").to_string();
    let reg = parse_iso(tag(&x, "Date")).unwrap_or(NO_TS);
    let msg = format!("Task: {} Action: {} Author: {} Run as: {}", name, act.join(" ; "), unxml(tag(&x, "Author")), unxml(tag(&x, "UserId")));
    let mut r = NRec::new("lt:task:file", if m.created != NO_TS { m.created } else { m.modified }, if m.created != NO_TS { "Task file created" } else { "Task file last written" }, msg);
    r.attr("name", name).attr("action", act.join(" ; ")).attr("author", unxml(tag(&x, "Author"))).attr("run_as", unxml(tag(&x, "UserId")));
    if reg != NO_TS {
        r.attr("registration_date", fmt_ts(reg));
    }
    out.push(r);
    Ok(())
}

fn job(b: &[u8], m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    let mut p = 70;
    let mut s = Vec::new();
    for _ in 0..5 {
        let n = le16(b, p) as usize * 2;
        let Some(t) = b.get(p + 2..p + 2 + n) else { break };
        s.push(utf16(t).trim_end_matches('\0').to_string());
        p += 2 + n;
    }
    if s.is_empty() {
        return Err("not a task file".into());
    }
    let g = |i: usize| s.get(i).cloned().unwrap_or_default();
    let name = m.path.rsplit(['\\', '/']).next().unwrap_or("").to_string();
    let act = format!("{} {}", g(0), g(1)).trim().to_string();
    let mut r = NRec::new("lt:task:file", if m.created != NO_TS { m.created } else { m.modified }, "Task file created", format!("Task: {} Action: {} Author: {}", name, act, g(3)));
    r.attr("name", name).attr("action", act).attr("author", g(3));
    out.push(r);
    Ok(())
}

fn history(b: &[u8], m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    let user = user_in(m.path);
    let mut n = 0u64;
    let mut cmd = String::new();
    for l in text(b).lines() {
        n += 1;
        // a command over several lines continues with a backtick
        cmd.push_str(l.trim_end_matches('`'));
        if l.ends_with('`') {
            cmd.push(' ');
            continue;
        }
        let c = std::mem::take(&mut cmd);
        if !c.trim().is_empty() {
            let mut r = NRec::new("powershell:console_history", m.modified, "History file last written (each command's own time is not recorded)", c);
            r.user(&user).at_line(n);
            out.push(r);
        }
    }
    Ok(())
}

fn transcript(b: &[u8], m: &FileMeta, ctx: &Ctx, out: &mut Vec<NRec>) -> Res {
    let t = text(b);
    let mut user = user_in(m.path);
    let mut ts = m.created;
    for (i, l) in t.lines().enumerate() {
        if let Some(d) = l.strip_prefix("Start time: ") {
            let d = d.trim();
            if d.len() == 14 && d.bytes().all(|c| c.is_ascii_digit()) {
                if let Some(x) = parse_iso(&format!("{}-{}-{} {}:{}:{}", &d[..4], &d[4..6], &d[6..8], &d[8..10], &d[10..12], &d[12..])) {
                    ts = ctx.utc(x);
                }
            }
        } else if let Some(u) = l.strip_prefix("Username: ") {
            user = u.trim().to_string();
        }
        let cmd = if l.starts_with("PS ") { l.split_once('>').map(|x| x.1) } else { l.strip_prefix("Host Application: ") };
        if let Some(c) = cmd.map(|c| c.trim()).filter(|c| !c.is_empty()) {
            let mut r = NRec::new("powershell:transcript", ts, "Transcript started", c.to_string());
            r.user(&user).at_line(i as u64 + 1);
            out.push(r);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- network, SSH, remote access tools

fn fwlog(b: &[u8], ctx: &Ctx, out: &mut Vec<NRec>) -> Res {
    let mut cols: Vec<String> = "date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path".split(' ').map(|s| s.to_string()).collect();
    let mut local = true;
    for (i, l) in text(b).lines().enumerate() {
        if let Some(f) = l.strip_prefix("#Fields:") {
            cols = f.split_whitespace().map(|s| s.to_string()).collect();
            continue;
        }
        if let Some(f) = l.strip_prefix("#Time Format:") {
            local = !f.to_ascii_lowercase().contains("utc");
            continue;
        }
        if l.starts_with('#') || l.is_empty() {
            continue;
        }
        let v: Vec<&str> = l.split(' ').collect();
        let g = |n: &str| cols.iter().position(|c| c == n).and_then(|i| v.get(i)).copied().unwrap_or("");
        let port = g("dst-port");
        if !matches!(port, "3389" | "22" | "5985" | "5986" | "5900" | "5901" | "5902" | "5903" | "5938" | "7070" | "23") {
            continue;
        }
        let Some(t) = parse_iso(&format!("{} {}", g("date"), g("time"))) else { continue };
        let m = format!("{} {} {} From: {} :{} > {} :{}", g("action"), g("protocol"), g("path"), g("src-ip"), g("src-port"), g("dst-ip"), port);
        let mut r = NRec::new("windows:firewall_log:entry", if local { ctx.utc(t) } else { t }, "Last Written Time", m);
        r.at_line(i as u64 + 1).attr("line", l);
        out.push(r);
    }
    Ok(())
}

fn known_hosts(b: &[u8], m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    let user = user_in(m.path);
    let mut hashed = 0;
    for (i, l) in text(b).lines().enumerate() {
        let h = l.split_whitespace().find(|s| !s.starts_with('@')).unwrap_or("");
        if h.is_empty() || h.starts_with('#') {
            continue;
        }
        if h.starts_with("|1|") {
            hashed += 1;
            continue;
        }
        let first = h.split(',').next().unwrap_or(h);
        let server = first.trim_start_matches('[').split(']').next().unwrap_or(first);
        let mut r = NRec::new("lt:ssh:known_host", m.modified, "known_hosts last written", format!("SSH server known to this user: {}", h));
        r.user(&user).at_line(i as u64 + 1).attr("server", server).attr("entry", h).attr("path", m.path);
        out.push(r);
    }
    if hashed > 0 {
        let mut r = NRec::new("lt:ssh:known_host", m.modified, "known_hosts last written", format!("{} SSH server(s) known to this user, names hashed", hashed));
        r.user(&user).attr("path", m.path);
        out.push(r);
    }
    Ok(())
}

fn auth_keys(b: &[u8], m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    for (i, l) in text(b).lines().enumerate() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let Some(k) = f.iter().position(|s| s.starts_with("ssh-") || s.starts_with("ecdsa-") || s.starts_with("sk-")) else { continue };
        let c = f[(k + 2).min(f.len())..].join(" ");
        let mut r = NRec::new("lt:ssh:authorized_key", m.modified, "File last written", format!("SSH key accepted for logon: {} {}", f[k], c));
        r.user(&user_in(m.path)).at_line(i as u64 + 1).attr("comment", c).attr("path", m.path);
        out.push(r);
    }
    Ok(())
}

fn sshd_log(b: &[u8], ctx: &Ctx, out: &mut Vec<NRec>) -> Res {
    for (i, l) in text(b).lines().enumerate() {
        // "1234 2024-05-01 10:11:12.345 Accepted password for bob from 10.0.0.5 port 50000 ssh2"
        let Some((_, r)) = l.split_once(' ') else { continue };
        let Some(t) = r.get(..23).and_then(parse_iso) else { continue };
        out.push(NRec::new("syslog:line", ctx.utc(t), "Log entry", format!("sshd: {}", r[23..].trim())));
        out.last_mut().unwrap().at_line(i as u64 + 1);
    }
    Ok(())
}

/// "24-12-2023 10:11:12" (UTC)
fn dmy(s: &str) -> Option<i64> {
    let s = s.trim();
    let (d, t) = s.split_once(' ')?;
    let p: Vec<&str> = d.split('-').collect();
    if p.len() != 3 {
        return None;
    }
    parse_iso(&format!("{}-{}-{} {}", p[2], p[1], p[0], t))
}

fn teamviewer(b: &[u8], incoming: bool, out: &mut Vec<NRec>) -> Res {
    for (i, l) in text(b).lines().enumerate() {
        let f: Vec<&str> = l.split('\t').map(|s| s.trim()).collect();
        let k = if incoming { 2 } else { 1 };
        let Some(t) = f.get(k).and_then(|s| dmy(s)) else { continue };
        let end = f.get(k + 1).and_then(|s| dmy(s)).unwrap_or(NO_TS);
        let g = |i: usize| f.get(i).copied().unwrap_or("");
        let side = if incoming { "Source" } else { "Destination" };
        let m = format!("{} TeamViewer identifier: {} {} Local account: {} Connection type: {} until {}", side, g(0), if incoming { format!("Display name: {}", g(1)) } else { String::new() }, g(k + 2), g(k + 3), fmt_ts(end));
        let mut r = NRec::new(if incoming { "teamviewer:connections_incoming:entry" } else { "teamviewer:connections_outgoing:entry" }, t, "Start Time", m);
        r.at_line(i as u64 + 1).attr("local_account", g(k + 2)).attr(if incoming { "source_identifier" } else { "destination_identifier" }, g(0));
        if incoming {
            r.attr("display_name", g(1));
        }
        out.push(r);
    }
    Ok(())
}

fn between<'a>(s: &'a str, a: &str, stop: &[char]) -> Option<&'a str> {
    let p = s.find(a)? + a.len();
    let r = &s[p..];
    let v = r[..r.find(stop).unwrap_or(r.len())].trim();
    (!v.is_empty()).then_some(v)
}

fn anydesk(b: &[u8], m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    let user = user_in(m.path);
    for (i, l) in text(b).lines().enumerate() {
        let n = i as u64 + 1;
        if l.starts_with("Incoming") {
            // connection_trace.txt: "Incoming  2023-05-01, 10:11  User  123456789  123456789"
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 5 {
                let t = parse_iso(&format!("{} {}:00", f[1].trim_end_matches(','), f[2])).unwrap_or(NO_TS);
                let mut r = NRec::new("lt:anydesk", t, "Connection Time", format!("AnyDesk incoming session accepted by {} from ID {}", f[3], f[4]));
                r.user(&user).at_line(n).attr("event", "incoming").attr("remote_id", f[4]).attr("accepted_by", f[3]);
                out.push(r);
            }
            continue;
        }
        let Some(p) = l.find(" 20").filter(|p| *p < 16) else { continue };
        let Some(t) = l.get(p + 1..p + 24).and_then(parse_iso) else { continue };
        let body = l.split_once(" - ").map(|x| x.1).unwrap_or("").trim();
        let mut r = NRec::new("lt:anydesk", t, "Log entry (UTC)", format!("AnyDesk: {}", body));
        r.user(&user).at_line(n);
        if let Some(a) = between(l, "Logged in from ", &[' ']) {
            r.attr("event", "login").attr("remote_ip", a.rsplit_once(':').map(|x| x.0).unwrap_or(a));
        } else if l.contains("Incoming session request: ") {
            r.attr("event", "incoming").attr("remote_id", between(l, "(", &[')']).unwrap_or(""));
            r.attr("remote_name", between(l, "Incoming session request: ", &['(']).unwrap_or(""));
        } else if let Some(a) = between(l, "Client-ID: ", &[' ', '.']).filter(|_| l.contains("any_socket")) {
            // the same words with "New user data" are this computer's own ID
            r.attr("event", "client").attr("remote_id", a);
        } else if l.contains("Connecting to \"") || l.contains("Connecting to '") {
            r.attr("event", "outgoing").attr("remote_id", between(l, "Connecting to ", &['.', ' ']).unwrap_or("").trim_matches(['"', '\'']));
        } else if l.contains("app.prepare_task - Preparing files in") || l.contains("app.local_file_transfer") {
            r.attr("event", "files");
        } else {
            continue;
        }
        out.push(r);
    }
    Ok(())
}

/// ConnectionLog.log: "09-03-26 08:15:30|out|300|123456789" (day-month-year, local time on a
/// 12-hour clock without AM/PM, direction, length in seconds, ID of the other computer).
fn ultraviewer(b: &[u8], ctx: &Ctx, out: &mut Vec<NRec>) -> Res {
    for (i, l) in text(b).lines().enumerate() {
        let f: Vec<&str> = l.trim().split('|').collect();
        if f.len() < 4 || !(f[1].eq_ignore_ascii_case("in") || f[1].eq_ignore_ascii_case("out")) {
            continue;
        }
        let d: Vec<&str> = f[0].split(['-', '/', ' ']).collect();
        if d.len() < 4 || !d[..3].iter().all(|x| x.len() >= 2 && x.bytes().all(|c| c.is_ascii_digit())) {
            continue;
        }
        let year = if d[2].len() == 2 { format!("20{}", d[2]) } else { d[2].to_string() };
        let t = ctx.utc(parse_iso(&format!("{}-{}-{} {}", year, d[1], d[0], d[3])).unwrap_or(NO_TS));
        let inc = f[1].eq_ignore_ascii_case("in");
        let mut r = NRec::new("lt:ultraviewer", t, "Session start (local time without AM/PM)", format!("UltraViewer {} session with ID {}, {} seconds", if inc { "incoming" } else { "outgoing" }, f[3], f[2]));
        r.at_line(i as u64 + 1).attr("event", if inc { "incoming" } else { "outgoing" }).attr("remote_id", f[3]).attr("seconds", f[2]);
        out.push(r);
    }
    Ok(())
}

fn rustdesk(b: &[u8], out: &mut Vec<NRec>) -> Res {
    for (i, l) in text(b).lines().enumerate() {
        let low = l.to_ascii_lowercase();
        if !(low.contains("connection") && low.contains(" from ")) {
            continue;
        }
        let Some(a) = low.split(" from ").nth(1).map(|s| s.split_whitespace().next().unwrap_or("").trim_matches(['"', ',', '['])) else { continue };
        let ip = crate::util::norm_ip(a.rsplit_once(':').map(|x| x.0).unwrap_or(a).trim_end_matches(']'));
        if ip.is_empty() {
            continue;
        }
        let t = l.trim_start_matches('[').get(..19).and_then(parse_iso).unwrap_or(NO_TS);
        // "[2024-05-01 10:11:12.123456 +02:00]"
        let off = l.split(']').next().and_then(|h| h.rsplit(' ').next()).unwrap_or("");
        let t = crate::tz::local_to_utc(off.as_bytes(), t).unwrap_or(t);
        let mut r = NRec::new("lt:rustdesk", t, "Log entry", l.trim().to_string());
        r.at_line(i as u64 + 1).attr("remote_ip", ip);
        out.push(r);
    }
    Ok(())
}

/// Servers saved by other clients: RDCMan, mRemoteNG, WinSCP, FileZilla, MobaXterm.
fn conn_file(b: &[u8], m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    let t = text(b);
    let name = m.path.rsplit(['\\', '/']).next().unwrap_or("").to_ascii_lowercase();
    let mut add = |prog: &'static str, proto: &str, server: &str, user: &str, line: usize| {
        let s = unxml(server.trim());
        if !s.is_empty() {
            let mut r = NRec::new("lt:conn:saved", m.modified, "File last written", format!("Server saved in {}: {} ({}) user {}", prog, s, proto, user));
            r.user(&user_in(m.path)).at_line(line as u64 + 1).attr("server", s).attr("protocol", proto).attr("program", prog).attr("remote_user", unxml(user)).attr("path", m.path);
            out.push(r);
        }
    };
    if name.ends_with(".rdg") {
        for s in t.split("<server>").skip(1) {
            let s = s.split("</server>").next().unwrap_or(s);
            add("Remote Desktop Connection Manager", "RDP", tag(s, "name"), tag(s, "userName"), 0);
        }
    } else if name == "confcons.xml" {
        for (i, s) in t.split("<Node ").enumerate().skip(1) {
            let a = |k: &str| between(s, &format!(" {}=\"", k), &['"']).unwrap_or("").to_string();
            add("mRemoteNG", &a("Protocol"), &a("Hostname"), &a("Username"), i);
        }
    } else if name == "winscp.ini" {
        let (mut user, mut host) = (String::new(), String::new());
        for (i, l) in t.lines().chain(["["]).enumerate() {
            if l.starts_with('[') {
                add("WinSCP", "SSH", &std::mem::take(&mut host), &std::mem::take(&mut user), i);
            } else if let Some(h) = l.strip_prefix("HostName=") {
                host = h.into();
            } else if let Some(u) = l.strip_prefix("UserName=") {
                user = u.into();
            }
        }
    } else if name == "mobaxterm.ini" {
        for (i, l) in t.lines().enumerate() {
            // name=#109#0%host%22%user%…  (109 = SSH, 91 = RDP)
            if let Some((_, r)) = l.split_once('#') {
                let f: Vec<&str> = r.split('%').collect();
                if f.len() > 3 {
                    let proto = if r.starts_with("109#") {
                        "SSH"
                    } else if r.starts_with("91#") {
                        "RDP"
                    } else {
                        continue;
                    };
                    add("MobaXterm", proto, f[1], f[3], i);
                }
            }
        }
    } else {
        for s in t.split("<Server").skip(1) {
            add("FileZilla", if tag(s, "Protocol") == "1" { "SSH" } else { "FTP" }, tag(s, "Host"), tag(s, "User"), 0);
        }
    }
    Ok(())
}

fn recycled(b: &[u8], m: &FileMeta, out: &mut Vec<NRec>) -> Res {
    let v = le64(b, 0);
    let p = match v {
        1 => utf16z(b.get(24..).unwrap_or(&[])),
        2 => utf16z(b.get(28..).unwrap_or(&[])),
        _ => return Err("not a Recycle Bin entry".into()),
    };
    let sid = m.path.split(['\\', '/']).find(|s| s.starts_with("S-1-")).unwrap_or("").to_string();
    let mut r = NRec::new("lt:recycled", ft(le64(b, 16)), "Deleted Time", format!("{} ({} bytes)", p, le64(b, 8)));
    r.attr("path", p).attr("sid", sid);
    out.push(r);
    let _ = le32;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn meta(p: &str) -> FileMeta<'_> {
        FileMeta { path: p, modified: 1_700_000_000_000_000, created: NO_TS }
    }
    fn one(k: Kind, b: &[u8], p: &str) -> Vec<NRec> {
        let mut o = Vec::new();
        parse(k, b, &meta(p), &Ctx::default(), &mut o).unwrap();
        o
    }
    fn a(r: &NRec, k: &str) -> String {
        r.attrs.iter().find(|x| x.0 == k).map(|x| x.1.clone()).unwrap_or_default()
    }
    #[test]
    fn rdp() {
        let s = "full address:s:srv01.corp.example:3390\r\nusername:s:CORP\\alice\r\ndrivestoredirect:s:*\r\ngatewayhostname:s:gw.example\r\n";
        let mut u = vec![0xff, 0xfe];
        u.extend(s.encode_utf16().flat_map(|c| c.to_le_bytes()));
        for b in [u, s.as_bytes().to_vec()] {
            let r = one(Kind::RdpFile, &b, "\\Users\\bob\\Desktop\\a.rdp");
            assert_eq!((a(&r[0], "server").as_str(), a(&r[0], "drives").as_str(), r[0].user.as_str()), ("srv01.corp.example:3390", "*", "bob"));
        }
    }
    #[test]
    fn remote_tools() {
        let r = one(Kind::TvIn, b"123456789\tHELPDESK\t24-12-2023 10:11:12\t24-12-2023 10:20:00\tbob\tRemoteControl\t{x}\r\n", "x");
        assert_eq!(r[0].ts, parse_iso("2023-12-24 10:11:12").unwrap());
        let r = one(
            Kind::AnyDesk,
            b"   info 2023-05-01 10:11:12.345       gsvc   4628   3528    7           anynet.any_socket - Logged in from 203.0.113.9:51820 on relay 9a5f.\n",
            "\\ProgramData\\AnyDesk\\ad_svc.trace",
        );
        assert_eq!(a(&r[0], "remote_ip"), "203.0.113.9");
        let r = one(Kind::UltraViewer, b"09-03-26 08:15:30|out|300|123456789\r\nbad line\r\n03-07-2025 01:02:03|in|60|987654321\r\n", "\\Program Files (x86)\\UltraViewer\\ConnectionLog.log");
        assert_eq!((r.len(), r[0].ts, a(&r[0], "event").as_str(), a(&r[1], "event").as_str()), (2, parse_iso("2026-03-09 08:15:30").unwrap(), "outgoing", "incoming"));
        let r = one(Kind::KnownHosts, b"[10.1.1.5]:2222 ssh-ed25519 AAAA\nsrv,10.1.1.6 ssh-rsa AAAA\n|1|x|y ssh-rsa A\n", "/Users/bob/.ssh/known_hosts");
        assert_eq!((a(&r[0], "server").as_str(), a(&r[1], "server").as_str(), r.len()), ("10.1.1.5", "srv", 3));
    }
    #[test]
    fn redirector_paths() {
        assert_eq!(unc_of("\\DEVICE\\MUP\\TSCLIENT\\C\\TOOLS\\A.EXE").as_deref(), Some("\\\\TSCLIENT\\C\\TOOLS\\A.EXE"));
        assert_eq!(unc_of("\\DEVICE\\MUP\\;LANMANREDIRECTOR\\;Z:00001\\FS01\\DATA\\A.EXE").as_deref(), Some("\\\\FS01\\DATA\\A.EXE"));
        assert_eq!(unc_of("\\VOLUME{01}\\WINDOWS\\A.EXE"), None);
    }
}
