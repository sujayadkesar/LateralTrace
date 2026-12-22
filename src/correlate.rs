//! Cross-record correlation: host attribution, aggregation, logon sessions,
//! brute force / spraying, kerberoasting, inferred execution sources, graph
//! edges, pivot chains, summaries. All steps are deterministic.

use crate::model::*;
use crate::rules::Out;
use crate::util::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub struct Options {
    pub max_per_rule: usize,
    /// A pivot-chain hop must start within this long after the previous hop arrived (0 = no limit).
    pub chain_window_us: i64,
}

#[derive(Clone, Debug)]
pub struct Session {
    pub id: u32,
    pub host: String,
    pub logon_id: u64,
    pub user: String,
    pub domain: String,
    pub src_ip: String,
    pub src_host: String,
    pub logon_type: u8,
    pub kind: &'static str,
    pub start: i64,
    pub end: i64,
    pub admin: bool,
    pub logon_fid: u32,
    pub events: Vec<u32>,
    pub procs: Vec<u32>,
}

#[derive(Clone, Debug)]
pub struct Edge {
    pub id: u32,
    pub src: String,
    pub dst: String,
    pub method: &'static str,
    pub n_ok: u64,
    pub n_fail: u64,
    pub n_other: u64,
    pub first: i64,
    pub last: i64,
    pub users: BTreeMap<String, u64>,
    pub fids: Vec<u32>,
    pub sev: u8,
    pub inferred_only: bool,
    /// (ts, fid) of successful / neutral events, sorted
    pub ok_times: Vec<(i64, u32)>,
    /// only saved settings name this target (a session in WinSCP, a server list ...): it was
    /// meant to be reached from here, nothing shows that it was
    pub saved_only: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Node {
    pub id: String,
    pub label: String,
    pub kind: &'static str,
    pub external: bool,
    pub roles: BTreeSet<String>,
    pub first: i64,
    pub last: i64,
    pub sev: u8,
    pub aliases: BTreeSet<String>,
    pub findings: u64,
}

#[derive(Clone, Debug)]
pub struct Resolution {
    pub ip: String,
    pub names: Vec<(String, u64)>,
    pub refs: Vec<u32>,
    /// "evidence" (events naming both), "interface" (the host's own registry configuration)
    /// or "time" (several names over time: resolved per event by the nearest observation)
    pub how: &'static str,
}

/// An analysed host's own address or default gateway (registry interface configuration).
#[derive(Clone, Debug)]
pub struct HostTz {
    pub host: String,
    pub name: String,
    pub bias: Option<i32>,
    pub source: &'static str,
}

#[derive(Clone, Debug)]
pub struct NetAddr {
    pub ip: String,
    pub host: String,
    pub kind: &'static str,
    pub first: i64,
    pub last: i64,
}

#[derive(Clone, Debug)]
pub struct ChainStep {
    pub edge: u32,
    pub ts: i64,
    pub fid: u32,
}

#[derive(Clone, Debug)]
pub struct Chain {
    pub steps: Vec<ChainStep>,
    pub score: i64,
}

#[derive(Clone, Debug, Default)]
pub struct HostSum {
    pub name: String,
    pub aliases: BTreeSet<String>,
    pub first: i64,
    pub last: i64,
    pub in_sources: BTreeMap<String, u64>,
    pub out_targets: BTreeMap<String, u64>,
    pub in_methods: BTreeMap<String, u64>,
    pub out_methods: BTreeMap<String, u64>,
    pub accounts: BTreeMap<String, u64>,
    pub sev_counts: [u64; 5],
    pub roles: BTreeSet<String>,
    pub files: BTreeSet<u32>,
    pub top: Vec<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct AcctSum {
    pub name: String,
    pub hosts: BTreeMap<String, u64>,
    pub sources: BTreeMap<String, u64>,
    pub methods: BTreeMap<String, u64>,
    pub first: i64,
    pub last: i64,
    pub ok: u64,
    pub fail: u64,
    pub admin: bool,
    pub created: bool,
    pub priv_group: bool,
    pub sev: u8,
    pub sample: Vec<u32>,
}

pub struct Analysis {
    pub files: Vec<FileInfo>,
    pub findings: Vec<Finding>,
    pub sessions: Vec<Session>,
    pub edges: Vec<Edge>,
    pub nodes: Vec<Node>,
    pub resolutions: Vec<Resolution>,
    pub chains: Vec<Chain>,
    pub hosts: Vec<HostSum>,
    pub accounts: Vec<AcctSum>,
    pub first_access: Option<(u32, &'static str)>,
    pub caps: Vec<(String, usize, usize)>,
    pub chain_window_us: i64,
    pub warnings: Vec<String>,
    pub machine_logons: u64,
    /// findings dropped because plaso wrote the same event-log record more than once
    pub dup_records: u64,
    pub net: Vec<NetAddr>,
    /// each analysed host's configured time zone
    pub tz: Vec<HostTz>,
    pub rows: u64,
    pub min_ts: i64,
    pub max_ts: i64,
    /// where the critical and high findings cluster: from, to, how many, of how many
    pub peak: Option<(i64, i64, usize, usize)>,
}

/// Evidence such as a disk image covers months of ordinary administration; the serious
/// findings usually fall in a few hours of it. `None` when they do not cluster.
fn peak(fs: &[Finding]) -> Option<(i64, i64, usize, usize)> {
    const GAP: i64 = 36 * 3_600_000_000;
    const WEEK: i64 = 7 * 86_400_000_000;
    let real = |f: &&Finding| f.ts != NO_TS && !f.tags.contains(&"file-time") && !f.tags.contains(&"untimed") && !f.tags.contains(&"saved");
    let all: Vec<i64> = fs.iter().filter(real).filter(|f| f.sev >= SEV_MED).map(|f| f.ts).collect();
    let span = all.iter().max()? - all.iter().min()?;
    let mut v: Vec<(i64, u32)> = fs.iter().filter(real).filter(|f| f.sev >= SEV_HIGH).map(|f| (f.ts, if f.sev >= SEV_CRIT { 3 } else { 1 })).collect();
    v.sort_unstable();
    let best = v.chunk_by(|a, b| b.0 - a.0 <= GAP).max_by_key(|c| (c.iter().map(|x| x.1).sum::<u32>(), c[0].0))?;
    let (a, b) = (best[0].0, best[best.len() - 1].0);
    (span > WEEK && (b - a) < span / 4 && best.len() >= 3 && best.len() * 2 >= v.len()).then(|| (a, b, best.len(), fs.iter().filter(|f| f.sev >= SEV_HIGH).count()))
}

fn src_key(f: &Finding) -> String {
    if !f.src_ip.is_empty() {
        f.src_ip.clone()
    } else {
        f.src_host.clone()
    }
}

fn acct_key(user: &str, domain: &str) -> String {
    let u = user.trim();
    if u.is_empty() || u == "-" {
        return String::new();
    }
    let (d2, u2) = split_user(u);
    let dom = if !d2.is_empty() { d2 } else { domain.trim().to_string() };
    let dom = dom.split('.').next().unwrap_or("").to_ascii_uppercase();
    if dom.is_empty() || dom == "-" {
        u2.to_ascii_lowercase()
    } else {
        format!("{}\\{}", dom, u2.to_ascii_lowercase())
    }
}

pub fn correlate(mut files: Vec<FileInfo>, mut out: Out, opts: &Options) -> Analysis {
    let mut warnings = Vec::new();
    // LT_PROFILE=1: time of each step on stderr
    let prof = std::env::var_os("LT_PROFILE").is_some();
    let mut t_lap = std::time::Instant::now();
    let mut lap = |name: &str| {
        if prof {
            eprintln!("[profile] {:<28} {:>9.2} s", name, t_lap.elapsed().as_secs_f64());
            t_lap = std::time::Instant::now();
        }
    };
    // ---- 0. host attribution
    for f in out.findings.iter_mut() {
        // "-" is the placeholder Windows and plaso write for "no value"
        for v in [&mut f.user, &mut f.domain, &mut f.src_host, &mut f.src_ip, &mut f.dst_host, &mut f.dst_ip] {
            if v.trim() == "-" {
                v.clear();
            }
        }
        // "DOMAIN\\user" / "user@domain" in the user field with no separate domain
        if f.user.contains('\\') || (f.domain.is_empty() && f.user.contains('@')) {
            let (d, u) = split_user(&f.user);
            if f.domain.is_empty() || f.domain.eq_ignore_ascii_case(&d) {
                f.domain = d;
                f.user = u;
            }
        }
        let dt = f.domain.trim_end_matches('\\').len();
        f.domain.truncate(dt);
        if f.host.is_empty() || f.host_from_file {
            if let Some(fi) = files.get(f.ev.file as usize) {
                f.host = fi.host.clone();
                f.host_from_file = true;
            }
        }
        if !f.src_host.is_empty() && f.src_host == f.host {
            f.src_host.clear();
        }
        if !f.dst_host.is_empty() && f.dst_host == f.host && f.dir == Dir::Out {
            f.dst_host.clear();
        }
    }
    for p in out.procs.iter_mut() {
        if p.host.is_empty() {
            if let Some(fi) = files.get(p.ev.file as usize) {
                p.host = fi.host.clone();
            }
        }
    }
    lap("before 1. deterministic order");
    // ---- 1. deterministic order
    out.findings.sort_by(|a, b| a.ts.cmp(&b.ts).then(a.ev.file.cmp(&b.ev.file)).then(a.ev.row.cmp(&b.ev.row)).then(a.rule.cmp(b.rule)).then(a.title.cmp(&b.title)));
    lap("before 1b. one event-log record, one find");
    // ---- 1b. one event-log record, one finding: newer plaso versions write every evtx record
    // once per timestamp ("Creation Time" and "Content Modification Time"), and a record
    // recovered from unused space can repeat a live one; either would double every count.
    // The record identity is file + log + provider + event ID + record number + the record's
    // own creation time (when known): a cleared log restarts its record numbers, so an older
    // recovered record can share its number with a different, later event.
    let before = out.findings.len();
    {
        let mut seen: HashSet<(u32, String, &'static str, String, i64)> = HashSet::new();
        out.findings.retain(|f| !f.ev.log_source.contains(" | record ") || seen.insert((f.ev.file, f.ev.log_source.clone(), f.rule, f.title.clone(), f.ev.rec_time)));
        out.procs.sort_by(|a, b| a.ev.file.cmp(&b.ev.file).then(a.ev.row.cmp(&b.ev.row)));
        let mut seen_p: HashSet<(u32, String, i64)> = HashSet::new();
        out.procs.retain(|p| !p.ev.log_source.contains(" | record ") || seen_p.insert((p.ev.file, p.ev.log_source.clone(), p.ev.rec_time)));
    }
    let dup_records = (before - out.findings.len()) as u64;
    if dup_records > 0 {
        warnings.push(format!(
            "{} findings came from event-log records that appear more than once in the input (plaso writes a record once per timestamp type, e.g. Creation Time and Content Modification Time; a record recovered from unused space or kept in a shadow copy can repeat a live one); each record is counted once",
            dup_records
        ));
    }
    lap("before 2. aggregation of artefact duplic");
    // ---- 2. aggregation of artefact duplicates (MACB timestamps, repeated values)
    let mut agg: HashMap<String, usize> = HashMap::new();
    let mut fs: Vec<Finding> = Vec::with_capacity(out.findings.len());
    for f in out.findings.drain(..) {
        if !f.agg_key.is_empty() {
            let k = format!("{}|{}|{}", f.host, f.rule, f.agg_key);
            if let Some(&i) = agg.get(&k) {
                let g = &mut fs[i];
                g.count += 1;
                if f.ts != NO_TS {
                    g.last_ts = max_ts(g.last_ts, f.ts);
                }
                if g.extra_refs.len() < 200 {
                    g.extra_refs.push((f.ev.file, f.ev.row, f.ev.line, f.ts));
                }
                g.bump(f.sev);
                continue;
            }
            agg.insert(k, fs.len());
        }
        let mut f = f;
        f.last_ts = f.ts;
        fs.push(f);
    }
    for (i, f) in fs.iter_mut().enumerate() {
        f.id = i as u32;
    }

    lap("before 3. IP -> host name resolution");
    // ---- 3. IP -> host name resolution
    let mut res_map: BTreeMap<String, (BTreeMap<String, u64>, Vec<u32>)> = BTreeMap::new();
    for f in &fs {
        let mut add = |ip: &str, name: &str| {
            if ip.is_empty() || name.is_empty() || is_ip(name) || is_loopback(ip) {
                return;
            }
            let e = res_map.entry(ip.to_string()).or_default();
            *e.0.entry(name.to_string()).or_insert(0) += 1;
            if e.1.len() < 10 {
                e.1.push(f.id);
            }
        };
        if f.dir == Dir::In {
            add(&f.src_ip, &f.src_host);
        }
        if f.dir == Dir::Out && !f.src_ip.is_empty() && !f.host.is_empty() {
            add(&f.src_ip, &f.host);
        }
        if !f.dst_ip.is_empty() && !f.dst_host.is_empty() {
            add(&f.dst_ip, &f.dst_host);
        }
    }
    for (ip, name) in &out.dns {
        if !ip.is_empty() && !name.is_empty() && !is_ip(name) && !is_loopback(ip) {
            *res_map.entry(ip.clone()).or_default().0.entry(name.clone()).or_insert(0) += 1;
        }
    }
    let mut resolutions: Vec<Resolution> = res_map.into_iter().map(|(ip, (names, refs))| Resolution { ip, names: names.into_iter().collect(), refs, how: "evidence" }).collect();
    // the analysed hosts' own addresses and gateways, from their registry interface configuration
    let mut net_map: BTreeMap<(String, &'static str, String), (i64, i64)> = BTreeMap::new();
    for n in &out.netcfg {
        let h = if !n.host.is_empty() { n.host.clone() } else { files.get(n.file as usize).map(|f| f.host.clone()).unwrap_or_default() };
        if h.is_empty() {
            continue;
        }
        let kind = if n.kind == "gateway" { "gateway" } else { "own" };
        let e = net_map.entry((n.ip.clone(), kind, h)).or_insert((NO_TS, NO_TS));
        if n.ts != NO_TS {
            e.0 = min_ts(e.0, n.ts);
            e.1 = max_ts(e.1, n.ts);
        }
    }
    let mut tz_map: BTreeMap<(String, String), (Option<i32>, &'static str)> = BTreeMap::new();
    for t in &out.tzcfg {
        let h = if !t.host.is_empty() { t.host.clone() } else { files.get(t.file as usize).map(|f| f.host.clone()).unwrap_or_default() };
        if !h.is_empty() {
            let e = tz_map.entry((h, t.name.clone())).or_insert((t.bias, t.source));
            if e.0.is_none() {
                e.0 = t.bias;
            }
        }
    }
    let tz: Vec<HostTz> = tz_map.into_iter().map(|((host, name), (bias, source))| HostTz { host, name, bias, source }).collect();
    let net: Vec<NetAddr> = net_map.into_iter().map(|((ip, kind, host), (first, last))| NetAddr { ip, host, kind, first, last }).collect();
    let mut own: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for n in net.iter().filter(|n| n.kind == "own") {
        own.entry(n.ip.clone()).or_default().insert(n.host.clone());
    }
    for (ip, hosts) in &own {
        if hosts.len() != 1 {
            continue;
        }
        let h = hosts.iter().next().unwrap().clone();
        if let Some(r) = resolutions.iter_mut().find(|r| &r.ip == ip) {
            r.names = vec![(h, r.names.iter().map(|n| n.1).sum())];
            r.how = "interface";
        } else {
            resolutions.push(Resolution { ip: ip.clone(), names: vec![(h, 0)], refs: Vec::new(), how: "interface" });
        }
    }
    resolutions.sort_by(|a, b| a.ip.cmp(&b.ip));
    let resolved: HashMap<String, String> = resolutions.iter().filter(|r| r.names.len() == 1).map(|r| (r.ip.clone(), r.names[0].0.clone())).collect();
    // an internal IP seen with several names (DHCP): resolve each event by the names observed
    // within 12 hours of it, when they agree; a gateway or NAT address keeps changing names and stays an IP
    const RES_WINDOW: i64 = 12 * 3600 * 1_000_000;
    let mut res_time: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    for r in resolutions.iter_mut().filter(|r| r.names.len() > 1) {
        if is_external_ip(&r.ip) {
            continue;
        }
        r.how = "time";
        res_time.insert(r.ip.clone(), Vec::new());
    }
    for f in &fs {
        if f.ts == NO_TS {
            continue;
        }
        let mut add = |ip: &str, name: &str| {
            if ip.is_empty() || name.is_empty() || is_ip(name) {
                return;
            }
            if let Some(v) = res_time.get_mut(ip) {
                v.push((f.ts, name.to_string()));
            }
        };
        if f.dir == Dir::In {
            add(&f.src_ip, &f.src_host);
        }
        if f.dir == Dir::Out && !f.src_ip.is_empty() && !f.host.is_empty() {
            add(&f.src_ip, &f.host);
        }
        if !f.dst_ip.is_empty() && !f.dst_host.is_empty() {
            add(&f.dst_ip, &f.dst_host);
        }
    }
    for v in res_time.values_mut() {
        v.sort();
    }
    let resolve_at = |ip: &str, ts: i64| -> Option<String> {
        if let Some(h) = resolved.get(ip) {
            return Some(h.clone());
        }
        let v = res_time.get(ip)?;
        if ts == NO_TS {
            return None;
        }
        let lo = v.partition_point(|x| x.0 < ts - RES_WINDOW);
        let hi = v.partition_point(|x| x.0 <= ts + RES_WINDOW);
        let mut name: Option<&String> = None;
        for x in &v[lo..hi] {
            match name {
                None => name = Some(&x.1),
                Some(n) if n != &x.1 => return None,
                _ => {}
            }
        }
        name.cloned()
    };
    for r in resolutions.iter().filter(|r| r.names.len() > 1) {
        warnings.push(format!(
            "IP {} maps to several host names over time ({}); each event is attributed to the name seen within 12 h of it when that is unambiguous, otherwise the IP is kept as its own node",
            r.ip,
            r.names.iter().map(|n| n.0.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    for n in net.iter().filter(|n| n.kind == "own") {
        warnings.push(format!("{} is an address of {} (its registry interface configuration); events from it are local, not lateral movement", n.ip, n.host));
    }
    for n in net.iter().filter(|n| n.kind == "gateway") {
        warnings.push(format!(
            "{} is the default gateway of {}: connections that arrive from it were forwarded or NAT'd, so the real source may be further away",
            n.ip, n.host
        ));
    }

    lap("before 3b. account identity: a bare user");
    // ---- 3b. account identity: a bare user name that matches exactly one DOMAIN\user seen in the
    // evidence is that account (e.g. "adm_kenny" from an RDP event and "LDHK\adm_kenny" from 4624)
    let mut by_bare: HashMap<String, BTreeSet<String>> = HashMap::new();
    for f in &fs {
        let k = acct_key(&f.user, &f.domain);
        if let Some(p) = k.find('\\') {
            by_bare.entry(k[p + 1..].to_string()).or_default().insert(k);
        }
    }
    let canon: HashMap<String, String> = by_bare.into_iter().filter(|(_, v)| v.len() == 1).map(|(b, v)| (b, v.into_iter().next().unwrap())).collect();
    let mut merged_names: BTreeSet<(String, String)> = BTreeSet::new();
    for f in &fs {
        let k = acct_key(&f.user, &f.domain);
        if let Some(c) = canon.get(&k) {
            merged_names.insert((k, c.clone()));
        }
    }
    if !merged_names.is_empty() {
        warnings.push(format!(
            "Account names without a domain were counted as their only domain-qualified match: {}",
            merged_names.iter().take(12).map(|(a, b)| format!("{} = {}", a, b)).collect::<Vec<_>>().join(", ")
        ));
    }
    let ak = |u: &str, d: &str| -> String {
        let k = acct_key(u, d);
        canon.get(&k).cloned().unwrap_or(k)
    };

    lap("before 4. logon sessions");
    // ---- 4. logon sessions
    let mut sessions: Vec<Session> = Vec::new();
    let mut sess_idx: HashMap<(String, u64), Vec<usize>> = HashMap::new();
    for f in &fs {
        if f.rule.starts_with("SEC-4624") && f.rule != "SEC-4624-NEWCRED" && f.logon_id != 0 && f.outcome == Outcome::Ok && !f.host.is_empty() {
            let kind = match f.logon_type {
                10 | 12 => "RDP",
                7 => "RDP reconnect",
                3 => "Network",
                8 => "Network (cleartext)",
                2 | 11 => "Interactive",
                _ => "Logon",
            };
            let s = Session {
                id: sessions.len() as u32,
                host: f.host.clone(),
                logon_id: f.logon_id,
                user: f.user.clone(),
                domain: f.domain.clone(),
                src_ip: f.src_ip.clone(),
                src_host: f.src_host.clone(),
                logon_type: f.logon_type,
                kind,
                start: f.ts,
                end: NO_TS,
                admin: false,
                logon_fid: f.id,
                events: vec![f.id],
                procs: Vec::new(),
            };
            sess_idx.entry((s.host.clone(), s.logon_id)).or_default().push(sessions.len());
            sessions.push(s);
        }
    }
    let find_sess = |sessions: &Vec<Session>, host: &str, lid: u64, ts: i64| -> Option<usize> {
        let v = sess_idx.get(&(host.to_string(), lid))?;
        // latest session that started at or before ts (allow 2 s clock jitter)
        let mut best: Option<usize> = None;
        for &i in v {
            let s = &sessions[i];
            if s.start == NO_TS || ts == NO_TS || s.start <= ts + 2_000_000 {
                if s.end != NO_TS && ts != NO_TS && ts > s.end + 2_000_000 {
                    continue;
                }
                if best.map(|b| sessions[b].start <= s.start).unwrap_or(true) {
                    best = Some(i);
                }
            }
        }
        best
    };
    // logoffs
    let mut logoffs = std::mem::take(&mut out.logoffs);
    logoffs.sort_by_key(|l| l.ts);
    for l in &logoffs {
        if let Some(v) = sess_idx.get(&(l.host.clone(), l.logon_id)) {
            for &i in v {
                let s = &mut sessions[i];
                if s.end == NO_TS && (s.start == NO_TS || l.ts >= s.start) {
                    s.end = l.ts;
                    break;
                }
            }
        }
    }
    // admin privileges (4672)
    for a in &out.admin {
        if let Some(v) = sess_idx.get(&(a.host.clone(), a.logon_id)) {
            for &i in v {
                let s = &mut sessions[i];
                if s.start == NO_TS || a.ts == NO_TS || (a.ts >= s.start - 5_000_000 && a.ts <= s.start + 120_000_000) {
                    s.admin = true;
                }
            }
        }
    }
    for s in &sessions {
        if s.admin {
            let f = &mut fs[s.logon_fid as usize];
            f.tag("admin");
            f.reason("Special privileges assigned at logon (4672): administrative session");
            if f.sev < SEV_LOW {
                f.sev = SEV_LOW;
            }
        }
    }
    // link findings carrying a logon id to their session
    let n_before = fs.len();
    for i in 0..n_before {
        let (host, lid, ts, is_logon) = {
            let f = &fs[i];
            (f.host.clone(), f.logon_id, f.ts, f.rule.starts_with("SEC-4624"))
        };
        if lid == 0 || is_logon || lid == 0x3e7 {
            continue;
        }
        if let Some(si) = find_sess(&sessions, &host, lid, ts) {
            let s = sessions[si].clone();
            let f = &mut fs[i];
            f.session = s.id as i64;
            if !f.related.contains(&s.logon_fid) {
                f.related.push(s.logon_fid);
            }
            let remote_session = !s.src_ip.is_empty() || !s.src_host.is_empty();
            if remote_session && f.src_ip.is_empty() && f.src_host.is_empty() && (f.dir == Dir::In || f.dir == Dir::Local) {
                f.src_ip = s.src_ip.clone();
                f.src_host = s.src_host.clone();
                if f.dir == Dir::Local && !f.method.is_empty() {
                    f.dir = Dir::In;
                }
                f.reason(format!(
                    "Source linked via Logon ID 0x{:x} to the {} logon of {} from {} at {} UTC (finding #{})",
                    lid,
                    s.kind,
                    s.user,
                    if s.src_ip.is_empty() { &s.src_host } else { &s.src_ip },
                    fmt_ts(s.start),
                    s.logon_fid
                ));
                if f.user.is_empty() {
                    f.user = s.user.clone();
                    f.domain = s.domain.clone();
                }
            }
            sessions[si].events.push(f.id);
        }
    }
    // processes inside remote logon sessions
    let mut ev_rows: HashMap<(u32, u64), u32> = HashMap::new();
    for f in &fs {
        ev_rows.entry((f.ev.file, f.ev.row)).or_insert(f.id);
    }
    let mut procs = std::mem::take(&mut out.procs);
    procs.sort_by(|a, b| a.ts.cmp(&b.ts).then(a.ev.file.cmp(&b.ev.file)).then(a.ev.row.cmp(&b.ev.row)));
    for p in procs {
        let Some(si) = find_sess(&sessions, &p.host, p.logon_id, p.ts) else { continue };
        let s = sessions[si].clone();
        if s.src_ip.is_empty() && s.src_host.is_empty() {
            continue;
        }
        if sessions[si].procs.len() >= 500 {
            continue;
        }
        if let Some(&fid) = ev_rows.get(&(p.ev.file, p.ev.row)) {
            // already a finding: link it
            let f = &mut fs[fid as usize];
            if f.session < 0 {
                f.session = s.id as i64;
                if !f.related.contains(&s.logon_fid) {
                    f.related.push(s.logon_fid);
                }
                sessions[si].procs.push(fid);
            }
            continue;
        }
        let mut f = Finding::new(Cat::Exec, "COR-SESSION-PROC", format!("Process executed in remote {} session", s.kind), if s.logon_type == 3 || s.logon_type == 8 { SEV_MED } else { SEV_LOW }, Dir::In);
        f.id = fs.len() as u32;
        f.ts = p.ts;
        f.last_ts = p.ts;
        f.host = p.host.clone();
        f.host_from_file = p.host_from_file;
        f.src_ip = s.src_ip.clone();
        f.src_host = s.src_host.clone();
        f.user = if p.user.is_empty() { s.user.clone() } else { split_user(&p.user).1 };
        f.domain = s.domain.clone();
        f.logon_id = p.logon_id;
        f.logon_type = s.logon_type;
        f.process = p.image.clone();
        f.cmdline = p.cmdline.clone();
        f.target = p.parent.clone();
        f.eid = p.eid;
        f.provider = p.provider.clone();
        f.ev = p.ev.clone();
        f.session = s.id as i64;
        f.related.push(s.logon_fid);
        f.mitre = vec!["T1021"];
        if s.logon_type == 3 {
            f.reason("Processes rarely run under a network (type 3) logon: typical for WinRM, WMI, PsExec -u or scheduled remote execution");
        }
        f.reason(format!("Logon ID 0x{:x} belongs to the {} logon of {} from {} at {} UTC (finding #{})", p.logon_id, s.kind, s.user, if s.src_ip.is_empty() { &s.src_host } else { &s.src_ip }, fmt_ts(s.start), s.logon_fid));
        sessions[si].procs.push(f.id);
        fs.push(f);
    }

    lap("before 5. inferred sources for inbound e");
    // ---- 5. inferred sources for inbound execution artefacts without a source
    let mut net_logons: HashMap<String, Vec<(i64, u32)>> = HashMap::new();
    for f in &fs {
        if f.rule == "SEC-4624-NET" || f.rule == "SEC-4624-PTH" || f.rule == "SEC-4624-CLEAR" {
            if !is_anonymous(&f.user) && (!f.src_ip.is_empty() || !f.src_host.is_empty()) && f.ts != NO_TS {
                net_logons.entry(f.host.clone()).or_default().push((f.ts, f.id));
            }
        }
    }
    for v in net_logons.values_mut() {
        v.sort();
    }
    for i in 0..fs.len() {
        let need = {
            let f = &fs[i];
            f.dir == Dir::In && !f.method.is_empty() && f.src_ip.is_empty() && f.src_host.is_empty() && f.ts != NO_TS
        };
        if !need {
            continue;
        }
        let (host, ts) = (fs[i].host.clone(), fs[i].ts);
        let Some(v) = net_logons.get(&host) else { continue };
        // last logon in [ts-120s, ts+2s]
        let hi = v.partition_point(|x| x.0 <= ts + 2_000_000);
        if hi == 0 {
            continue;
        }
        let (lts, lid) = v[hi - 1];
        if ts - lts > 120_000_000 {
            continue;
        }
        let l = fs[lid as usize].clone();
        let f = &mut fs[i];
        f.src_ip = l.src_ip.clone();
        f.src_host = l.src_host.clone();
        if f.user.is_empty() || is_noise_user(&f.user) {
            f.user = l.user.clone();
            f.domain = l.domain.clone();
        }
        f.inferred = true;
        f.related.push(l.id);
        f.reason(format!(
            "Source inferred by time correlation: network logon of {} from {} {} before (finding #{}); verify",
            l.user,
            if l.src_ip.is_empty() { &l.src_host } else { &l.src_ip },
            fmt_dur(ts - lts),
            l.id
        ));
    }

    lap("before 6. brute force / password sprayin");
    // ---- 6. brute force / password spraying
    let mut fails: BTreeMap<(String, String), Vec<u32>> = BTreeMap::new();
    for f in &fs {
        if f.outcome == Outcome::Fail && f.dir == Dir::In && f.ts != NO_TS {
            let k = src_key(f);
            if k.is_empty() {
                continue;
            }
            fails.entry((f.host.clone(), k)).or_default().push(f.id);
        }
    }
    // addresses shared by many people: a host's default gateway (NAT) or an IP seen with 3+ workstation names
    let mut shared: HashMap<String, String> = HashMap::new();
    for r in &resolutions {
        if r.names.len() >= 3 {
            shared.insert(r.ip.clone(), format!("{} workstation names were seen behind this address", r.names.len()));
        }
    }
    for n in net.iter().filter(|n| n.kind == "gateway") {
        shared.insert(n.ip.clone(), format!("this is the default gateway of {}, so connections through it are forwarded or NAT'd", n.host));
    }
    // successful inbound logons by (host, source) in time order, for "success after brute force"
    let mut succ_ix: HashMap<(&str, &str), Vec<u32>> = HashMap::new();
    for s in &fs {
        if s.outcome == Outcome::Ok && s.dir == Dir::In && !s.method.is_empty() && !is_anonymous(&s.user) {
            let k = if !s.src_ip.is_empty() { s.src_ip.as_str() } else { s.src_host.as_str() };
            succ_ix.entry((s.host.as_str(), k)).or_default().push(s.id);
        }
    }
    for v in succ_ix.values_mut() {
        v.sort_by_key(|&i| (fs[i as usize].ts, i));
    }
    let mut new_findings: Vec<Finding> = Vec::new();
    for ((host, src), ids) in &fails {
        let mut runs: Vec<Vec<u32>> = Vec::new();
        let mut cur: Vec<u32> = Vec::new();
        for &id in ids {
            if let Some(&last) = cur.last() {
                if fs[id as usize].ts - fs[last as usize].ts > 300_000_000 {
                    runs.push(std::mem::take(&mut cur));
                }
            }
            cur.push(id);
        }
        if !cur.is_empty() {
            runs.push(cur);
        }
        for run in runs {
            if run.len() < 10 {
                continue;
            }
            let first = &fs[run[0] as usize];
            let last = &fs[*run.last().unwrap() as usize];
            let mut users: BTreeMap<String, u64> = BTreeMap::new();
            let mut cats: BTreeMap<Cat, u64> = BTreeMap::new();
            for &id in &run {
                *users.entry(fs[id as usize].user.to_ascii_lowercase()).or_insert(0) += 1;
                *cats.entry(fs[id as usize].cat).or_insert(0) += 1;
            }
            let spray = users.len() >= 5;
            let cat = cats.iter().max_by_key(|c| c.1).map(|c| *c.0).unwrap_or(Cat::Auth);
            let ulist: Vec<String> = users.keys().take(12).cloned().collect();
            let title = if spray {
                format!("Password spraying: {} failed logons for {} accounts from {} against {}", run.len(), users.len(), src, host)
            } else {
                format!("Brute force: {} failed logons from {} against {}", run.len(), src, host)
            };
            let shared_why = shared.get(src.as_str());
            let mut f = Finding::new(cat, "COR-BRUTE", title, if shared_why.is_some() { SEV_MED } else { SEV_HIGH }, Dir::In).mitre(if spray { &["T1110.003"] } else { &["T1110.001"] });
            if let Some(w) = shared_why {
                f.title.push_str(" (shared address)");
                f.reason(format!("The source address is shared: {}; the failures may come from several people, so severity is medium", w));
            }
            f.ts = first.ts;
            f.last_ts = last.ts;
            f.count = run.len() as u32;
            f.host = host.clone();
            f.src_ip = first.src_ip.clone();
            f.src_host = first.src_host.clone();
            f.user = if users.len() == 1 { first.user.clone() } else { String::new() };
            f.outcome = Outcome::Fail;
            f.ev = first.ev.clone();
            f.extra_refs = run.iter().skip(1).take(500).map(|&id| {
                let x = &fs[id as usize];
                (x.ev.file, x.ev.row, x.ev.line, x.ts)
            }).collect();
            f.related = run.iter().take(500).copied().collect();
            f.detail = format!("{} – {} UTC ({}); accounts: {}{}", fmt_ts(first.ts), fmt_ts(last.ts), fmt_dur(last.ts - first.ts), ulist.join(", "), if users.len() > 12 { ", …" } else { "" });
            f.reason(format!("{} failures with gaps of at most 5 minutes (threshold 10)", run.len()));
            if is_external_ip(&f.src_ip) {
                f.reason("Source is a public IP address");
                f.add_mitre("T1133");
            }
            f.tag(if spray { "spray" } else { "bruteforce" });
            // success after brute force
            let window_end = last.ts + 3_600_000_000;
            // the success must be for an account that was being guessed (or any account during spraying)
            let succ = succ_ix.get(&(host.as_str(), src.as_str())).and_then(|v| {
                let from = v.partition_point(|&i| fs[i as usize].ts < first.ts);
                v[from..]
                    .iter()
                    .map(|&i| &fs[i as usize])
                    .take_while(|s| s.ts <= window_end)
                    .find(|s| spray || users.contains_key(&s.user.to_ascii_lowercase()) || users.keys().all(|u| u.is_empty()))
            });
            let bf_id = (fs.len() + new_findings.len()) as u32;
            f.id = bf_id;
            new_findings.push(f);
            if let Some(s) = succ {
                let mut g = Finding::new(s.cat, "COR-BRUTE-OK", format!("Successful {} from {} after {} failed attempts", if s.method.is_empty() { "remote logon".to_string() } else if s.method.to_ascii_lowercase().contains("logon") { s.method.to_string() } else { format!("{} logon", s.method) }, src, run.len()), if shared_why.is_some() { SEV_HIGH } else { SEV_CRIT }, Dir::In).mitre(&["T1110", "T1078"]);
                g.ts = s.ts;
                g.last_ts = s.ts;
                g.host = host.clone();
                g.src_ip = s.src_ip.clone();
                g.src_host = s.src_host.clone();
                g.user = s.user.clone();
                g.domain = s.domain.clone();
                g.logon_type = s.logon_type;
                g.outcome = Outcome::Ok;
                g.ev = s.ev.clone();
                g.related = vec![bf_id, s.id];
                g.reason(format!("Brute-force burst (finding #{}) followed by a successful logon (finding #{}) {} after its first failure", bf_id, s.id, fmt_dur(s.ts - first.ts)));
                g.tag("bruteforce-success");
                g.id = (fs.len() + new_findings.len()) as u32;
                new_findings.push(g);
            }
        }
    }
    // Kerberoasting bursts
    let mut kr: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for f in &fs {
        if f.tags.contains(&"kerberoast") {
            kr.entry(ak(&f.user, &f.domain)).or_default().push(f.id);
        }
    }
    for (acct, ids) in kr {
        let mut start = 0;
        while start < ids.len() {
            let t0 = fs[ids[start] as usize].ts;
            let mut end = start;
            while end + 1 < ids.len() && fs[ids[end + 1] as usize].ts - t0 <= 3_600_000_000 {
                end += 1;
            }
            let svcs: BTreeSet<String> = ids[start..=end].iter().map(|&i| fs[i as usize].target.to_ascii_lowercase()).collect();
            if svcs.len() >= 3 {
                let a = &fs[ids[start] as usize];
                let mut f = Finding::new(Cat::CredAccess, "COR-KERBEROAST", format!("Kerberoasting: {} RC4 service tickets for {} services requested by {}", end - start + 1, svcs.len(), acct), SEV_HIGH, Dir::Local).mitre(&["T1558.003"]);
                f.ts = a.ts;
                f.last_ts = fs[ids[end] as usize].ts;
                f.count = (end - start + 1) as u32;
                f.host = a.host.clone();
                f.src_ip = a.src_ip.clone();
                f.user = a.user.clone();
                f.domain = a.domain.clone();
                f.ev = a.ev.clone();
                f.related = ids[start..=end].iter().take(300).copied().collect();
                f.detail = format!("services: {}", svcs.iter().take(15).cloned().collect::<Vec<_>>().join(", "));
                f.id = (fs.len() + new_findings.len()) as u32;
                new_findings.push(f);
                start = end + 1;
            } else {
                start += 1;
            }
        }
    }
    // short-lived scheduled tasks
    let mut created: HashMap<(String, String), u32> = HashMap::new();
    for f in &fs {
        let key = (f.host.clone(), f.target.to_ascii_lowercase());
        if f.tags.contains(&"task-created") {
            created.insert(key, f.id);
        } else if f.tags.contains(&"task-deleted") {
            if let Some(&cid) = created.get(&key) {
                let c = &fs[cid as usize];
                if f.ts >= c.ts && f.ts - c.ts <= 600_000_000 {
                    let mut g = Finding::new(Cat::Task, "COR-TASK-SHORT", format!("Short-lived scheduled task '{}' (deleted {} after creation)", c.target, fmt_dur(f.ts - c.ts)), SEV_HIGH, Dir::Local).mitre(&["T1053.005"]);
                    g.ts = c.ts;
                    g.last_ts = f.ts;
                    g.host = c.host.clone();
                    g.user = c.user.clone();
                    g.domain = c.domain.clone();
                    g.cmdline = c.cmdline.clone();
                    g.target = c.target.clone();
                    g.src_ip = c.src_ip.clone();
                    g.src_host = c.src_host.clone();
                    g.ev = c.ev.clone();
                    g.related = vec![cid, f.id];
                    g.reason("Create-run-delete pattern used by Impacket atexec and schtasks /s based remote execution");
                    if !g.src_ip.is_empty() || !g.src_host.is_empty() {
                        g.dir = Dir::In;
                        g.method = "Scheduled task";
                    }
                    g.id = (fs.len() + new_findings.len()) as u32;
                    new_findings.push(g);
                }
                created.remove(&key);
            }
        }
    }
    // inbound task creation inside a remote session = remote task
    for f in fs.iter_mut() {
        if f.tags.contains(&"task-created") && f.session >= 0 && (!f.src_ip.is_empty() || !f.src_host.is_empty()) && f.method.is_empty() {
            f.dir = Dir::In;
            f.method = "Scheduled task";
            f.bump(SEV_MED);
            f.reason("Task registered from a remote logon session (schtasks /s, atexec or Task Scheduler RPC)");
        }
    }
    fs.extend(new_findings);

    lap("before 6b. artifacts instead of logs");
    // ---- 6b. RDP connections proven by other artifacts, and gaps in the logs themselves
    let mut extra = crate::cor_art::rdp_out(&fs);
    extra.extend(crate::cor_art::rdp_in(&fs, &sessions, &files));
    extra.extend(crate::cor_art::log_gaps(&fs, &files, &out.os_install));
    for mut f in extra {
        f.id = fs.len() as u32;
        fs.push(f);
    }
    for l in files.iter_mut().flat_map(|f| f.logs.iter_mut()) {
        l.ids = Vec::new();
    }

    lap("before 7. detail caps (deterministic: ea");
    // ---- 7. detail caps (deterministic: earliest kept; medium+ and referenced findings always kept)
    for s in &sessions {
        fs[s.logon_fid as usize].session = s.id as i64;
    }
    let mut keep: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for s in &sessions {
        if s.events.len() > 1 || !s.procs.is_empty() || s.admin {
            keep.insert(s.logon_fid);
        }
    }
    for f in &fs {
        if f.sev >= SEV_MED {
            for r in &f.related {
                keep.insert(*r);
            }
        }
    }
    let mut per_rule: HashMap<&'static str, usize> = HashMap::new();
    let mut totals: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    let mut order: Vec<usize> = (0..fs.len()).collect();
    order.sort_by(|&a, &b| fs[a].ts.cmp(&fs[b].ts).then(a.cmp(&b)));
    for &i in &order {
        let f = &mut fs[i];
        let t = totals.entry(f.rule).or_insert((0, 0));
        t.1 += 1;
        if f.sev >= SEV_MED || keep.contains(&f.id) {
            t.0 += 1;
            continue;
        }
        let c = per_rule.entry(f.rule).or_insert(0);
        *c += 1;
        if *c > opts.max_per_rule {
            f.lite = true;
            f.ev.raw = Vec::new();
        } else {
            t.0 += 1;
        }
    }
    let caps: Vec<(String, usize, usize)> = totals.into_iter().filter(|(_, (k, t))| k < t).map(|(r, (k, t))| (r.to_string(), k, t)).collect();
    for (r, k, t) in &caps {
        warnings.push(format!("Rule {}: {} of {} low/info findings are listed in detail (earliest first); all {} are counted in edges and summaries", r, k, t, t));
    }

    lap("before 8. graph edges");
    // ---- 8. graph edges
    // Analysed hosts: a workstation name reported by the remote side is attacker-controlled,
    // so an external (public) IP is the stronger identity unless the name is a host we hold data for.
    let analysed: BTreeSet<String> = fs.iter().filter(|f| !f.host.is_empty()).map(|f| f.host.clone()).collect();
    let node_for = |ip: &str, name: &str, ts: i64| -> Option<String> {
        if !ip.is_empty() {
            let ext = is_external_ip(ip);
            if let Some(h) = resolve_at(ip, ts) {
                if !ext || analysed.contains(&h) {
                    return Some(format!("host:{}", h));
                }
            }
            if ext && !analysed.contains(name) {
                return Some(format!("ip:{}", ip));
            }
        }
        if !name.is_empty() && !is_ip(name) {
            if name.starts_with("TV-") {
                return Some(format!("tv:{}", name));
            }
            return Some(format!("host:{}", name));
        }
        let ip = if !ip.is_empty() { ip } else { name };
        if ip.is_empty() {
            return None;
        }
        if let Some(h) = resolve_at(ip, ts) {
            return Some(format!("host:{}", h));
        }
        Some(format!("ip:{}", ip))
    };
    let mut edge_map: BTreeMap<(String, String, &'static str), usize> = BTreeMap::new();
    let mut edges: Vec<Edge> = Vec::new();
    let mut ip_alias: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for f in &fs {
        if f.method.is_empty() || f.host.is_empty() {
            continue;
        }
        let src = if !f.src_ip.is_empty() || !f.src_host.is_empty() { node_for(&f.src_ip, &f.src_host, f.ts) } else { Some(format!("host:{}", f.host)) };
        let dst = if !f.dst_ip.is_empty() || !f.dst_host.is_empty() { node_for(&f.dst_ip, &f.dst_host, f.ts) } else { Some(format!("host:{}", f.host)) };
        let (Some(src), Some(dst)) = (src, dst) else { continue };
        if src == dst {
            continue;
        }
        for (id, name) in [(&src, &f.src_host), (&dst, &f.dst_host)] {
            if id.starts_with("ip:") && !name.is_empty() && !is_ip(name) {
                ip_alias.entry(id.clone()).or_default().insert(name.clone());
            }
        }
        let k = (src.clone(), dst.clone(), f.method);
        let idx = *edge_map.entry(k).or_insert_with(|| {
            edges.push(Edge {
                id: edges.len() as u32,
                src,
                dst,
                method: f.method,
                n_ok: 0,
                n_fail: 0,
                n_other: 0,
                first: NO_TS,
                last: NO_TS,
                users: BTreeMap::new(),
                fids: Vec::new(),
                sev: 0,
                inferred_only: true,
                ok_times: Vec::new(),
                saved_only: true,
            });
            edges.len() - 1
        });
        let e = &mut edges[idx];
        let n = f.count.max(1) as u64;
        match f.outcome {
            Outcome::Ok => e.n_ok += n,
            Outcome::Fail => e.n_fail += n,
            Outcome::Na => e.n_other += n,
        }
        if f.ts != NO_TS {
            e.first = min_ts(e.first, f.ts);
            e.last = max_ts(e.last, f.last_ts.max(f.ts));
        }
        let ak = ak(&f.user, &f.domain);
        if !ak.is_empty() {
            *e.users.entry(ak).or_insert(0) += n;
        }
        if !f.lite && e.fids.len() < 3000 {
            e.fids.push(f.id);
        }
        e.sev = e.sev.max(f.sev);
        if !f.inferred {
            e.inferred_only = false;
        }
        let saved = f.tags.contains(&"saved");
        if !saved {
            e.saved_only = false;
        }
        if f.outcome != Outcome::Fail && f.ts != NO_TS && !f.lite && !saved && !f.tags.contains(&"untimed") {
            e.ok_times.push((f.ts, f.id));
        }
    }
    for e in edges.iter_mut() {
        e.ok_times.sort();
        e.ok_times.dedup();
    }

    lap("before 9. nodes");
    // ---- 9. nodes
    let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
    let touch = |nodes: &mut BTreeMap<String, Node>, id: &str, ts: i64, last: i64, sev: u8| {
        let n = nodes.entry(id.to_string()).or_insert_with(|| {
            let (kind, label) = if let Some(h) = id.strip_prefix("host:") {
                ("host", h.to_string())
            } else if let Some(ip) = id.strip_prefix("ip:") {
                ("ip", ip.to_string())
            } else if let Some(t) = id.strip_prefix("tv:") {
                ("remote-id", t.to_string())
            } else {
                ("other", id.to_string())
            };
            Node { id: id.to_string(), label: label.clone(), kind, external: kind == "ip" && is_external_ip(&label), first: NO_TS, last: NO_TS, ..Default::default() }
        });
        if ts != NO_TS {
            n.first = min_ts(n.first, ts);
            n.last = max_ts(n.last, last.max(ts));
        }
        n.sev = n.sev.max(sev);
    };
    for e in &edges {
        touch(&mut nodes, &e.src, e.first, e.last, e.sev);
        touch(&mut nodes, &e.dst, e.first, e.last, e.sev);
    }
    for f in &fs {
        if !f.host.is_empty() && !f.lite {
            let id = format!("host:{}", f.host);
            touch(&mut nodes, &id, f.ts, f.last_ts, f.sev);
            if let Some(n) = nodes.get_mut(&id) {
                n.findings += 1;
            }
        }
    }
    for (ip, h) in &resolved {
        if let Some(n) = nodes.get_mut(&format!("host:{}", h)) {
            n.aliases.insert(ip.clone());
        }
    }
    for (id, names) in &ip_alias {
        if let Some(n) = nodes.get_mut(id) {
            n.aliases.extend(names.iter().cloned());
        }
    }
    // roles
    let mut kdc: BTreeSet<String> = BTreeSet::new();
    for f in &fs {
        if matches!(f.rule, "SEC-4768" | "SEC-4769" | "SEC-4771") || f.eid == 4776 {
            kdc.insert(f.host.clone());
        }
    }
    for h in &kdc {
        if let Some(n) = nodes.get_mut(&format!("host:{}", h)) {
            n.roles.insert("Domain controller (KDC events)".into());
        }
    }
    let mut has_in: BTreeSet<String> = BTreeSet::new();
    let mut has_out: BTreeSet<String> = BTreeSet::new();
    for e in &edges {
        if e.n_ok + e.n_other > 0 && !e.saved_only && e.method != "Kerberos TGS" && e.method != "NTLM" {
            has_out.insert(e.src.clone());
            has_in.insert(e.dst.clone());
        }
    }
    for n in nodes.values_mut() {
        let i = has_in.contains(&n.id);
        let o = has_out.contains(&n.id);
        if i && o && n.kind == "host" {
            n.roles.insert("Pivot (accessed, then used to access others)".into());
        } else if o && !i {
            n.roles.insert("Source".into());
        } else if i && !o {
            n.roles.insert("Target".into());
        }
        if n.external {
            n.roles.insert("External (public IP)".into());
        }
    }
    for a in net.iter().filter(|a| a.kind == "gateway") {
        if let Some(n) = nodes.get_mut(&format!("ip:{}", a.ip)) {
            n.roles.insert(format!("Default gateway of {} (sources behind it may be hidden by NAT)", a.host));
        }
    }

    lap("before 10. pivot chains");
    // ---- 10. pivot chains
    let chain_edges: Vec<usize> = (0..edges.len()).filter(|&i| !edges[i].ok_times.is_empty() && edges[i].method != "Kerberos TGS" && edges[i].method != "NTLM").collect();
    let mut by_src: HashMap<&str, Vec<usize>> = HashMap::new();
    for &i in &chain_edges {
        by_src.entry(edges[i].src.as_str()).or_default().push(i);
    }
    let mut chains: Vec<Chain> = Vec::new();
    let mut budget: i64 = 300_000;
    let mut starts = chain_edges.clone();
    starts.sort_by_key(|&i| (edges[i].ok_times[0].0, i));
    for &s in &starts {
        if budget <= 0 {
            break;
        }
        let (t0, f0) = edges[s].ok_times[0];
        let mut stack: Vec<(Vec<ChainStep>, Vec<String>)> = vec![(vec![ChainStep { edge: s as u32, ts: t0, fid: f0 }], vec![edges[s].src.clone(), edges[s].dst.clone()])];
        while let Some((path, visited)) = stack.pop() {
            budget -= 1;
            if budget <= 0 {
                break;
            }
            let last = path.last().unwrap();
            let cur = &edges[last.edge as usize].dst;
            let mut extended = false;
            if path.len() < 12 {
                if let Some(nexts) = by_src.get(cur.as_str()) {
                    // one step per distinct next node: earliest qualifying edge
                    let mut best: BTreeMap<&str, (i64, u32, usize)> = BTreeMap::new();
                    for &ni in nexts {
                        let e = &edges[ni];
                        if visited.contains(&e.dst) {
                            continue;
                        }
                        let p = e.ok_times.partition_point(|x| x.0 < last.ts);
                        if p < e.ok_times.len() {
                            let (t, fid) = e.ok_times[p];
                            if opts.chain_window_us > 0 && t - last.ts > opts.chain_window_us {
                                continue;
                            }
                            let ent = best.entry(e.dst.as_str()).or_insert((t, fid, ni));
                            if t < ent.0 {
                                *ent = (t, fid, ni);
                            }
                        }
                    }
                    for (_, (t, fid, ni)) in best {
                        let mut p2 = path.clone();
                        p2.push(ChainStep { edge: ni as u32, ts: t, fid });
                        let mut v2 = visited.clone();
                        v2.push(edges[ni].dst.clone());
                        stack.push((p2, v2));
                        extended = true;
                    }
                }
            }
            if !extended && path.len() >= 2 {
                let sev: i64 = path.iter().map(|st| edges[st.edge as usize].sev as i64).sum();
                chains.push(Chain { score: path.len() as i64 * 100 + sev, steps: path });
            }
        }
    }
    // keep maximal, distinct chains: a chain whose host sequence is already part of a kept chain
    // adds nothing for the analyst (same path seen through a generic method such as the NLA
    // network logon of an RDP session, or a sub-path of a longer chain). Among equal scores the
    // chain whose hops name a specific remote-access method is preferred.
    let generic = |m: &str| matches!(m, "Network logon" | "Explicit credentials" | "Service (SCM)" | "SMB" | "Kerberos TGS" | "NTLM");
    let specific = |c: &Chain| c.steps.iter().filter(|st| !generic(edges[st.edge as usize].method)).count();
    let node_path = |c: &Chain| -> Vec<String> {
        let mut v = vec![edges[c.steps[0].edge as usize].src.clone()];
        v.extend(c.steps.iter().map(|st| edges[st.edge as usize].dst.clone()));
        v
    };
    chains.sort_by(|a, b| b.score.cmp(&a.score).then(specific(b).cmp(&specific(a))).then(a.steps[0].ts.cmp(&b.steps[0].ts)));
    let mut kept: Vec<Chain> = Vec::new();
    let mut kept_paths: Vec<Vec<String>> = Vec::new();
    for c in chains {
        let np = node_path(&c);
        if kept_paths.iter().any(|k| k.windows(np.len()).any(|w| w == np.as_slice())) {
            continue;
        }
        kept_paths.push(np);
        kept.push(c);
        if kept.len() >= 12 {
            break;
        }
    }
    let chains = kept;

    lap("before 11. first access");
    // ---- 11. first access
    let remote_methods = ["RDP", "SSH", "VPN", "Network logon", "WinRM", "TeamViewer", "AnyDesk", "UltraViewer", "RustDesk", "Interactive", "SMB", "PsExec", "WMI", "MSSQL", "VNC", "Telnet"];
    let mut first_access: Option<(u32, &'static str)> = None;
    if let Some(f) = fs.iter().filter(|f| !f.lite && f.dir == Dir::In && f.outcome == Outcome::Ok && is_external_ip(&f.src_ip) && remote_methods.contains(&f.method) && f.ts != NO_TS).min_by_key(|f| (f.ts, f.id)) {
        first_access = Some((f.id, "Earliest successful inbound access from a public IP address"));
    } else if let Some(c) = chains.first() {
        first_access = Some((c.steps[0].fid, "Earliest step of the longest observed lateral-movement chain"));
    } else if let Some(f) = fs.iter().filter(|f| !f.lite && f.dir == Dir::In && f.outcome == Outcome::Ok && f.sev >= SEV_MED && !f.method.is_empty() && f.ts != NO_TS).min_by_key(|f| (f.ts, f.id)) {
        first_access = Some((f.id, "Earliest medium-or-higher inbound remote access"));
    }

    lap("before 12. host & account summaries");
    // ---- 12. host & account summaries
    let mut hosts: BTreeMap<String, HostSum> = BTreeMap::new();
    let label = |id: &str| id.split_once(':').map(|x| x.1.to_string()).unwrap_or_default();
    for f in &fs {
        if f.host.is_empty() {
            continue;
        }
        let h = hosts.entry(f.host.clone()).or_insert_with(|| HostSum { name: f.host.clone(), first: NO_TS, last: NO_TS, ..Default::default() });
        if f.ts != NO_TS && !f.tags.contains(&"file-time") {
            h.first = min_ts(h.first, f.ts);
            h.last = max_ts(h.last, f.last_ts.max(f.ts));
        }
        h.sev_counts[f.sev.min(4) as usize] += 1;
        h.files.insert(f.ev.file);
        if f.dir == Dir::In && (f.outcome == Outcome::Ok || f.outcome == Outcome::Na) {
            let ak = ak(&f.user, &f.domain);
            if !ak.is_empty() && !f.method.is_empty() {
                *h.accounts.entry(ak).or_insert(0) += 1;
            }
        }
        if f.sev >= SEV_HIGH && !f.lite && h.top.len() < 40 {
            h.top.push(f.id);
        }
    }
    for e in &edges {
        let n = e.n_ok + e.n_fail + e.n_other;
        if let Some(h) = e.dst.strip_prefix("host:") {
            if let Some(hs) = hosts.get_mut(h) {
                *hs.in_sources.entry(label(&e.src)).or_insert(0) += n;
                *hs.in_methods.entry(e.method.to_string()).or_insert(0) += n;
            } else {
                let mut hs = HostSum { name: h.to_string(), first: e.first, last: e.last, ..Default::default() };
                *hs.in_sources.entry(label(&e.src)).or_insert(0) += n;
                *hs.in_methods.entry(e.method.to_string()).or_insert(0) += n;
                hs.roles.insert("Seen only as a remote endpoint (no timeline loaded for it)".into());
                hosts.insert(h.to_string(), hs);
            }
        }
        if let Some(h) = e.src.strip_prefix("host:") {
            let hs = hosts.entry(h.to_string()).or_insert_with(|| {
                let mut hs = HostSum { name: h.to_string(), first: e.first, last: e.last, ..Default::default() };
                hs.roles.insert("Seen only as a remote endpoint (no timeline loaded for it)".into());
                hs
            });
            *hs.out_targets.entry(label(&e.dst)).or_insert(0) += n;
            *hs.out_methods.entry(e.method.to_string()).or_insert(0) += n;
            hs.first = min_ts(hs.first, e.first);
            hs.last = max_ts(hs.last, e.last);
        }
    }
    for (name, hs) in hosts.iter_mut() {
        if let Some(n) = nodes.get(&format!("host:{}", name)) {
            hs.aliases = n.aliases.clone();
            for r in &n.roles {
                hs.roles.insert(r.clone());
            }
        }
    }
    let mut accts: BTreeMap<String, AcctSum> = BTreeMap::new();
    for f in &fs {
        let ak = ak(&f.user, &f.domain);
        if ak.is_empty() || is_noise_user(&f.user) || is_machine_account(&f.user) || is_anonymous(&f.user) {
            continue;
        }
        let a = accts.entry(ak.clone()).or_insert_with(|| AcctSum { name: ak.clone(), first: NO_TS, last: NO_TS, ..Default::default() });
        if f.ts != NO_TS {
            a.first = min_ts(a.first, f.ts);
            a.last = max_ts(a.last, f.last_ts.max(f.ts));
        }
        match f.outcome {
            Outcome::Ok => a.ok += f.count.max(1) as u64,
            Outcome::Fail => a.fail += f.count.max(1) as u64,
            _ => {}
        }
        if !f.method.is_empty() {
            *a.methods.entry(f.method.to_string()).or_insert(0) += 1;
            if f.dir == Dir::In {
                *a.hosts.entry(f.host.clone()).or_insert(0) += 1;
                let s = if !f.src_host.is_empty() { f.src_host.clone() } else { f.src_ip.clone() };
                if !s.is_empty() {
                    *a.sources.entry(s).or_insert(0) += 1;
                }
            } else if f.dir == Dir::Out {
                let d = if !f.dst_host.is_empty() { f.dst_host.clone() } else { f.dst_ip.clone() };
                if !d.is_empty() {
                    *a.hosts.entry(d).or_insert(0) += 1;
                }
                *a.sources.entry(f.host.clone()).or_insert(0) += 1;
            }
        }
        if f.tags.contains(&"admin") {
            a.admin = true;
        }
        if f.tags.contains(&"account-created") {
            a.created = true;
        }
        if f.tags.contains(&"priv-group-add") {
            a.priv_group = true;
        }
        a.sev = a.sev.max(f.sev);
        if !f.lite && a.sample.len() < 30 && f.sev >= SEV_LOW {
            a.sample.push(f.id);
        }
    }

    let rows = files.iter().map(|f| f.rows).sum();
    let mut min_t = NO_TS;
    let mut max_t = NO_TS;
    for fi in files.iter_mut() {
        min_t = min_ts(min_t, fi.min_ts);
        max_t = max_ts(max_t, fi.max_ts);
    }
    lap("summaries");
    Analysis {
        files,
        peak: peak(&fs),
        findings: fs,
        sessions,
        edges,
        nodes: nodes.into_values().collect(),
        resolutions,
        chains,
        hosts: hosts.into_values().collect(),
        accounts: accts.into_values().collect(),
        first_access,
        caps,
        chain_window_us: opts.chain_window_us,
        warnings,
        machine_logons: out.machine_logons,
        dup_records,
        net,
        tz,
        rows,
        min_ts: min_t,
        max_ts: max_t,
    }
}

use crate::rules::{max_ts, min_ts};
