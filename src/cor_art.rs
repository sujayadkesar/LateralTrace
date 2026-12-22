//! Correlations for cases without (complete) event logs: which RDP connections other
//! artifacts prove, and which event logs were cleared, removed or cut.

use crate::correlate::Session;
use crate::model::*;
use crate::util::*;
use std::collections::{BTreeMap, BTreeSet};

/// Independent kinds of evidence for an outgoing RDP connection to a named destination.
fn family(f: &Finding) -> Option<&'static str> {
    if f.cat != Cat::Rdp || f.dir != Dir::Out || f.outcome == Outcome::Fail {
        return None;
    }
    if f.eid != 0 {
        return Some("event log");
    }
    let k = f.agg_key.split('|').next().unwrap_or("");
    Some(match k {
        "tsc" | "tscmru" => "connection history in the registry",
        "localdev" => "list of trusted devices in the registry",
        "rdpjump" => "jump list",
        "rdpfile" => ".rdp file",
        "saved" => "saved connection of another client",
        _ if f.rule == "CMD" => "command history",
        _ => return None,
    })
}

/// Several artifacts that name the same destination make the connection certain, even when
/// the event log is gone.
pub fn rdp_out(fs: &[Finding]) -> Vec<Finding> {
    let mut by: BTreeMap<(String, String), BTreeMap<&'static str, Vec<u32>>> = BTreeMap::new();
    for f in fs {
        let dst = if f.dst_ip.is_empty() { &f.dst_host } else { &f.dst_ip };
        if dst.is_empty() || dst == "*" {
            continue;
        }
        if let Some(k) = family(f) {
            by.entry((f.host.clone(), dst.clone())).or_default().entry(k).or_default().push(f.id);
        }
    }
    let mut out = Vec::new();
    for ((host, dst), fam) in by {
        if fam.len() < 2 {
            continue;
        }
        let ids: Vec<u32> = fam.values().flatten().copied().collect();
        let t = |i: &u32| &fs[*i as usize];
        let last = ids.iter().map(|i| if t(i).last_ts != NO_TS { t(i).last_ts } else { t(i).ts }).filter(|x| *x != NO_TS).max().unwrap_or(NO_TS);
        let first = ids.iter().map(|i| t(i).ts).filter(|x| *x != NO_TS).min().unwrap_or(NO_TS);
        let rep = ids.iter().map(t).max_by_key(|f| (f.ts, f.id)).unwrap();
        let logged = fam.contains_key("event log");
        let names: Vec<&str> = fam.keys().copied().collect();
        let mut f = Finding::new(Cat::Rdp, "COR-RDP-OUT", format!("Outgoing RDP to {} confirmed by {} independent sources", dst, fam.len()), if logged { SEV_LOW } else { SEV_MED }, Dir::Out).mitre(&["T1021.001"]);
        f.ts = first;
        f.last_ts = last;
        f.host = host;
        f.dst_ip = rep.dst_ip.clone();
        f.dst_host = rep.dst_host.clone();
        let users: BTreeSet<&str> = ids.iter().map(|i| t(i).user.as_str()).filter(|u| !u.is_empty()).collect();
        f.user = users.iter().next().map(|s| s.to_string()).unwrap_or_default();
        f.detail = format!("sources: {}{}", names.join(", "), if users.len() > 1 { format!("; users: {}", users.iter().copied().collect::<Vec<_>>().join(", ")) } else { String::new() });
        f.target = dst;
        if !logged {
            f.reason("No event log holds this connection: only these artifacts show it");
        }
        f.ev = rep.ev.clone();
        f.related = ids.into_iter().take(300).collect();
        out.push(f);
    }
    out
}

const NEAR: i64 = 15 * 60 * 1_000_000;

/// Incoming RDP sessions that left traces in artifacts but not in the event logs.
pub fn rdp_in(fs: &[Finding], sessions: &[Session], files: &[FileInfo]) -> Vec<Finding> {
    // event-log times of RDP activity per host
    let mut logged: BTreeMap<&str, Vec<i64>> = BTreeMap::new();
    for f in fs {
        if f.eid != 0 && f.ts != NO_TS && f.dir == Dir::In && (f.cat == Cat::Rdp || matches!(f.logon_type, 7 | 10 | 12)) {
            logged.entry(f.host.as_str()).or_default().push(f.ts);
        }
    }
    for v in logged.values_mut() {
        v.sort_unstable();
    }
    // what the logs of a host cover: the logs that record RDP logons
    let mut cover: BTreeMap<&str, Vec<(i64, i64)>> = BTreeMap::new();
    for fi in files {
        for l in &fi.logs {
            let n = l.name.to_ascii_lowercase();
            if l.records > 0 && l.min_ts < l.max_ts && !n.contains("shadow copy") && n.contains("terminalservices-localsessionmanager") {
                cover.entry(fi.host.as_str()).or_default().push((l.min_ts, l.max_ts));
            }
        }
    }
    let mut hits: BTreeMap<(&str, bool), Vec<(i64, u32)>> = BTreeMap::new();
    for f in fs {
        if !f.tags.contains(&"rdp-in") || f.eid != 0 {
            continue;
        }
        // hourly or daily summaries and times of a registry key are not the time of a session
        let exact = f.rule == "RDP-IN-ART" && f.title.starts_with("Last incoming RDP session connected") || f.rule == "EXEC-ART" && ["Prefetch evidence", "BAM evidence", "UserAssist evidence", "Change journal"].iter().any(|k| f.title.contains(k));
        if !exact {
            continue;
        }
        let mut ts = vec![f.ts];
        ts.extend(f.extra_refs.iter().map(|r| r.3));
        ts.retain(|t| *t != NO_TS);
        ts.sort_unstable();
        ts.dedup();
        for t in ts {
            let h = f.host.as_str();
            let near = logged.get(h).is_some_and(|v| {
                let i = v.partition_point(|x| *x < t - NEAR);
                v.get(i).is_some_and(|x| *x <= t + NEAR)
            });
            if near || sessions.iter().any(|s| s.host == h && matches!(s.logon_type, 7 | 10 | 12) && s.start - NEAR <= t && s.end != NO_TS && t <= s.end + NEAR) {
                continue;
            }
            let covered = match cover.get(h) {
                Some(c) => c.iter().any(|(a, b)| *a < t - NEAR && t + NEAR < *b),
                // timelines do not say which logs they include: covered between two logged sessions
                None => logged.get(h).is_some_and(|v| v[0] < t && t < v[v.len() - 1]),
            };
            hits.entry((h, covered)).or_default().push((t, f.id));
        }
    }
    let mut out = Vec::new();
    for ((h, covered), mut v) in hits {
        v.sort_unstable();
        // one session shows up in several artifacts
        let mut times: Vec<i64> = Vec::new();
        for (t, _) in &v {
            if times.last().is_none_or(|l| *t - *l > NEAR) {
                times.push(*t);
            }
        }
        let ids: BTreeSet<u32> = v.iter().map(|x| x.1).collect();
        let rep = &fs[v[0].1 as usize];
        let n = times.len();
        let title = if covered { format!("Incoming RDP session at {} time(s) that the event logs cover but do not record", n) } else { format!("Incoming RDP sessions at {} time(s) known only from other artifacts", n) };
        let mut f = Finding::new(Cat::Rdp, "COR-RDP-IN", title, if covered { SEV_HIGH } else { SEV_MED }, Dir::In).mitre(if covered { &["T1021.001", "T1070.001"] } else { &["T1021.001"] });
        f.ts = v[0].0;
        f.last_ts = v[v.len() - 1].0;
        f.host = h.to_string();
        f.detail = format!("times (UTC): {}{}", times.iter().take(40).map(|t| fmt_ts(*t)).collect::<Vec<_>>().join(", "), if n > 40 { " …" } else { "" });
        f.target = "rdpclip / tstheme execution, virtual input devices".into();
        f.reason(if covered {
            "The log of RDP sessions reaches further back than this time and holds no session near it: records may have been removed. Hyper-V enhanced sessions and Windows Sandbox start the same programs"
        } else {
            "The event logs do not reach back to this time (rolled over, cleared or missing)"
        });
        f.ev = rep.ev.clone();
        f.related = ids.into_iter().take(300).collect();
        out.push(f);
    }
    out
}

/// Logs Windows writes from the first day on, so a late start needs an explanation.
const ALWAYS: [(&str, &str); 4] = [("security.evtx", "Security"), ("system.evtx", "System"), ("application.evtx", "Application"), ("microsoft-windows-terminalservices-localsessionmanager%4operational.evtx", "Terminal Services session")];
const DAY: i64 = 86_400_000_000;

/// The event logs themselves: missing, started anew long after the installation, or cut.
pub fn log_gaps(fs: &[Finding], files: &[FileInfo], installs: &[(u32, i64, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (fi_no, fi) in files.iter().enumerate() {
        if fi.logs.is_empty() || !fi.native {
            continue;
        }
        // the logs of the running system: not shadow copies, collections or old installations
        let live = |n: &str| {
            let l = n.to_ascii_lowercase();
            let p = l.find('\\').map(|i| &l[i..]).unwrap_or(&l);
            !l.starts_with("shadow copy") && !l.contains(": shadow copy") && !l.ends_with("(deleted)") && p.starts_with("\\windows\\system32\\winevt\\logs\\")
        };
        let mut have: BTreeMap<String, usize> = BTreeMap::new();
        for (i, l) in fi.logs.iter().enumerate() {
            if live(&l.name) {
                have.entry(l.name.rsplit('\\').next().unwrap_or("").to_ascii_lowercase()).or_insert(i);
            }
        }
        let image = fi.format.starts_with("disk image");
        let installed = installs.iter().filter(|x| x.0 as usize == fi_no).map(|x| x.1).max().unwrap_or(NO_TS);
        let mk = |title: String, sev: u8, ts: i64, log: Option<usize>, row: u64| {
            let mut f = Finding::new(Cat::Evasion, "COR-LOG-GAP", title, sev, Dir::Local).mitre(&["T1070.001"]);
            f.ts = ts;
            f.last_ts = ts;
            f.host = fi.host.clone();
            f.host_from_file = true;
            f.ev.file = fi_no as u32;
            f.ev.parser = "LateralTrace".into();
            f.ev.ts_desc = "Creation Time".into();
            if let Some(i) = log {
                f.ev.row = row;
                f.ev.line = i as u64 + 1;
                f.ev.artifact = fi.logs[i].name.clone();
                f.target = f.ev.artifact.clone();
            }
            f
        };
        if image && have.len() >= 10 {
            for (file, name) in ALWAYS {
                if !have.contains_key(file) {
                    let mut f = mk(format!("Event log missing: {}", name), SEV_HIGH, NO_TS, None, 0);
                    f.target = format!("\\Windows\\System32\\winevt\\Logs\\{}", file);
                    f.reason(format!("The folder holds {} other logs; Windows creates this one itself and never deletes it", have.len()));
                    out.push(f);
                }
            }
        }
        for (file, &i) in &have {
            let l = &fi.logs[i];
            if l.ids.is_empty() {
                continue;
            }
            let mut r = l.ids.clone();
            r.sort_unstable();
            r.dedup();
            let (first_id, first_ts) = (r[0].0, r[0].3);
            // started anew
            if let Some((_, name)) = ALWAYS.iter().find(|a| a.0 == file) {
                if image && installed != NO_TS && first_id <= 3 && first_ts > installed + 3 * DAY {
                    let known = fs.iter().find(|f| f.rule == "LOG-CLEAR" && f.host == fi.host && (f.ts - first_ts).abs() < 3_600_000_000);
                    let mut f = mk(format!("{} event log starts anew on {}", name, fmt_ts(first_ts)), if known.is_some() { SEV_MED } else { SEV_HIGH }, first_ts, Some(i), first_id);
                    f.reason(format!("Its oldest record has number {}, but Windows was installed on {} and writes this log from the start: the log was cleared, deleted or replaced", first_id, fmt_ts(installed)));
                    match known {
                        Some(k) => {
                            f.related.push(k.id);
                            f.reason("The clearing itself is recorded");
                        }
                        None => f.reason("No record says who cleared it"),
                    }
                    out.push(f);
                }
            }
            // record numbers missing inside the log
            if l.errors == 0 && l.bad_chunks == 0 && l.unreadable == 0 {
                let mut gaps: Vec<(u64, u64, i64, i64)> = Vec::new();
                for w in r.windows(2) {
                    if w[1].0 > w[0].1 + 1 {
                        gaps.push((w[0].1 + 1, w[1].0 - 1, w[0].4, w[1].3));
                    }
                }
                for c in &r {
                    if c.1 - c.0 + 1 > c.2 as u64 {
                        gaps.push((c.0, c.1, c.3, c.4));
                    }
                }
                if !gaps.is_empty() && gaps.len() <= 20 {
                    gaps.sort_unstable();
                    let g = gaps[0];
                    let key = ["security.evtx", "system.evtx"].contains(&file.as_str()) || file.contains("terminalservices") || file.contains("rdpcorets");
                    let name = l.name.rsplit('\\').next().unwrap_or("").trim_end_matches(".evtx").replace("%4", "/");
                    let mut f = mk(format!("Records missing inside the event log {}", name), if key { SEV_HIGH } else { SEV_MED }, g.2, Some(i), g.0);
                    f.last_ts = gaps[gaps.len() - 1].3;
                    f.detail = gaps.iter().take(10).map(|g| format!("record numbers {}-{} between {} and {}", g.0, g.1, fmt_ts(g.2), fmt_ts(g.3))).collect::<Vec<_>>().join("; ");
                    f.reason("Windows numbers the records of a log without gaps; single records can only disappear by editing the file or by damage");
                    out.push(f);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rdp(rule: &'static str, key: &str, dst: &str, ts: i64) -> Finding {
        let mut f = Finding::new(Cat::Rdp, rule, "x", SEV_LOW, Dir::Out);
        (f.agg_key, f.dst_ip, f.ts, f.last_ts, f.host) = (key.into(), dst.into(), ts, ts, "PC1".into());
        f
    }
    #[test]
    fn destinations() {
        let mut v = vec![rdp("REG", "tsc|a", "10.0.0.5", 5), rdp("RDP-OUT-ART", "rdpjump|a", "10.0.0.5", 9), rdp("REG", "tsc|b", "10.0.0.6", 5), rdp("REG", "tscmru|b", "10.0.0.6", 5)];
        for (i, f) in v.iter_mut().enumerate() {
            f.id = i as u32;
        }
        let o = rdp_out(&v);
        assert_eq!(o.len(), 1); // two registry keys are one source
        assert_eq!((o[0].sev, o[0].ts, o[0].last_ts, o[0].related.len()), (SEV_MED, 5, 9, 2));
    }
    #[test]
    fn unrecorded_session() {
        let h = 3_600_000_000i64;
        let mut a = Finding::new(Cat::Rdp, "EXEC-ART", "RDP clipboard — Prefetch evidence", SEV_LOW, Dir::In);
        (a.host, a.ts, a.last_ts) = ("PC1".into(), 100 * h, 100 * h);
        a.tag("rdp-in");
        let mut lp = LogPart::new("\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx");
        lp.name = "\\Windows\\System32\\winevt\\Logs\\".to_string() + lp.name.rsplit('\\').next().unwrap_or("");
        (lp.records, lp.min_ts, lp.max_ts) = (10, 50 * h, 200 * h);
        let mut fi = FileInfo { host: "PC1".into(), logs: vec![lp], ..Default::default() };
        let o = rdp_in(&[a.clone()], &[], &[fi.clone()]);
        assert_eq!((o.len(), o[0].sev), (1, SEV_HIGH));
        fi.logs[0].min_ts = 150 * h;
        let o = rdp_in(&[a.clone()], &[], &[fi.clone()]);
        assert_eq!((o.len(), o[0].sev), (1, SEV_MED));
        let mut l = Finding::new(Cat::Rdp, "LSM", "logon", SEV_LOW, Dir::In);
        (l.host, l.ts, l.eid, l.id) = ("PC1".into(), 100 * h + 60_000_000, 21, 1);
        assert!(rdp_in(&[a, l], &[], &[fi]).is_empty());
    }
    #[test]
    fn gaps() {
        let h = 3_600_000_000i64;
        let mut lp = LogPart::new("\\Windows\\System32\\winevt\\Logs\\Security.evtx");
        lp.name = "\\Windows\\System32\\winevt\\Logs\\".to_string() + lp.name.rsplit('\\').next().unwrap_or("");
        lp.ids = vec![(1, 90, 90, 9000 * h, 9001 * h), (91, 180, 88, 9001 * h, 9002 * h)];
        let fi = FileInfo { host: "PC1".into(), native: true, format: "disk image: E01".into(), logs: vec![lp], ..Default::default() };
        let o = log_gaps(&[], &[fi], &[(0, h, "Windows".into())]);
        assert_eq!(o.len(), 2);
        assert!(o[0].title.contains("starts anew") && o[1].title.contains("Records missing"));
    }
}
