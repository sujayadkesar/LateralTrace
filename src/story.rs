//! Deterministic narrative ("executive story"). Every sentence is generated from
//! findings and carries references to finding ids; nothing is inferred beyond
//! what the rules and correlations state.

use crate::correlate::Analysis;
use crate::model::*;
use crate::util::*;
use std::collections::{BTreeMap, BTreeSet};

/// A timestamp inside narrative text: emitted as a token (U+0001 µs U+0001) that the
/// report renders in the reader's chosen time zone.
fn tsm(us: i64) -> String {
    if us == NO_TS {
        "unknown time".into()
    } else {
        format!("\u{1}{}\u{1}", us)
    }
}

pub enum Seg {
    T(String),
    B(String),
    R(u32, String),
}

pub struct Para {
    pub head: &'static str,
    pub kind: &'static str,
    pub segs: Vec<Seg>,
}

struct P {
    segs: Vec<Seg>,
}
impl P {
    fn new() -> P {
        P { segs: Vec::new() }
    }
    fn t(&mut self, s: impl Into<String>) -> &mut Self {
        self.segs.push(Seg::T(s.into()));
        self
    }
    fn b(&mut self, s: impl Into<String>) -> &mut Self {
        self.segs.push(Seg::B(s.into()));
        self
    }
    fn r(&mut self, id: u32) -> &mut Self {
        self.segs.push(Seg::R(id, format!("#{}", id)));
        self
    }
    fn done(self, head: &'static str, kind: &'static str) -> Para {
        Para { head, kind, segs: self.segs }
    }
}

fn who(f: &Finding) -> String {
    if f.user.is_empty() {
        return String::new();
    }
    if f.domain.is_empty() || f.domain == "-" {
        f.user.clone()
    } else {
        format!("{}\\{}", f.domain, f.user)
    }
}

fn src_of(f: &Finding) -> String {
    match (f.src_host.is_empty(), f.src_ip.is_empty()) {
        (false, false) => format!("{} ({})", f.src_host, f.src_ip),
        (false, true) => f.src_host.clone(),
        (true, false) => f.src_ip.clone(),
        _ => String::new(),
    }
}

fn dst_of(f: &Finding) -> String {
    match (f.dst_host.is_empty(), f.dst_ip.is_empty()) {
        (false, false) => format!("{} ({})", f.dst_host, f.dst_ip),
        (false, true) => f.dst_host.clone(),
        (true, false) => f.dst_ip.clone(),
        _ => String::new(),
    }
}

fn node_label(id: &str) -> String {
    id.split_once(':').map(|x| x.1.to_string()).unwrap_or_else(|| id.to_string())
}

pub fn build(a: &Analysis) -> (Vec<Para>, Vec<u32>) {
    let fs = &a.findings;
    let live = |f: &&Finding| !f.lite;
    let mut paras = Vec::new();
    let sev_count = |s: u8| fs.iter().filter(live).filter(|f| f.sev == s).count();
    let n_hosts = a.hosts.iter().filter(|h| !h.files.is_empty()).count();

    // 1. scope
    {
        let mut p = P::new();
        // plaso timelines, disk images, collected files and folders of event logs
        let img = a.files.iter().filter(|f| f.native && f.format.starts_with("disk image")).count();
        let col = a.files.iter().filter(|f| f.native).count() - img;
        let nat = a.files.iter().filter(|f| !f.native && !f.logs.is_empty()).count();
        let mut what = Vec::new();
        if a.files.len() > nat + img + col {
            what.push(format!("{} timeline file(s)", a.files.len() - nat - img - col));
        }
        if img > 0 {
            what.push(format!("{} disk image(s)", img));
        }
        if col > 0 {
            what.push(format!("{} set(s) of collected files", col));
        }
        if nat > 0 {
            what.push(format!("{} folder(s) of Windows event logs", nat));
        }
        if what.is_empty() {
            what.push("0 input files".to_string());
        }
        p.t(format!("{} with {} events were analysed", what.join(" and "), a.rows));
        if n_hosts > 0 {
            p.t(format!(", containing evidence from {} host(s)", n_hosts));
        }
        if a.min_ts != NO_TS {
            p.t(format!("; recorded activity spans {} to {}", tsm(a.min_ts), tsm(a.max_ts)));
        }
        p.t(". The rules produced ");
        p.b(format!("{} critical, {} high and {} medium", sev_count(SEV_CRIT), sev_count(SEV_HIGH), sev_count(SEV_MED)));
        p.t(format!(" findings (plus {} low / informational context events)", sev_count(SEV_LOW) + sev_count(SEV_INFO)));
        let lm_edges = a.edges.iter().filter(|e| e.n_ok + e.n_other > 0 && !e.saved_only && e.method != "Kerberos TGS" && e.method != "NTLM").count();
        p.t(format!(" and reconstructed {} distinct source → target access paths.", lm_edges));
        if let Some((x, y, n, of)) = a.peak {
            p.t(format!(" {} of the {} critical and high findings fall between {} and {}. Remote access outside this period can be ordinary administration; compare it with what is normal in this network.", n, of, tsm(x), tsm(y)));
        }
        paras.push(p.done("Scope", "scope"));
    }

    // 2. initial access
    {
        let mut p = P::new();
        if let Some((fid, label)) = a.first_access {
            let f = &fs[fid as usize];
            p.b(format!("{}: ", label));
            p.t(format!("{} on {}", f.title, f.host));
            let w = who(f);
            if !w.is_empty() {
                p.t(format!(" as {}", w));
            }
            let s = src_of(f);
            if !s.is_empty() {
                p.t(format!(" from {}", s));
            }
            p.t(format!(" at {} ", tsm(f.ts)));
            p.r(f.id);
            p.t(".");
            // brute force before it
            for bf in fs.iter().filter(live).filter(|b| b.rule == "COR-BRUTE" && b.host == f.host && (b.src_ip == f.src_ip && !b.src_ip.is_empty() || b.src_host == f.src_host && !b.src_host.is_empty()) && b.ts <= f.ts) {
                p.t(" It was preceded by ");
                p.t(bf.title.to_lowercase());
                p.t(format!(" between {} and {} ", tsm(bf.ts), tsm(bf.last_ts)));
                p.r(bf.id);
                p.t(".");
                break;
            }
            for g in fs.iter().filter(live).filter(|g| g.rule == "COR-BRUTE-OK" && g.related.contains(&f.id)) {
                p.t(" This logon was correlated as a ");
                p.b("successful brute force");
                p.t(" ");
                p.r(g.id);
                p.t(".");
                break;
            }
        } else {
            p.t("No inbound remote access could be identified as a first access point in the loaded timelines.");
        }
        // external sources overview
        let mut ext: BTreeMap<String, (i64, u32, BTreeSet<&'static str>, u64)> = BTreeMap::new();
        for f in fs.iter().filter(live) {
            if f.dir == Dir::In && is_external_ip(&f.src_ip) && f.outcome == Outcome::Ok && !f.method.is_empty() {
                let e = ext.entry(f.src_ip.clone()).or_insert((f.ts, f.id, BTreeSet::new(), 0));
                if f.ts < e.0 {
                    e.0 = f.ts;
                    e.1 = f.id;
                }
                e.2.insert(f.method);
                e.3 += 1;
            }
        }
        if !ext.is_empty() {
            p.t(format!(" Successful inbound access from {} public IP address(es) was recorded: ", ext.len()));
            let mut v: Vec<_> = ext.into_iter().collect();
            v.sort_by_key(|x| (x.1 .0, x.1 .1));
            for (i, (ip, (ts, id, m, n))) in v.iter().take(10).enumerate() {
                if i > 0 {
                    p.t("; ");
                }
                p.b(ip.clone());
                p.t(format!(" via {} ({} event(s), first {}) ", m.iter().copied().collect::<Vec<_>>().join("/"), n, tsm(*ts)));
                p.r(*id);
            }
            p.t(".");
        }
        paras.push(p.done("Initial access", "entry"));
    }

    // 3. lateral movement chains
    {
        let mut p = P::new();
        if a.chains.is_empty() {
            let mut es: Vec<_> = a.edges.iter().filter(|e| e.n_ok + e.n_other > 0 && !e.saved_only && e.method != "Kerberos TGS" && e.method != "NTLM").collect();
            es.sort_by(|x, y| y.sev.cmp(&x.sev).then(x.first.cmp(&y.first)));
            if es.is_empty() {
                p.t("No successful host-to-host movement was reconstructed.");
            } else {
                p.t("No multi-hop chain was found; the most significant single-hop accesses are: ");
                for (i, e) in es.iter().take(8).enumerate() {
                    if i > 0 {
                        p.t("; ");
                    }
                    p.b(format!("{} → {}", node_label(&e.src), node_label(&e.dst)));
                    p.t(format!(" via {} ({} event(s), first {}) ", e.method, e.n_ok + e.n_other, tsm(e.first)));
                    if let Some(fid) = e.fids.first() {
                        p.r(*fid);
                    }
                }
                p.t(".");
            }
        } else {
            for (ci, c) in a.chains.iter().take(3).enumerate() {
                if ci > 0 {
                    p.t(" ");
                }
                p.b(format!("Chain {}: ", ci + 1));
                let e0 = &a.edges[c.steps[0].edge as usize];
                p.b(node_label(&e0.src));
                for st in &c.steps {
                    let e = &a.edges[st.edge as usize];
                    let f = &fs[st.fid as usize];
                    let w = who(f);
                    p.t(format!(" → [{}{}, {}] ", e.method, if w.is_empty() { String::new() } else { format!(" as {}", w) }, tsm(st.ts)));
                    p.r(st.fid);
                    p.t(" → ");
                    p.b(node_label(&e.dst));
                }
                p.t(".");
            }
            let reached: BTreeSet<String> = a.chains.iter().flat_map(|c| c.steps.iter().map(|s| node_label(&a.edges[s.edge as usize].dst))).collect();
            p.t(format!(" Hosts reached through chains: {}.", reached.into_iter().collect::<Vec<_>>().join(", ")));
            p.t(if a.chain_window_us > 0 {
                format!(" Each step is the earliest successful event on that path after the previous step, and no more than {} after it.", fmt_dur(a.chain_window_us))
            } else {
                " Each step is the earliest successful event on that path occurring after the previous step.".to_string()
            });
        }
        paras.push(p.done("Lateral movement", "lm"));
    }

    // 4. accounts
    {
        let mut p = P::new();
        let mut acc: Vec<_> = a.accounts.iter().filter(|x| !x.methods.is_empty() && x.ok > 0).collect();
        acc.sort_by(|x, y| y.sev.cmp(&x.sev).then(y.hosts.len().cmp(&x.hosts.len())).then(x.first.cmp(&y.first)));
        if acc.is_empty() {
            p.t("No account with successful remote access was identified.");
        } else {
            p.t(format!("{} account(s) were used for successful remote access. ", acc.len()));
            for (i, x) in acc.iter().take(10).enumerate() {
                if i > 0 {
                    p.t("; ");
                }
                p.b(x.name.clone());
                let mut flags = Vec::new();
                if x.admin {
                    flags.push("administrative logons");
                }
                if x.created {
                    flags.push("created during the timeline");
                }
                if x.priv_group {
                    flags.push("added to a privileged group");
                }
                if !flags.is_empty() {
                    p.t(format!(" ({})", flags.join(", ")));
                }
                p.t(format!(
                    " — {} host(s) [{}] via {}, {} – {} ",
                    x.hosts.len(),
                    x.hosts.keys().take(6).cloned().collect::<Vec<_>>().join(", "),
                    x.methods.keys().take(5).cloned().collect::<Vec<_>>().join("/"),
                    tsm(x.first),
                    tsm(x.last)
                ));
                if let Some(id) = x.sample.first() {
                    p.r(*id);
                }
            }
            p.t(".");
        }
        let created: Vec<&Finding> = fs.iter().filter(live).filter(|f| f.cat == Cat::Account && f.sev >= SEV_MED).collect();
        if !created.is_empty() {
            p.t(format!(" Account changes ({}): ", created.len()));
            for (i, f) in created.iter().take(8).enumerate() {
                if i > 0 {
                    p.t("; ");
                }
                p.t(format!("{} on {} at {} ", f.title, f.host, tsm(f.ts)));
                p.r(f.id);
            }
            p.t(".");
        }
        paras.push(p.done("Accounts", "accounts"));
    }

    // helper: a category digest paragraph
    let digest = |cats: &[Cat], head: &'static str, kind: &'static str, none: &str, min_sev: u8| -> Para {
        let mut p = P::new();
        let items: Vec<&Finding> = fs.iter().filter(live).filter(|f| cats.contains(&f.cat) && f.sev >= min_sev).collect();
        if items.is_empty() {
            p.t(none.to_string());
            return p.done(head, kind);
        }
        let mut by: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
        for f in &items {
            by.entry(f.title.clone()).or_default().push(f);
        }
        let mut groups: Vec<(String, Vec<&Finding>)> = by.into_iter().collect();
        groups.sort_by(|x, y| {
            let sx = x.1.iter().map(|f| f.sev).max().unwrap_or(0);
            let sy = y.1.iter().map(|f| f.sev).max().unwrap_or(0);
            sy.cmp(&sx).then(x.1[0].ts.cmp(&y.1[0].ts))
        });
        for (i, (title, v)) in groups.iter().take(10).enumerate() {
            if i > 0 {
                p.t(" ");
            }
            let hosts: BTreeSet<&str> = v.iter().map(|f| f.host.as_str()).collect();
            p.b(title.clone());
            let total: u64 = v.iter().map(|f| f.count.max(1) as u64).sum();
            p.t(format!(" — {} occurrence(s) on {}; first {} ", total, hosts.into_iter().take(6).collect::<Vec<_>>().join(", "), tsm(v[0].ts)));
            let mut extra = Vec::new();
            let f0 = v[0];
            let s = src_of(f0);
            if !s.is_empty() {
                extra.push(format!("from {}", s));
            }
            let d = dst_of(f0);
            if !d.is_empty() {
                extra.push(format!("to {}", d));
            }
            let w = who(f0);
            if !w.is_empty() {
                extra.push(format!("account {}", w));
            }
            if !f0.target.is_empty() && f0.target.len() < 80 {
                extra.push(format!("target {}", f0.target));
            }
            if !extra.is_empty() {
                p.t(format!("({}) ", extra.join(", ")));
            }
            for f in v.iter().take(3) {
                p.r(f.id);
                p.t(" ");
            }
            p.t(".");
        }
        if groups.len() > 10 {
            p.t(format!(" … and {} more finding types in this area.", groups.len() - 10));
        }
        p.done(head, kind)
    };
    paras.push(digest(&[Cat::PsExec, Cat::Service, Cat::Wmi, Cat::WinRm, Cat::Task, Cat::Dcom, Cat::RemoteRegistry, Cat::Exec, Cat::Transfer], "Remote execution & tool transfer", "exec", "No remote execution (PsExec, services, WMI, WinRM, tasks, DCOM) of medium or higher severity was identified.", SEV_MED));
    paras.push(digest(&[Cat::CredAccess, Cat::Kerberos, Cat::Ntlm, Cat::Auth], "Credential access & authentication attacks", "cred", "No credential-access activity of medium or higher severity was identified.", SEV_HIGH));
    paras.push(digest(&[Cat::Rat, Cat::Tunnel, Cat::Vpn], "Remote access tools, tunnels and VPN", "rat", "No third-party remote access tool, tunnelling tool or VPN usage was identified.", SEV_LOW));
    // exit routes: outbound to external addresses
    {
        let mut p = P::new();
        let mut v: Vec<&Finding> = fs.iter().filter(live).filter(|f| f.dir == Dir::Out && (is_external_ip(&f.dst_ip) || (f.cat == Cat::Transfer && f.sev >= SEV_HIGH) || f.cat == Cat::Tunnel)).collect();
        v.sort_by_key(|f| (f.ts, f.id));
        if v.is_empty() {
            p.t("No outbound connection to a public address, tunnel or exfiltration tool was identified.");
        } else {
            p.t(format!("{} outbound event(s) towards public addresses, tunnels or exfiltration tools: ", v.len()));
            for (i, f) in v.iter().take(10).enumerate() {
                if i > 0 {
                    p.t("; ");
                }
                p.t(format!("{} from {}", f.title, f.host));
                let d = dst_of(f);
                if !d.is_empty() {
                    p.t(format!(" to {}", d));
                }
                p.t(format!(" at {} ", tsm(f.ts)));
                p.r(f.id);
            }
            p.t(".");
        }
        paras.push(p.done("Exit routes & outbound access", "exit"));
    }
    paras.push(digest(&[Cat::Evasion, Cat::Defense], "Defense evasion & security alerts", "evasion", "No log clearing, security-tool tampering or antivirus detections were identified.", SEV_MED));

    // last activity
    {
        let mut p = P::new();
        if let Some(f) = fs.iter().filter(live).filter(|f| f.sev >= SEV_MED && f.ts != NO_TS).max_by_key(|f| (f.last_ts.max(f.ts), f.id)) {
            p.t(format!("The last medium-or-higher event is {} on {} at {} ", f.title.to_lowercase(), f.host, tsm(f.last_ts.max(f.ts))));
            p.r(f.id);
            p.t(".");
        } else {
            p.t("No medium-or-higher findings.");
        }
        paras.push(p.done("Last observed activity", "last"));
    }
    // caveats
    {
        let mut p = P::new();
        p.t("All statements are produced by deterministic rules and correlations; every reference (#id) opens the finding and the original event it comes from. ");
        let inferred = fs.iter().filter(live).filter(|f| f.inferred).count();
        if inferred > 0 {
            p.t(format!("{} finding(s) carry a source that was inferred by time correlation (marked 'inferred'); verify these manually. ", inferred));
        }
        let fromfile = a.files.iter().filter(|f| f.host_source.contains("file name") || f.host_source.contains("no host")).count();
        if fromfile > 0 {
            p.t(format!("For {} file(s) the host name was derived from the file name because no event-log Computer field was present. ", fromfile));
        }
        let lost: Vec<&FileInfo> = a.files.iter().filter(|f| !f.lost.is_empty()).collect();
        if !lost.is_empty() {
            p.t("Evidence is incomplete: ");
            for (i, f) in lost.iter().take(6).enumerate() {
                p.t(if i > 0 { "; " } else { "" });
                p.b(base_name(&f.path));
                p.t(format!(" ({})", f.lost[0]));
            }
            p.t(". What lies in the missing part is not in this report. ");
        }
        // what the event logs could not tell
        let gaps: Vec<&Finding> = fs.iter().filter(live).filter(|f| matches!(f.rule, "COR-LOG-GAP" | "LOG-CLEAR" | "LOG-OFF")).collect();
        if !gaps.is_empty() {
            p.t("Event logs were cleared, switched off or are missing on ");
            let mut seen: Vec<&str> = Vec::new();
            for f in &gaps {
                if !seen.contains(&f.host.as_str()) && seen.len() < 6 {
                    if !seen.is_empty() {
                        p.t(", ");
                    }
                    p.b(if f.host.is_empty() { "a host".to_string() } else { f.host.clone() });
                    p.t(" (");
                    p.r(f.id);
                    p.t(")");
                    seen.push(f.host.as_str());
                }
            }
            p.t("; for that time, remote access is reconstructed from the registry, prefetch, SRUM, jump lists and other artifacts, which show less than the logs would. ");
        }
        p.t("Artefacts without an embedded host name (registry, prefetch, file system) are attributed to the computer their timeline, image or folder comes from. Times are kept as UTC internally and shown in the time zone selected in the report header; events whose timestamp is implausible (before 1995 or far in the future) are excluded from the time span.");
        paras.push(p.done("Method & caveats", "caveats"));
    }

    // key findings
    let mut key: Vec<&Finding> = fs.iter().filter(live).filter(|f| f.sev >= SEV_HIGH).collect();
    key.sort_by(|x, y| y.sev.cmp(&x.sev).then(x.ts.cmp(&y.ts)).then(x.id.cmp(&y.id)));
    let key_ids = key.iter().take(80).map(|f| f.id).collect();
    (paras, key_ids)
}
