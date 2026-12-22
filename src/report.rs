//! Report generation: serialises the analysis to JSON and embeds it in the
//! self-contained HTML template (no external resources).

use crate::correlate::Analysis;
use crate::kb;
use crate::model::*;
use crate::story::{self, Seg};
use crate::util::*;
use std::collections::BTreeSet;

/// The report app is kept in parts (markup, style, scripts) and joined at compile time.
const TEMPLATE: &str = concat!(
    include_str!("../assets/report/01_head.html"),
    include_str!("../assets/report/02_style.css"),
    include_str!("../assets/report/03_body.html"),
    include_str!("../assets/report/04_core.js"),
    include_str!("../assets/report/05_canvas.js"),
    include_str!("../assets/report/06_report.js"),
    include_str!("../assets/report/07_graph.js"),
    include_str!("../assets/report/08_views.js"),
    include_str!("../assets/report/08b_export.js"),
    include_str!("../assets/report/08c_figures.js"),
    include_str!("../assets/report/09_main.js"),
    include_str!("../assets/report/10_tail.html"),
);

pub struct Meta {
    pub case: String,
    pub generated: i64,
    pub version: &'static str,
    pub elapsed: f64,
    pub command: String,
}

fn finding_json(j: &mut Jw, f: &Finding, raw: bool) {
    j.obj();
    j.ki("i", f.id as i64);
    j.ki("t", f.ts);
    if f.last_ts != f.ts && f.last_ts != NO_TS {
        j.ki("t2", f.last_ts);
    }
    j.ks("c", f.cat.code()).ks("r", f.rule).ks("n", &f.title).ki("s", f.sev as i64).ks("d", f.dir.code());
    j.ks("h", &f.host);
    if f.host_from_file {
        j.kb("hf", true);
    }
    j.ks("si", &f.src_ip).ks("sh", &f.src_host).ks("di", &f.dst_ip).ks("dh", &f.dst_host);
    j.ks("u", &f.user).ks("dm", &f.domain);
    if f.logon_type > 0 {
        j.ki("ty", f.logon_type as i64);
    }
    if f.logon_id != 0 {
        j.ks("lid", &format!("0x{:x}", f.logon_id));
    }
    j.ks("p", &f.process).ks("cl", &f.cmdline);
    if f.eid > 0 {
        j.ki("e", f.eid as i64);
    }
    j.ks("pv", &f.provider).ks("o", f.outcome.code()).ks("st", &f.status).ks("au", &f.auth).ks("tg", &f.target).ks("x", &f.detail);
    if !f.reasons.is_empty() {
        j.str_arr("why", &f.reasons);
    }
    if !f.mitre.is_empty() {
        j.str_arr("m", &f.mitre);
    }
    j.ks("me", f.method);
    if f.session >= 0 {
        j.ki("ses", f.session);
    }
    if f.inferred {
        j.kb("inf", true);
    }
    if !f.related.is_empty() {
        j.int_arr("rel", &f.related);
    }
    if !f.tags.is_empty() {
        j.str_arr("tags", &f.tags);
    }
    if f.count > 1 {
        j.ki("cnt", f.count as i64);
    }
    j.key("ev").obj();
    j.ki("f", f.ev.file as i64).ki("row", f.ev.row as i64).ki("line", f.ev.line as i64);
    j.ks("ls", &f.ev.log_source).ks("art", &f.ev.artifact).ks("par", &f.ev.parser).ks("tsd", &f.ev.ts_desc);
    if raw {
        j.key("raw").arr();
        for (k, v) in &f.ev.raw {
            j.arr().str(k).str(&truncate(v, 20000)).end_arr();
        }
        j.end_arr();
    }
    j.end_obj();
    if !f.extra_refs.is_empty() {
        j.key("xr").arr();
        for (fi, row, line, ts) in &f.extra_refs {
            j.arr().int(*fi as i64).int(*row as i64).int(*line as i64).int(*ts).end_arr();
        }
        j.end_arr();
    }
    j.end_obj();
}

pub fn build_json(a: &Analysis, meta: &Meta) -> String {
    build_json_with(a, meta, true)
}

/// The report data. `findings`: false leaves `f` empty (the HTML report packs findings itself).
fn build_json_with(a: &Analysis, meta: &Meta, findings: bool) -> String {
    let (paras, key) = story::build(a);
    let mut j = Jw::new();
    j.obj();
    // meta
    j.key("meta").obj();
    j.ks("tool", "LateralTrace").ks("version", meta.version).ks("case", &meta.case).ki("generated", meta.generated);
    j.key("elapsed").float(meta.elapsed);
    j.ks("command", &meta.command);
    j.ki("rows", a.rows as i64).ki("min", a.min_ts).ki("max", a.max_ts).ki("machine_logons", a.machine_logons as i64).ki("dup_records", a.dup_records as i64);
    j.end_obj();
    // categories
    j.key("cats").arr();
    for c in Cat::ALL {
        j.obj().ks("code", c.code()).ks("name", c.name()).end_obj();
    }
    j.end_arr();
    // rules
    j.key("rules").arr();
    for r in kb::RULES {
        j.obj().ks("id", r.id).ks("title", r.title).ks("logic", r.logic).ks("refs", r.refs).end_obj();
    }
    j.end_arr();
    // mitre
    let mut used: BTreeSet<&str> = BTreeSet::new();
    for f in &a.findings {
        for m in &f.mitre {
            used.insert(m);
        }
    }
    j.key("mitre").obj();
    for m in &used {
        let m: &str = m;
        let (n, t) = kb::mitre_info(m);
        j.key(m).arr().str(if n.is_empty() { m } else { n }).str(if t.is_empty() { "Other" } else { t }).end_arr();
    }
    j.end_obj();
    j.str_arr("tactics", kb::TACTIC_ORDER);
    // files
    j.key("files").arr();
    for f in &a.files {
        j.obj();
        j.ks("path", &f.path).ks("format", &f.format).ki("size", f.size as i64).ki("rows", f.rows as i64).ki("cand", f.candidates as i64).ki("findings", f.findings as i64);
        j.ki("errors", f.errors as i64).ks("first_error", &f.first_error).key("sec").float(f.seconds);
        j.ks("host", &f.host).ks("host_source", &f.host_source).ki("min", f.min_ts).ki("max", f.max_ts);
        j.str_arr("warnings", &f.warnings);
        if !f.lost.is_empty() {
            j.str_arr("lost", &f.lost);
        }
        if f.native {
            // read without plaso from a disk image or from collected files
            j.ks("kind", if f.format.starts_with("disk image") { "image" } else { "files" });
        } else if !f.logs.is_empty() {
            j.ks("kind", "evtx");
        }
        if !f.paths.is_empty() {
            j.str_arr("paths", &f.paths);
        }
        if !f.facts.is_empty() {
            j.key("facts").arr();
            for (k, v) in &f.facts {
                j.arr().str(k).str(v).end_arr();
            }
            j.end_arr();
        }
        if !f.arts.is_empty() {
            // [kind, files, size, records, unreadable files, first, last, [notes]]
            j.key("arts").arr();
            for s in &f.arts {
                j.arr().str(&s.name).int(s.files as i64).int(s.bytes as i64).int(s.records as i64).int(s.failed as i64);
                j.int(if s.first == NO_TS { 0 } else { s.first }).int(if s.last == NO_TS { 0 } else { s.last });
                j.arr();
                for n in &s.notes {
                    j.str(n);
                }
                j.end_arr().end_arr();
            }
            j.end_arr();
        }
        if !f.logs.is_empty() {
            // [name, size, records, recovered, damaged records, damaged chunks, first, last]
            j.key("logs").arr();
            for l in &f.logs {
                j.arr();
                j.str(&l.name);
                j.int(l.size as i64).int(l.records as i64).int(l.recovered as i64).int(l.errors as i64).int(l.bad_chunks as i64);
                j.int(if l.records > 0 && l.min_ts != i64::MAX { l.min_ts } else { 0 }).int(if l.records > 0 && l.max_ts != i64::MIN { l.max_ts } else { 0 });
                j.end_arr();
            }
            j.end_arr();
        }
        j.end_obj();
    }
    j.end_arr();
    // findings
    j.key("f").arr();
    if findings {
        for f in a.findings.iter().filter(|f| !f.lite) {
            finding_json(&mut j, f, true);
        }
    }
    j.end_arr();
    // edges
    j.key("edges").arr();
    for e in &a.edges {
        j.obj();
        j.ki("id", e.id as i64).ks("s", &e.src).ks("t", &e.dst).ks("m", e.method).ki("ok", e.n_ok as i64).ki("fail", e.n_fail as i64).ki("oth", e.n_other as i64);
        j.ki("first", e.first).ki("last", e.last).ki("sev", e.sev as i64).kb("inf", e.inferred_only || e.saved_only);
        if e.saved_only {
            j.kb("cfg", true);
        }
        j.key("users").arr();
        for (u, n) in e.users.iter().take(50) {
            j.arr().str(u).int(*n as i64).end_arr();
        }
        j.end_arr();
        j.int_arr("f", &e.fids);
        j.key("ts").arr();
        for (t, _) in e.ok_times.iter().take(3000) {
            j.int(*t);
        }
        j.end_arr();
        j.end_obj();
    }
    j.end_arr();
    // nodes
    j.key("nodes").arr();
    for n in &a.nodes {
        j.obj();
        j.ks("id", &n.id).ks("label", &n.label).ks("kind", n.kind).kb("ext", n.external).ki("first", n.first).ki("last", n.last).ki("sev", n.sev as i64).ki("nf", n.findings as i64);
        j.str_arr("roles", &n.roles.iter().collect::<Vec<_>>());
        j.str_arr("aliases", &n.aliases.iter().collect::<Vec<_>>());
        j.end_obj();
    }
    j.end_arr();
    // sessions
    j.key("sessions").arr();
    for s in &a.sessions {
        if s.events.len() <= 1 && s.procs.is_empty() && !s.admin && a.findings[s.logon_fid as usize].lite {
            continue;
        }
        j.obj();
        j.ki("id", s.id as i64).ks("h", &s.host).ks("lid", &format!("0x{:x}", s.logon_id)).ks("u", &s.user).ks("dm", &s.domain).ks("si", &s.src_ip).ks("sh", &s.src_host);
        j.ki("ty", s.logon_type as i64).ks("k", s.kind).ki("start", s.start).ki("end", s.end).kb("admin", s.admin).ki("lf", s.logon_fid as i64);
        let ev: Vec<u32> = s.events.iter().copied().filter(|&i| !a.findings[i as usize].lite).take(500).collect();
        j.int_arr("ev", &ev);
        j.int_arr("pr", &s.procs);
        j.end_obj();
    }
    j.end_arr();
    // hosts
    j.key("hosts").arr();
    for h in &a.hosts {
        j.obj();
        j.ks("name", &h.name).ki("first", h.first).ki("last", h.last);
        j.str_arr("aliases", &h.aliases.iter().collect::<Vec<_>>());
        j.str_arr("roles", &h.roles.iter().collect::<Vec<_>>());
        for (k, m) in [("ins", &h.in_sources), ("outs", &h.out_targets), ("inm", &h.in_methods), ("outm", &h.out_methods), ("acc", &h.accounts)] {
            j.key(k).arr();
            let mut v: Vec<_> = m.iter().collect();
            v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            for (n, c) in v.into_iter().take(60) {
                j.arr().str(n).int(*c as i64).end_arr();
            }
            j.end_arr();
        }
        j.key("sev").arr();
        for c in h.sev_counts {
            j.int(c as i64);
        }
        j.end_arr();
        let files: Vec<u32> = h.files.iter().copied().collect();
        j.int_arr("files", &files);
        j.int_arr("top", &h.top);
        j.end_obj();
    }
    j.end_arr();
    // accounts
    j.key("accounts").arr();
    for x in &a.accounts {
        j.obj();
        j.ks("name", &x.name).ki("first", x.first).ki("last", x.last).ki("ok", x.ok as i64).ki("fail", x.fail as i64).kb("admin", x.admin).kb("created", x.created).kb("priv", x.priv_group).ki("sev", x.sev as i64);
        for (k, m) in [("hosts", &x.hosts), ("srcs", &x.sources), ("meth", &x.methods)] {
            j.key(k).arr();
            for (n, c) in m.iter().take(60) {
                j.arr().str(n).int(*c as i64).end_arr();
            }
            j.end_arr();
        }
        j.int_arr("sample", &x.sample);
        j.end_obj();
    }
    j.end_arr();
    // resolutions
    j.key("res").arr();
    for r in &a.resolutions {
        j.obj().ks("ip", &r.ip);
        j.key("names").arr();
        for (n, c) in &r.names {
            j.arr().str(n).int(*c as i64).end_arr();
        }
        j.end_arr();
        j.int_arr("refs", &r.refs);
        j.ks("how", r.how);
        j.end_obj();
    }
    j.end_arr();
    // the analysed hosts' own addresses and gateways
    j.key("net").arr();
    for n in &a.net {
        j.obj().ks("ip", &n.ip).ks("host", &n.host).ks("kind", n.kind).ki("first", n.first).ki("last", n.last).end_obj();
    }
    j.end_arr();
    // each host's configured time zone: [host, TimeZoneKeyName, "UTC+05:30" or "", source]
    j.key("tz").arr();
    for t in &a.tz {
        j.arr().str(&t.host).str(&t.name).str(&t.bias.map(crate::tz::bias_label).unwrap_or_default()).str(t.source).end_arr();
    }
    j.end_arr();
    // chains
    j.key("chains").arr();
    for c in &a.chains {
        j.obj().ki("score", c.score).key("steps").arr();
        for s in &c.steps {
            j.obj().ki("e", s.edge as i64).ki("t", s.ts).ki("f", s.fid as i64).end_obj();
        }
        j.end_arr().end_obj();
    }
    j.end_arr();
    // story
    j.key("story").arr();
    for p in &paras {
        j.obj().ks("head", p.head).ks("kind", p.kind).key("segs").arr();
        for s in &p.segs {
            match s {
                Seg::T(t) => {
                    j.obj().ks("t", t).end_obj();
                }
                Seg::B(t) => {
                    j.obj().ks("b", t).end_obj();
                }
                Seg::R(id, t) => {
                    j.obj().ki("r", *id as i64).ks("t", t).end_obj();
                }
            }
        }
        j.end_arr().end_obj();
    }
    j.end_arr();
    j.int_arr("key", &key);
    if let Some((id, label)) = a.first_access {
        j.key("first").obj().ki("id", id as i64).ks("label", label).end_obj();
    }
    if let Some((x, y, n, of)) = a.peak {
        j.key("peak").arr().int(x).int(y).int(n as i64).int(of as i64).end_arr();
    }
    j.str_arr("warnings", &a.warnings);
    j.key("caps").arr();
    for (r, k, t) in &a.caps {
        j.arr().str(r).int(*k as i64).int(*t as i64).end_arr();
    }
    j.end_arr();
    j.end_obj();
    j.s
}

/// Findings per packed block (without their raw event fields).
const F_BLOCK: usize = 10_000;
/// Raw event fields per packed block, uncompressed bytes (a block is unpacked when one of its
/// findings is opened, exported or searched).
const R_BLOCK: usize = 4 << 20;

/// Raw event fields as searchable text: `key \x02 value` joined by \x01, each finding ended by \x00.
fn raw_text(out: &mut String, f: &Finding) {
    let clean = |out: &mut String, s: &str| {
        for c in s.chars() {
            out.push(if (c as u32) <= 2 { '\u{fffd}' } else { c });
        }
    };
    for (i, (k, v)) in f.ev.raw.iter().enumerate() {
        if i > 0 {
            out.push('\x01');
        }
        clean(out, k);
        out.push('\x02');
        clean(out, &truncate(v, 20000));
    }
    out.push('\x00');
}

fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity((data.len() + 2) / 3 * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        s.push(A[(n >> 18) as usize & 63] as char);
        s.push(A[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 { A[(n >> 6) as usize & 63] as char } else { '=' });
        s.push(if c.len() > 2 { A[n as usize & 63] as char } else { '=' });
    }
    s
}

/// Raw-deflate each block, in parallel; returns base64 text per block.
fn pack(blocks: &[String]) -> Vec<String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let out: Vec<std::sync::Mutex<String>> = blocks.iter().map(|_| std::sync::Mutex::new(String::new())).collect();
    let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(blocks.len().max(1)).min(16);
    std::thread::scope(|sc| {
        for _ in 0..n {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= blocks.len() {
                    break;
                }
                let z = miniz_oxide::deflate::compress_to_vec(blocks[i].as_bytes(), 6);
                *out[i].lock().unwrap() = base64(&z);
            });
        }
    });
    out.into_iter().map(|m| m.into_inner().unwrap()).collect()
}

/// The HTML report. Its data is packed: deflate-compressed, base64 text in inert script
/// elements, unpacked by the page (no single huge string, so reports of any size open).
/// Findings are unpacked at load; their raw event fields stay packed until needed.
pub fn render(a: &Analysis, meta: &Meta) -> String {
    let core = build_json_with(a, meta, false);
    let core_len = core.len();
    let emb: Vec<&Finding> = a.findings.iter().filter(|f| !f.lite).collect();
    let mut blocks: Vec<String> = vec![core];
    let mut fman = Vec::new();
    for c in emb.chunks(F_BLOCK) {
        let mut j = Jw::new();
        j.arr();
        for f in c {
            finding_json(&mut j, f, false);
        }
        j.end_arr();
        fman.push((j.s.len(), c.len()));
        blocks.push(j.s);
    }
    let mut rman = Vec::new();
    let mut cur = String::new();
    let mut start = 0usize;
    for (i, f) in emb.iter().enumerate() {
        raw_text(&mut cur, f);
        if cur.len() >= R_BLOCK || i + 1 == emb.len() {
            rman.push((cur.len(), start));
            blocks.push(std::mem::take(&mut cur));
            start = i + 1;
        }
    }
    let packed = pack(&blocks);
    drop(blocks);
    let nf = fman.len();
    let mut man = Jw::new();
    man.obj();
    man.key("c").int(core_len as i64);
    man.key("f").arr();
    for (n, cnt) in &fman {
        man.arr().int(*n as i64).int(*cnt as i64).end_arr();
    }
    man.end_arr();
    man.key("r").arr();
    for (n, st) in &rman {
        man.arr().int(*n as i64).int(*st as i64).end_arr();
    }
    man.end_arr();
    man.end_obj();
    let total: usize = packed.iter().map(|p| p.len() + 64).sum::<usize>() + TEMPLATE.len() + 4096;
    let mut payload = String::with_capacity(total);
    payload.push_str("<script type=\"application/json\" id=\"lt-man\">");
    payload.push_str(&man.s);
    payload.push_str("</script>\n");
    for (i, p) in packed.iter().enumerate() {
        let id = if i == 0 {
            "ltc".to_string()
        } else if i <= nf {
            format!("ltf{}", i - 1)
        } else {
            format!("ltr{}", i - 1 - nf)
        };
        payload.push_str("<script type=\"application/x-lt\" id=\"");
        payload.push_str(&id);
        payload.push_str("\">");
        payload.push_str(p);
        payload.push_str("</script>\n");
    }
    let title = if meta.case.is_empty() { "LateralTrace report".to_string() } else { format!("LateralTrace — {}", meta.case) };
    let title_html = title.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let (head, rest) = TEMPLATE.split_once("__PAYLOAD__").expect("template payload marker");
    let mut html = String::with_capacity(total);
    html.push_str(&head.replacen("__TITLE__", &title_html, 1));
    html.push_str(&payload);
    html.push_str(rest);
    html
}
