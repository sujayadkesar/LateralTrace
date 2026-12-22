//! Rules on artifacts that survive when event logs are missing or were cleared: RDP client
//! and server traces, remote access tool logs, hidden accounts and tasks, port proxies,
//! the change journal ... Used for natively read images and folders; the registry-based
//! ones also for plaso timelines.

use crate::evtx::Evtx;
use crate::input::Rec;
use crate::kb::{self, Tool};
use crate::model::*;
use crate::rules::{port_service, suspicious_action, Engine, Out};
use crate::util::*;

/// Name of a product as it appears in the list of installed programs -> its program.
const INSTALLED: &[(&str, &str)] = &[
    ("anydesk", "anydesk.exe"),
    ("teamviewer", "teamviewer.exe"),
    ("screenconnect client", "screenconnect.clientservice.exe"),
    ("connectwise control", "connectwisecontrol.client.exe"),
    ("rustdesk", "rustdesk.exe"),
    ("ultraviewer", "ultraviewer_desktop.exe"),
    ("tightvnc", "tvnserver.exe"),
    ("ultravnc", "winvnc.exe"),
    ("vnc server", "vncserver.exe"),
    ("realvnc", "vncserver.exe"),
    ("splashtop streamer", "srservice.exe"),
    ("ateraagent", "ateraagent.exe"),
    ("logmein", "logmein.exe"),
    ("remote utilities", "rutserv.exe"),
    ("supremo", "supremo.exe"),
    ("zoho assist", "zaservice.exe"),
    ("zohomeeting", "zaservice.exe"),
    ("dwagent", "dwagent.exe"),
    ("ammyy", "ammyy_admin.exe"),
    ("radmin server", "rserver3.exe"),
    ("radmin viewer", "radmin.exe"),
    ("netsupport", "client32.exe"),
    ("chrome remote desktop", "remoting_host.exe"),
    ("mesh agent", "meshagent.exe"),
    ("action1", "action1_agent.exe"),
    ("ninjarmm", "ninjarmmagent.exe"),
    ("tactical rmm", "tacticalrmm.exe"),
    ("todesk", "todesk.exe"),
    ("awesun", "awesun.exe"),
    ("dameware", "dwrcs.exe"),
    ("putty", "putty.exe"),
    ("winscp", "winscp.exe"),
    ("filezilla", "filezilla.exe"),
    ("mobaxterm", "mobaxterm.exe"),
    ("mremoteng", "mremoteng.exe"),
    ("remote desktop connection manager", "rdcman.exe"),
    ("royal ts", "royalts.exe"),
    ("rdp wrapper", "rdpwinst.exe"),
    ("openvpn", "openvpn.exe"),
    ("wireguard", "wireguard.exe"),
    ("tailscale", "tailscale.exe"),
    ("zerotier", "zerotier-one_x64.exe"),
    ("nmap", "nmap.exe"),
    ("advanced ip scanner", "advanced_ip_scanner.exe"),
    ("angry ip scanner", "ipscan.exe"),
];

fn tool(exe: &str) -> Option<&'static Tool> {
    kb::TOOLS.iter().find(|t| t.exe == exe)
}

/// Programs that can be started from the logon screen, so also through RDP before a logon.
fn at_logon_screen(exe: &str) -> bool {
    matches!(exe.to_ascii_lowercase().as_str(), "sethc.exe" | "utilman.exe" | "osk.exe" | "magnify.exe" | "narrator.exe" | "displayswitch.exe" | "atbroker.exe")
}

pub(crate) fn set_dst(f: &mut Finding, server: &str) {
    // "host:port", "[v6]:port" and "user@host"
    let s = server.trim().trim_matches(['"', '\'']).rsplit('@').next().unwrap_or("").trim();
    let s = match s.strip_prefix('[') {
        Some(r) => r.split(']').next().unwrap_or(r),
        None if s.matches(':').count() == 1 => s.split(':').next().unwrap_or(s),
        None => s,
    };
    let h = norm_host(s);
    if is_ip(&h) {
        f.dst_ip = h;
    } else {
        f.dst_host = h;
    }
}

impl Engine {
    /// The user a record belongs to ("-" and similar placeholders give "").
    pub(crate) fn rec_user(&self, rec: &Rec) -> String {
        let u = rec.username.trim();
        if u.is_empty() || u == "-" || u.eq_ignore_ascii_case("n/a") {
            String::new()
        } else {
            u.to_string()
        }
    }

    /// Records only the native reader produces. True = handled.
    pub(crate) fn native_rules(&self, rec: &Rec, out: &mut Out) -> bool {
        let dt = rec.data_type.as_str();
        if !dt.starts_with("lt:") {
            return false;
        }
        let a = |k: &str| rec.attr(k).unwrap_or_default();
        let msg = rec.message.as_str();
        let user = self.rec_user(rec);
        match dt {
            // ------------------------------------------------ outgoing RDP
            "lt:rdp:localdevices" => self.rdp_local_devices(rec, None, &a("server"), out),
            "lt:rdp:recent" => {
                let n = a("name");
                let mut f = self.mk(rec, None, Cat::Rdp, "RDP-OUT-ART", format!("RDP connection file opened by this user: {}", n), SEV_LOW, Dir::Out).mitre(&["T1021.001"]);
                f.user = user;
                f.target = n.clone();
                f.agg_key = format!("rdprecent|{}|{}", f.user, n.to_ascii_lowercase());
                out.findings.push(f);
            }
            "lt:rdp:file" => self.rdp_file(rec, out),
            "lt:rdp:cache" => {
                let mut f = self.mk(rec, None, Cat::Rdp, "RDP-OUT-ART", "RDP bitmap cache: this user viewed remote desktops", SEV_LOW, Dir::Out).mitre(&["T1021.001"]);
                f.target = a("path");
                f.detail = msg.to_string();
                f.agg_key = format!("bcache|{}", user);
                f.user = user;
                f.reason("Holds pieces of the remote screens; tools such as bmc-tools or RdpCacheStitcher can show them");
                out.findings.push(f);
            }
            "lt:rdp:shadow" => {
                let mut f = self.mk(rec, None, Cat::Rdp, "RDP-SHADOW", "RDP shadowing without the user's consent is allowed (policy Shadow = 2 or 4)", SEV_HIGH, Dir::Local).mitre(&["T1563.002", "T1112"]);
                f.target = msg.to_string();
                f.agg_key = "rdpshadow".into();
                f.reason("Whoever has administrative rights can watch or control user sessions unseen (mstsc /shadow /noConsentPrompt)");
                out.findings.push(f);
            }
            // ------------------------------------------------ incoming RDP
            "lt:rdp:inputdevice" => self.rdp_input_device(rec, None, &a("device"), out),
            // ------------------------------------------------ other remote control
            "lt:vnc:history" => {
                let s = a("server");
                self.saved(rec, Cat::Rat, "RAT-LOG", format!("VNC viewer history: connected to {}", s.trim()), "VNC", &s, &["T1021.005"], format!("vnchist|{}|{}", user, s.trim().to_ascii_lowercase()), out);
            }
            "lt:conn:saved" => {
                let (s, p, prog) = (a("server"), a("protocol").to_ascii_lowercase(), a("program"));
                let (cat, method, m): (Cat, &'static str, &[&'static str]) = if p.contains("rdp") {
                    (Cat::Rdp, "RDP", &["T1021.001"])
                } else if p.contains("vnc") {
                    (Cat::Rat, "VNC", &["T1021.005"])
                } else if p.contains("ftp") && !p.contains("sftp") {
                    (Cat::Transfer, "", &["T1048"])
                } else {
                    (Cat::Ssh, "SSH", &["T1021.004"])
                };
                self.saved(rec, cat, "SAVED-CONN", format!("Server saved in {}: {} ({})", prog, s, p), method, &s, m, format!("saved|{}|{}|{}", user, prog, s.to_ascii_lowercase()), out);
                // set up in the program, which does not show that it was used
                if let Some(f) = out.findings.last_mut() {
                    f.tag("saved");
                }
                if let (Some(f), ru) = (out.findings.last_mut(), a("remote_user")) {
                    if !ru.is_empty() {
                        f.detail = format!("saved user name: {}", ru);
                    }
                }
            }
            "lt:anydesk" => self.anydesk(rec, "AnyDesk", "AD-", out),
            "lt:ultraviewer" => self.anydesk(rec, "UltraViewer", "UV-", out),
            "lt:rustdesk" => {
                let ip = norm_ip(&a("remote_ip"));
                let mut f = self.mk(rec, None, Cat::Rat, "RAT-LOG", "RustDesk log names a remote address", SEV_MED, Dir::In).mitre(&["T1219"]).method("RustDesk");
                f.agg_key = format!("rustdesk|{}", ip);
                f.src_ip = ip;
                f.detail = truncate(msg, 400);
                self.external_bump(&mut f);
                out.findings.push(f);
            }
            // ------------------------------------------------ SSH
            "lt:ssh:known_host" => {
                let s = a("server");
                if s.is_empty() {
                    let mut f = self.mk(rec, None, Cat::Ssh, "SSH-ART", msg.to_string(), SEV_LOW, Dir::Out).mitre(&["T1021.004"]);
                    f.user = user;
                    f.target = a("path");
                    out.findings.push(f);
                } else {
                    self.saved(rec, Cat::Ssh, "SSH-ART", format!("SSH server known to this user (known_hosts): {}", s), "SSH", &s, &["T1021.004"], format!("knownhost|{}|{}", user, s.to_ascii_lowercase()), out);
                    // the entry was written by a real connection; only its time is unknown
                    if let Some(f) = out.findings.last_mut() {
                        f.tag("untimed");
                    }
                }
            }
            "lt:ssh:authorized_key" => {
                let mut f = self.mk(rec, None, Cat::Ssh, "SSH-ART", format!("SSH key accepted for logon without a password ({})", nz(&a("comment"), "no comment")), SEV_MED, Dir::In).mitre(&["T1098.004"]);
                f.user = user;
                f.target = a("path");
                f.detail = truncate(msg, 300);
                f.agg_key = format!("authkey|{}|{}", f.target, f.detail);
                out.findings.push(f);
            }
            // ------------------------------------------------ files of other computers
            "lt:shellbag" => {
                for c in self.re_unc.captures_iter(msg) {
                    self.share(rec, None, &c[1], c[2].trim(), "folder opened in Explorer (shellbag)", "REG", out);
                }
            }
            // ------------------------------------------------ accounts
            "lt:profile" => {
                // the last write of a key that records a logon is as good as a logon time
                let mut f = self.mk(rec, None, Cat::Auth, "ACCT-ART", format!("{}: {}", rec.ts_desc, user), SEV_INFO, Dir::Local);
                f.user = user;
                f.detail = truncate(msg, 300);
                f.reason("An interactive or RDP logon loads the profile; the time comes from the registry or the profile folder, not from an event log");
                out.findings.push(f);
            }
            "lt:account:hidden" => {
                let u = nz(&user, &a("username")).to_string();
                let mut f = self.mk(rec, None, Cat::Account, "ACCT-ART", format!("Account hidden from the logon screen: {}", u), SEV_HIGH, Dir::Local).mitre(&["T1564.002", "T1112"]);
                f.user = u;
                f.target = truncate(msg, 300);
                out.findings.push(f);
            }
            "lt:account:ridhijack" => {
                let mut f = self.mk(rec, None, Cat::Account, "ACCT-ART", format!("RID hijacking: {} runs with the identity of another account (RID {} -> {})", user, a("rid"), a("f_rid")), SEV_CRIT, Dir::Local).mitre(&["T1098", "T1112"]);
                f.user = user;
                f.detail = truncate(msg, 300);
                out.findings.push(f);
            }
            "lt:account:group" => {
                let g = a("group");
                let mut f = self.mk(rec, None, Cat::Account, "ACCT-ART", format!("Members of the local group {}", g), SEV_INFO, Dir::Local);
                f.target = g.clone();
                f.detail = truncate(&a("members"), 1500);
                f.reason("State of the SAM hive; the time is the last change of the group");
                f.agg_key = format!("group|{}|{}", g, f.detail);
                out.findings.push(f);
            }
            // ------------------------------------------------ persistence and evasion
            "lt:ifeo" => self.ifeo(rec, None, &a("exe"), &a("debugger"), out),
            "lt:portproxy" => self.port_proxy(rec, None, &a("listen"), &a("connect"), out),
            "lt:fwoff" => {
                let mut f = self.mk(rec, None, Cat::Evasion, "FW-ART", "Windows Firewall is switched off", SEV_MED, Dir::Local).mitre(&["T1562.004"]);
                f.target = truncate(msg, 300);
                f.agg_key = "fwoff".into();
                out.findings.push(f);
            }
            "lt:fwrule" => self.fw_rule(rec, &a("rule"), out),
            "lt:evtlog:off" => {
                let mut f = self.mk(rec, None, Cat::Evasion, "LOG-OFF", format!("Event logging switched off: {}", a("how")), SEV_CRIT, Dir::Local).mitre(&["T1562.002"]);
                f.target = truncate(msg, 300);
                out.findings.push(f);
            }
            "lt:evtlog:channel" => {
                let c = a("channel");
                let mut f = self.mk(rec, None, Cat::Evasion, "LOG-OFF", format!("Event log switched off: {}", c), SEV_HIGH, Dir::Local).mitre(&["T1562.002"]);
                f.target = truncate(msg, 300);
                f.agg_key = format!("chanoff|{}", c);
                f.reason("Windows writes this log unless somebody turns it off");
                out.findings.push(f);
            }
            "lt:task:registry" | "lt:task:file" => self.task_art(rec, out),
            "lt:installed" => {
                let n = a("name").to_ascii_lowercase();
                if let Some(t) = INSTALLED.iter().find(|x| n.starts_with(x.0)).and_then(|x| tool(x.1)) {
                    self.tool_finding(rec, None, t, "Installed program", &a("name"), out);
                    if let Some(f) = out.findings.last_mut() {
                        f.reason("The list of installed programs shows that it is installed, not that it was used");
                    }
                }
            }
            "lt:recycled" => {
                let p = a("path");
                let low = p.to_ascii_lowercase();
                let name = low.rsplit('\\').next().unwrap_or("");
                let known = crate::art::hunt::by_name(name);
                if known || [".rdp", ".evtx", ".dmp", ".kirbi", ".ps1", ".bat", ".pf"].iter().any(|x| name.ends_with(x)) {
                    let mut f = self.mk(rec, None, Cat::Evasion, "DELETED", format!("Deleted to the Recycle Bin: {}", p.rsplit('\\').next().unwrap_or("")), if known || name.ends_with(".evtx") { SEV_MED } else { SEV_LOW }, Dir::Local).mitre(&["T1070.004"]);
                    f.user = user;
                    f.target = p;
                    out.findings.push(f);
                }
            }
            "lt:usn" => self.usn_entry(rec, out),
            // ------------------------------------------------ facts for the correlation
            "lt:os:install" => {
                if rec.ts != NO_TS {
                    out.os_install.push((rec.file, rec.ts, msg.to_string()));
                }
            }
            "lt:ual:dns" => out.dns.push((norm_ip(&a("ip")), norm_host(&a("host")))),
            _ => {}
        }
        true
    }

    /// An outgoing connection that a program remembers.
    #[allow(clippy::too_many_arguments)]
    fn saved(&self, rec: &Rec, cat: Cat, rule: &'static str, title: String, method: &'static str, server: &str, mitre: &[&'static str], key: String, out: &mut Out) {
        let mut f = self.mk(rec, None, cat, rule, title, SEV_LOW, Dir::Out).mitre(mitre).method(method);
        set_dst(&mut f, server);
        f.target = server.trim().to_string();
        f.user = self.rec_user(rec);
        f.agg_key = key;
        out.findings.push(f);
    }

    pub(crate) fn rdp_local_devices(&self, rec: &Rec, e: Option<&Evtx>, server: &str, out: &mut Out) {
        if server.trim().is_empty() {
            return;
        }
        let mut f = self.mk(rec, e, Cat::Rdp, "RDP-OUT-ART", format!("RDP client: this user trusted {} with local devices (LocalDevices)", server), SEV_LOW, Dir::Out).mitre(&["T1021.001"]).method("RDP");
        set_dst(&mut f, server);
        f.target = server.to_string();
        f.user = self.rec_user(rec);
        f.tag("untimed");
        f.agg_key = format!("localdev|{}|{}", f.user, server.to_ascii_lowercase());
        f.reason("Written when the user ticks \"Don't ask me again\" before connecting; it stays after the connection history is deleted");
        out.findings.push(f);
    }

    /// Every incoming Remote Desktop session attaches a virtual keyboard and mouse.
    pub(crate) fn rdp_input_device(&self, rec: &Rec, e: Option<&Evtx>, dev: &str, out: &mut Out) {
        let d = rec.ts_desc.as_str();
        let (title, sev) = match d {
            "Device last connected" => ("Last incoming RDP session connected (virtual keyboard and mouse attached)", SEV_MED),
            "Device last removed" => ("Last incoming RDP session ended (virtual keyboard and mouse removed)", SEV_LOW),
            "Device first installed" => ("First incoming RDP session on this session number (virtual keyboard and mouse installed)", SEV_LOW),
            // the native reader reports the other two only as details of the same device
            "Device key last written" | "Device installed" => return,
            _ => ("Incoming RDP session: virtual keyboard and mouse registered", SEV_LOW),
        };
        let mut f = self.mk(rec, e, Cat::Rdp, "RDP-IN-ART", title, sev, Dir::In).mitre(&["T1021.001"]);
        let session = dev.to_ascii_lowercase().split("session").nth(1).map(|s| s.chars().take_while(|c| c.is_ascii_digit()).collect::<String>()).unwrap_or_default();
        f.target = if session.is_empty() { dev.to_string() } else { format!("session number {}", session) };
        f.agg_key = format!("termdev|{}|{}|{}", title, session, rec.ts / 60_000_000);
        f.reason("Kept in the SYSTEM hive (Enum\\TERMINPUT_BUS), so it survives clearing the event logs; Hyper-V enhanced sessions leave the same trace");
        f.tag("rdp-in");
        out.findings.push(f);
    }

    fn rdp_file(&self, rec: &Rec, out: &mut Out) {
        let a = |k: &str| rec.attr(k).unwrap_or_default();
        let (server, path) = (a("server"), a("path"));
        let low = path.to_ascii_lowercase();
        let mut f = self.mk(rec, None, Cat::Rdp, "RDP-OUT-ART", if server.is_empty() { "RDP connection file (.rdp) without a server".to_string() } else { format!("RDP connection file (.rdp) for {}", server) }, SEV_LOW, Dir::Out).mitre(&["T1021.001"]);
        if !server.is_empty() {
            f.method = "RDP";
            set_dst(&mut f, &server);
        }
        f.user = self.rec_user(rec);
        f.target = path;
        let mut d = Vec::new();
        for (k, n) in [("remote_user", "user name"), ("domain", "domain"), ("gateway", "gateway"), ("drives", "local drives shared"), ("saved_password", "password saved"), ("signed", "signed"), ("remoteapp", "starts the program")] {
            let v = a(k);
            if !v.is_empty() {
                d.push(format!("{}: {}", n, v));
            }
        }
        f.detail = d.join("; ");
        let public = is_ip(&f.dst_ip) && !is_private_ip(&f.dst_ip);
        let arrived = ["\\downloads\\", "\\temp\\", "\\inetcache\\", "content.outlook", "\\desktop\\"].iter().any(|x| low.contains(x));
        if !a("drives").is_empty() && (public || f.dst_host.contains('.') || !a("signed").is_empty()) && arrived {
            f.bump(SEV_HIGH);
            f.add_mitre("T1566.001");
            f.reason("A connection file from a download, mail or desktop folder that gives the server access to local drives: the pattern of .rdp phishing");
        } else if public {
            f.bump(SEV_MED);
            f.reason("The server has a public address");
        }
        // Default.rdp is rewritten by every connection the user makes; any other file may just lie there
        if !low.trim_end_matches(" (deleted)").ends_with("\\default.rdp") {
            f.tag("saved");
        }
        f.agg_key = format!("rdpfile|{}", low);
        out.findings.push(f);
    }

    /// AnyDesk's trace logs name the remote ID and, for direct and relayed logons, its address.
    /// UltraViewer's connection log has the same shape: direction and remote ID.
    fn anydesk(&self, rec: &Rec, prog: &'static str, pre: &str, out: &mut Out) {
        let a = |k: &str| rec.attr(k).unwrap_or_default();
        let (ev, id, ip) = (a("event"), a("remote_id"), norm_ip(&a("remote_ip")));
        let peer = |id: &str| if id.is_empty() { String::new() } else { format!("{}{}", pre, id.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>()) };
        let (title, sev, dir): (String, u8, Dir) = match ev.as_str() {
            "incoming" => (format!("{} incoming session from ID {}", prog, nz(&id, "?")), SEV_HIGH, Dir::In),
            "client" => (format!("{} client connected: ID {}", prog, nz(&id, "?")), SEV_MED, Dir::In),
            "login" => (format!("{} client logged in from {}", prog, nz(&ip, "?")), SEV_HIGH, Dir::In),
            "outgoing" => (format!("{} outgoing session to ID {}", prog, nz(&id, "?")), SEV_LOW, Dir::Out),
            "files" => ("AnyDesk session transferred files or clipboard content".to_string(), SEV_MED, Dir::Local),
            _ => return,
        };
        let mut f = self.mk(rec, None, if ev == "files" { Cat::Transfer } else { Cat::Rat }, "RAT-LOG", title, sev, dir).mitre(&["T1219"]);
        if dir != Dir::Local {
            f.method = prog;
        }
        f.user = self.rec_user(rec);
        if dir == Dir::Out {
            f.dst_host = peer(&id);
        } else if dir == Dir::In {
            f.src_ip = ip;
            f.src_host = if f.src_ip.is_empty() { peer(&id) } else { String::new() };
        }
        f.target = nz(&a("remote_name"), &id).to_string();
        f.detail = truncate(&rec.message, 400);
        if prog == "UltraViewer" {
            f.reason("This log uses a 12-hour clock without AM or PM: the session may have started 12 hours later than shown");
        }
        self.external_bump(&mut f);
        out.findings.push(f);
    }

    /// A folder or file on another computer. `\\tsclient\C` is the drive of the computer on
    /// the other end of an RDP session, so it shows an incoming session, not an outgoing one.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn share(&self, rec: &Rec, e: Option<&Evtx>, srv: &str, sh: &str, how: &str, rule: &'static str, out: &mut Out) {
        let h = norm_host(srv);
        if h.is_empty() || matches!(srv, "." | "?" | "localhost") || is_loopback(&h) {
            return;
        }
        let user = self.rec_user(rec);
        if h.eq_ignore_ascii_case("tsclient") {
            let mut f = self.mk(rec, e, Cat::Rdp, "RDP-IN-ART", format!("Drive of the connecting computer used inside an RDP session: \\\\tsclient\\{}", sh), SEV_MED, Dir::In).mitre(&["T1021.001", "T1570"]);
            f.target = format!("\\\\tsclient\\{}", sh);
            f.detail = truncate(&rec.message, 400);
            f.user = user;
            f.agg_key = format!("tsclient|{}|{}|{}", f.user, how, sh.to_ascii_lowercase());
            f.reason(format!("{}: files can be copied in and out this way without any network share", how));
            f.tag("rdp-in");
            out.findings.push(f);
            return;
        }
        let admin = sh.ends_with('$') && !sh.eq_ignore_ascii_case("ipc$");
        let mut f = self.mk(rec, e, Cat::Smb, rule, format!("Remote share used, {}: \\\\{}\\{}", how, srv, sh), if admin { SEV_MED } else { SEV_LOW }, Dir::Out).mitre(&["T1021.002"]).method("SMB");
        set_dst(&mut f, srv);
        f.target = format!("\\\\{}\\{}", srv, sh);
        f.agg_key = format!("share|{}|{}|{}|{}", how, user.to_ascii_lowercase(), srv.to_ascii_lowercase(), sh.to_ascii_lowercase());
        f.user = user;
        out.findings.push(f);
    }

    pub(crate) fn ifeo(&self, rec: &Rec, e: Option<&Evtx>, exe: &str, dbg: &str, out: &mut Out) {
        if exe.is_empty() || dbg.trim().is_empty() {
            return;
        }
        let access = at_logon_screen(exe);
        let mut f = self.mk(rec, e, if access { Cat::Rdp } else { Cat::Evasion }, "BACKDOOR", format!("{} is replaced by another program (Image File Execution Options)", exe), if access { SEV_CRIT } else { SEV_MED }, if access { Dir::In } else { Dir::Local }).mitre(&["T1546.012"]);
        if access {
            f.add_mitre("T1546.008");
            f.reason("Accessibility programs start from the logon screen as SYSTEM: with this setting anybody who can open an RDP connection gets a SYSTEM shell without a password");
        }
        f.process = dbg.to_string();
        f.target = exe.to_string();
        f.agg_key = format!("ifeo|{}|{}", exe.to_ascii_lowercase(), dbg.to_ascii_lowercase());
        out.findings.push(f);
    }

    pub(crate) fn port_proxy(&self, rec: &Rec, e: Option<&Evtx>, listen: &str, connect: &str, out: &mut Out) {
        if connect.is_empty() {
            return;
        }
        let mut f = self.mk(rec, e, Cat::Tunnel, "PORTPROXY", format!("Port forwarding set up (netsh portproxy): {} -> {}", listen, connect), SEV_HIGH, Dir::Out).mitre(&["T1090.001"]).method("Tunnel");
        set_dst(&mut f, connect);
        f.target = connect.to_string();
        f.agg_key = format!("portproxy|{}|{}", listen, connect);
        f.reason("Connections to this computer are passed on to another one, often to reach RDP, SMB or SSH behind it");
        out.findings.push(f);
    }

    /// Inbound allow rules for remote-access ports. `r` is the registry form: `v2.30|Action=Allow|…`.
    fn fw_rule(&self, rec: &Rec, r: &str, out: &mut Out) {
        let g = |k: &str| r.split('|').filter_map(|p| p.split_once('=')).find(|p| p.0 == k).map(|p| p.1).unwrap_or("");
        if g("Action") != "Allow" || g("Active") != "TRUE" || g("Dir") != "In" {
            return;
        }
        let name = g("Name");
        let builtin = name.starts_with('@');
        let app = g("App");
        let mut port = 0;
        for p in r.split('|').filter_map(|p| p.strip_prefix("LPort=")) {
            let n: u32 = p.parse().unwrap_or(0);
            if n != 0 && port_service(n).is_some() {
                port = n;
                break;
            }
        }
        if port != 0 {
            let (label, _) = port_service(port).unwrap_or(("", ""));
            let shared = label == "SMB" || label == "RPC/DCOM/WMI";
            if builtin && (shared || port != 3389 && port != 22) {
                return; // Windows' own rules, on by default on many systems
            }
            let mut f = self.mk(rec, None, if port == 3389 { Cat::Rdp } else { Cat::Evasion }, "FW-ART", if builtin { format!("Windows' own firewall rule lets {} in (port {})", label, port) } else { format!("Added firewall rule lets {} in (port {}): {}", label, port, name) }, if builtin || shared { SEV_LOW } else { SEV_MED }, Dir::Local).mitre(&["T1562.004"]);
            f.target = nz(app, name).to_string();
            let from: Vec<&str> = r.split('|').filter_map(|p| p.strip_prefix("RA4=").or_else(|| p.strip_prefix("RA6="))).collect();
            f.detail = if from.is_empty() { "from any address".into() } else { format!("only from {}", truncate(&from.join(", "), 300)) };
            f.reason("The time is the last change to any rule, not to this one");
            f.agg_key = format!("fwrule|{}|{}", port, if builtin { "" } else { name });
            out.findings.push(f);
            return;
        }
        let exe = app.rsplit('\\').next().unwrap_or("").to_ascii_lowercase();
        if let Some(t) = kb::TOOLS.iter().find(|t| t.exe == exe && !t.builtin) {
            self.tool_finding(rec, None, t, "Firewall rule", app, out);
            if let Some(f) = out.findings.last_mut() {
                f.reason("A firewall rule lets this program accept connections; it does not show that it ran");
            }
        }
    }

    fn task_art(&self, rec: &Rec, out: &mut Out) {
        let a = |k: &str| rec.attr(k).unwrap_or_default();
        let (name, act, hidden) = (a("name"), a("action"), a("hidden"));
        let low = act.to_ascii_lowercase();
        // The registry copy and the file say the same thing: one finding per task and action.
        let key = |x: &str| format!("task|{}|{}|{}", x, name.trim_start_matches('\\').to_ascii_lowercase(), low);
        if !hidden.is_empty() {
            let mut f = self.mk(rec, None, Cat::Task, "TASK-ART", format!("Scheduled task hidden from Task Scheduler and schtasks: {}", name), SEV_HIGH, Dir::Local).mitre(&["T1053.005", "T1564"]);
            f.process = act.clone();
            f.target = name.clone();
            f.reason(format!("In the registry {}; the task still runs", hidden));
            f.agg_key = key("hidden");
            out.findings.push(f);
        }
        if act.is_empty() {
            return;
        }
        for t in self.tools_in(&act) {
            if !t.builtin {
                self.tool_finding(rec, None, t, "Scheduled task", &act, out);
            }
        }
        // tasks that ship with Windows and common products run scripts too: only what the
        // command-line rules know, or what lies in a folder every user can write to
        let own = name.to_ascii_lowercase().starts_with("\\microsoft\\");
        let before = out.findings.len();
        self.cmd_rules(rec, None, &act, "", &self.rec_user(rec), 0, out);
        for f in &mut out.findings[before..] {
            f.target = nz(&f.target, &name).to_string();
            f.reason(format!("Command of the scheduled task {}", name));
            f.agg_key = format!("{}|{}", key("cmd"), f.rule);
        }
        if !own && out.findings.len() == before && suspicious_action(&act) && !low.contains("\\appdata\\local\\microsoft\\onedrive\\") && !low.contains("\\programdata\\microsoft\\") {
            // many products update themselves from the user's profile; script hosts,
            // temporary folders and network paths are rarer
            let odd = ["cmd", "powershell", "pwsh", "rundll32", "mshta", "regsvr32", "script", "certutil", "bitsadmin", "\\temp\\", "\\public\\", "\\perflogs\\", "http", "\\\\"].iter().any(|x| low.contains(x));
            let mut f = self.mk(rec, None, Cat::Task, "TASK-ART", format!("Scheduled task with an unusual action: {}", name), if odd { SEV_MED } else { SEV_LOW }, Dir::Local).mitre(&["T1053.005"]);
            f.process = act.clone();
            f.target = name.clone();
            f.detail = match (a("author"), a("run_as")) {
                (x, y) if x.is_empty() && y.is_empty() => String::new(),
                (x, y) => format!("author {}, runs as {}", nz(&x, "?"), nz(&y, "?")),
            };
            f.agg_key = key("odd");
            out.findings.push(f);
        }
    }

    /// The change journal: exact times of files that came and went, also of deleted ones.
    fn usn_entry(&self, rec: &Rec, out: &mut Out) {
        let a = |k: &str| rec.attr(k).unwrap_or_default();
        let (name, path) = (a("name"), a("path"));
        let low = name.to_ascii_lowercase();
        let code = u32::from_str_radix(a("reason_code").trim_start_matches("0x"), 16).unwrap_or(0);
        let (created, deleted, renamed) = (code & 0x100 != 0, code & 0x200 != 0, code & 0x3000 != 0);
        let what = if deleted {
            "deleted"
        } else if created {
            "created"
        } else if renamed {
            "renamed"
        } else {
            "changed"
        };
        let mut push = |cat: Cat, title: String, sev: u8, dir: Dir, mitre: &[&'static str], key: String, target: &str| -> usize {
            let mut f = self.mk(rec, None, cat, "USN", title, sev, dir).mitre(mitre);
            f.target = target.to_string();
            f.detail = truncate(&rec.message, 400);
            f.agg_key = key;
            out.findings.push(f);
            out.findings.len() - 1
        };
        if low.ends_with(".evtx") {
            push(Cat::Evasion, format!("Event log file deleted: {}", name), SEV_HIGH, Dir::Local, &["T1070.001"], format!("usnevtx|{}", path.to_ascii_lowercase()), &path);
        } else if let Some((exe, _)) = low.strip_suffix(".pf").and_then(|n| n.rsplit_once('-')) {
            let Some(t) = kb::TOOLS.iter().find(|t| t.exe == exe) else { return };
            if deleted {
                push(Cat::Evasion, format!("Prefetch file of {} deleted", t.name), SEV_MED, Dir::Local, &["T1070.004"], format!("usnpf|{}", low), &path);
            } else {
                // Windows writes the prefetch file about ten seconds after the program starts
                self.tool_finding(rec, None, t, "Change journal (prefetch written)", &path, out);
                if let Some(f) = out.findings.last_mut() {
                    f.agg_key = format!("tool|{}|usnpf|{}", t.exe, rec.ts / 60_000_000);
                    f.reason("Windows writes a program's prefetch file about 10 seconds after each start");
                }
            }
        } else if low.starts_with("psexesvc") || low.starts_with("psexec-") && low.ends_with(".key") {
            let i = push(Cat::PsExec, format!("PsExec service file {}: {}", what, name), SEV_HIGH, Dir::In, &["T1569.002", "T1021.002"], format!("usnpsexec|{}|{}", what, rec.ts / 60_000_000), &path);
            let f = &mut out.findings[i];
            f.method = "PsExec";
            if let Some(h) = name.to_ascii_uppercase().strip_prefix("PSEXEC-").and_then(|r| r.strip_suffix(".KEY")).and_then(|r| r.rsplit_once('-')).map(|r| r.0.to_string()) {
                // PSEXEC-<source computer>-<8 hex>.key
                f.src_host = norm_host(&h);
                f.reason("PsExec 2.30 and later names this file after the computer it was started on");
            }
        } else if low.ends_with(".rdp") {
            if created || deleted || renamed {
                push(Cat::Rdp, format!("RDP connection file {}: {}", what, name), SEV_LOW, Dir::Out, &["T1021.001"], format!("usnrdp|{}|{}", what, path.to_ascii_lowercase()), &path);
            }
        } else if low.starts_with("cache00") || low.starts_with("bcache2") {
            let i = push(Cat::Rdp, format!("RDP bitmap cache {}: an outgoing RDP session was running", if deleted { "deleted" } else { "written" }), if deleted { SEV_MED } else { SEV_LOW }, Dir::Out, &["T1021.001"], format!("usncache|{}|{}", deleted, rec.ts / 3_600_000_000), &path);
            if deleted {
                out.findings[i].add_mitre("T1070.004");
            }
        } else if low.contains("lsass") && low.ends_with(".dmp") {
            push(Cat::CredAccess, format!("LSASS memory dump {}: {}", what, name), SEV_CRIT, Dir::Local, &["T1003.001"], format!("usndmp|{}|{}", what, path.to_ascii_lowercase()), &path);
        } else if low == "ntds.dit" {
            if created && !path.to_ascii_lowercase().contains("\\windows\\ntds\\") {
                push(Cat::CredAccess, "NTDS.dit copied".into(), SEV_HIGH, Dir::Local, &["T1003.003"], format!("usnntds|{}", path.to_ascii_lowercase()), &path);
            }
        } else if let Some(t) = kb::TOOLS.iter().find(|t| t.exe == low && !t.builtin) {
            if created || deleted || renamed {
                let i = push(t.cat, format!("{} {}: {}", t.name, what, name), t.sev.max(SEV_LOW), Dir::Local, t.mitre, format!("usntool|{}|{}", what, path.to_ascii_lowercase()), &path);
                out.findings[i].add_mitre(if deleted { "T1070.004" } else { "T1105" });
                out.findings[i].tag("tool");
            }
        }
    }

    /// Registry keys that plaso reports as plain text and Sysmon reports as events.
    /// True = handled.
    pub(crate) fn registry_extra(&self, rec: &Rec, e: Option<&Evtx>, key: &str, text: &str, out: &mut Out) -> bool {
        let kl = key.to_ascii_lowercase();
        let after = |s: &str| kl.find(s).map(|p| &key[p + s.len()..]).unwrap_or("");
        let value = |n: &str| -> String {
            // "name: [REG_SZ] text" up to the next "name: [REG_"
            let l = text.to_ascii_lowercase();
            let Some(p) = l.find(&format!("{}: [reg_", n)) else { return String::new() };
            let r = &text[p + n.len() + 2..];
            let r = r.split_once("] ").map(|x| x.1).unwrap_or("");
            match r.find(": [REG_") {
                Some(q) => r[..q].rsplit_once(' ').map(|x| x.0).unwrap_or(&r[..q]).trim().to_string(),
                None => r.trim().to_string(),
            }
        };
        if kl.contains("\\enum\\terminput_bus\\umb\\") {
            let dev = after("\\terminput_bus\\umb\\").split('\\').next().unwrap_or("").to_string();
            self.rdp_input_device(rec, e, &dev, out);
            return true;
        }
        if kl.contains("\\image file execution options\\") {
            let exe = after("\\image file execution options\\").split('\\').next().unwrap_or("").to_string();
            self.ifeo(rec, e, &exe, &value("debugger"), out);
            return true;
        }
        if kl.contains("\\portproxy\\v4tov4\\tcp") || kl.contains("\\portproxy\\v4tov6\\tcp") || kl.contains("\\portproxy\\v6tov4\\tcp") {
            // "0.0.0.0/8443: [REG_SZ] 10.0.0.5/3389"
            let b = text.split_once(']').map(|x| x.1).unwrap_or("");
            for (i, _) in b.match_indices(": [REG_SZ] ") {
                let l = b[..i].rsplit(' ').next().unwrap_or("");
                let c = b[i + 11..].split(' ').next().unwrap_or("");
                self.port_proxy(rec, e, &l.replace('/', ":"), &c.replace('/', ":"), out);
            }
            return true;
        }
        if kl.ends_with("\\terminal server client\\localdevices") {
            let b = text.split_once(']').map(|x| x.1).unwrap_or("");
            for (i, _) in b.match_indices(": [REG_DWORD") {
                self.rdp_local_devices(rec, e, b[..i].rsplit(' ').next().unwrap_or(""), out);
            }
            return true;
        }
        false
    }
}

fn nz<'a>(a: &'a str, b: &'a str) -> &'a str {
    if a.is_empty() {
        b
    } else {
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::art::NRec;
    use crate::input::RawSrc;

    fn run(r: &NRec, path: &str) -> Vec<Finding> {
        let e = Engine::new();
        let mut out = Out::default();
        let rec = Rec {
            file: 0,
            row: 0,
            line: 1,
            ts: r.ts,
            ts_desc: r.desc.into(),
            parser: "LateralTrace".into(),
            data_type: r.dt.into(),
            source_long: String::new().into(),
            display_name: path.into(),
            message: r.msg.clone(),
            hostname: String::new(),
            username: r.user.clone(),
            evtx: None,
            raw_src: RawSrc::Native(r),
        };
        e.analyze(&rec, &mut out);
        out.findings
    }
    const T: i64 = 1_750_000_000_000_000;

    #[test]
    fn rdp_traces() {
        let mut r = NRec::new("lt:rdp:inputdevice", T, "Device last connected", "x".into());
        r.attr("device", "7&1a2b3c4d&0&Session3Keyboard0");
        let f = run(&r, "\\Windows\\System32\\config\\SYSTEM");
        assert_eq!((f.len(), f[0].dir, f[0].target.as_str()), (1, Dir::In, "session number 3"));
        let mut r = NRec::new("lt:shellbag", T, "Last opened", "Shell item path: \\\\tsclient\\C\\tools".into());
        r.user("bob");
        let f = run(&r, "\\Users\\bob\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat");
        assert_eq!((f[0].dir, f[0].rule, f[0].dst_host.as_str()), (Dir::In, "RDP-IN-ART", ""));
        let mut r = NRec::new("lt:rdp:file", T, "File last written", "RDP".into());
        r.attr("server", "203.0.113.9:3390").attr("drives", "all").attr("path", "\\Users\\bob\\Downloads\\a.rdp");
        let f = run(&r, "\\Users\\bob\\Downloads\\a.rdp");
        assert_eq!((f[0].sev, f[0].dst_ip.as_str()), (SEV_HIGH, "203.0.113.9"));
    }

    #[test]
    fn journal() {
        let mut r = NRec::new("lt:usn", T, "Change journal entry", "m".into());
        r.attr("name", "PSEXEC-JUMP01-3F2A9C1D.key").attr("path", "\\Windows\\PSEXEC-JUMP01-3F2A9C1D.key").attr("reason_code", "0x80000100");
        let f = run(&r, "\\$Extend\\$UsnJrnl:$J");
        assert_eq!((f.len(), f[0].src_host.as_str(), f[0].method), (1, "JUMP01", "PsExec"));
        let mut r = NRec::new("lt:usn", T, "Change journal entry", "m".into());
        r.attr("name", "RDPCLIP.EXE-0A1B2C3D.pf").attr("path", "\\Windows\\Prefetch\\RDPCLIP.EXE-0A1B2C3D.pf").attr("reason_code", "0x80000102");
        let f = run(&r, "\\$Extend\\$UsnJrnl:$J");
        assert_eq!((f.len(), f[0].dir, f[0].rule), (1, Dir::In, "EXEC-ART"));
    }

    #[test]
    fn registry_from_plaso_text() {
        let r = NRec::new("windows:registry:key_value", T, "Content Modification Time", "[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe] Debugger: [REG_SZ] C:\\Windows\\System32\\cmd.exe GlobalFlag: [REG_DWORD_LE] 0".into());
        let f = run(&r, "SOFTWARE");
        assert_eq!((f.len(), f[0].sev, f[0].process.as_str()), (1, SEV_CRIT, "C:\\Windows\\System32\\cmd.exe"));
        let r = NRec::new("windows:registry:key_value", T, "Content Modification Time", "[HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Services\\PortProxy\\v4tov4\\tcp] 0.0.0.0/8443: [REG_SZ] 10.9.0.5/3389".into());
        let f = run(&r, "SYSTEM");
        assert_eq!((f.len(), f[0].dst_ip.as_str(), f[0].cat), (1, "10.9.0.5", Cat::Tunnel));
        assert!(f[0].title.contains("0.0.0.0:8443 -> 10.9.0.5:3389"));
    }

    #[test]
    fn firewall_rules() {
        let rule = |r: &str| {
            let mut n = NRec::new("lt:fwrule", T, "x", r.into());
            n.attr("rule", r);
            run(&n, "\\Windows\\System32\\config\\SYSTEM")
        };
        assert_eq!(rule("v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=Update helper|")[0].sev, SEV_MED);
        assert_eq!(rule("v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=@FirewallAPI.dll,-28775|")[0].sev, SEV_LOW);
        assert!(rule("v2.30|Action=Allow|Active=FALSE|Dir=In|Protocol=6|LPort=3389|Name=Update helper|").is_empty());
        assert!(rule("v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=445|Name=@FirewallAPI.dll,-28511|").is_empty());
    }
}
