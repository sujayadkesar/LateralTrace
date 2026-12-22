//! Built-in knowledge base: tools, ATT&CK techniques, status codes, named
//! pipes, service patterns and the documented rule catalogue.
//! Sources that informed this content: SANS "Hunt Evil" & lateral movement
//! posters, JPCERT/CC "Detecting Lateral Movement through Tracking Event Logs",
//! Sigma rules, Hayabusa rules, Chainsaw, APT-Hunter, DeepBlueCLI, LogonTracer
//! and Microsoft event documentation.

use crate::model::{Cat, Dir, SEV_CRIT, SEV_HIGH, SEV_INFO, SEV_LOW, SEV_MED};

pub struct Tool {
    pub exe: &'static str,
    pub name: &'static str,
    pub cat: Cat,
    pub dir: Dir,
    pub sev: u8,
    pub mitre: &'static [&'static str],
    /// ships with Windows: only meaningful in execution artefacts
    pub builtin: bool,
    pub method: &'static str,
}

macro_rules! tool {
    ($exe:expr, $name:expr, $cat:expr, $dir:expr, $sev:expr, [$($m:expr),*], $b:expr, $meth:expr) => {
        Tool { exe: $exe, name: $name, cat: $cat, dir: $dir, sev: $sev, mitre: &[$($m),*], builtin: $b, method: $meth }
    };
}

pub static TOOLS: &[Tool] = &[
    // --- remote execution (inbound side artefacts) ---
    tool!("psexesvc.exe", "PsExec service (PSEXESVC)", Cat::PsExec, Dir::In, SEV_HIGH, ["T1569.002", "T1021.002"], false, "PsExec"),
    tool!("remcomsvc.exe", "RemCom service", Cat::PsExec, Dir::In, SEV_HIGH, ["T1569.002", "T1021.002"], false, "PsExec"),
    tool!("csexecsvc.exe", "CSExec service", Cat::PsExec, Dir::In, SEV_HIGH, ["T1569.002", "T1021.002"], false, "PsExec"),
    tool!("winexesvc.exe", "winexe service", Cat::PsExec, Dir::In, SEV_HIGH, ["T1569.002", "T1021.002"], false, "PsExec"),
    tool!("wsmprovhost.exe", "WinRM plugin host (wsmprovhost)", Cat::WinRm, Dir::In, SEV_MED, ["T1021.006"], true, "WinRM"),
    tool!("winrshost.exe", "WinRS host (winrshost)", Cat::WinRm, Dir::In, SEV_MED, ["T1021.006"], true, "WinRM"),
    tool!("rdpclip.exe", "RDP clipboard (inbound RDP session)", Cat::Rdp, Dir::In, SEV_LOW, ["T1021.001"], true, ""),
    tool!("tstheme.exe", "RDP session theme (inbound RDP session)", Cat::Rdp, Dir::In, SEV_LOW, ["T1021.001"], true, ""),
    // --- remote execution (outbound / source side) ---
    tool!("psexec.exe", "PsExec", Cat::PsExec, Dir::Out, SEV_HIGH, ["T1569.002", "T1021.002"], false, "PsExec"),
    tool!("psexec64.exe", "PsExec (x64)", Cat::PsExec, Dir::Out, SEV_HIGH, ["T1569.002", "T1021.002"], false, "PsExec"),
    tool!("paexec.exe", "PAExec", Cat::PsExec, Dir::Out, SEV_HIGH, ["T1569.002", "T1021.002"], false, "PsExec"),
    tool!("csexec.exe", "CSExec", Cat::PsExec, Dir::Out, SEV_HIGH, ["T1569.002", "T1021.002"], false, "PsExec"),
    tool!("remcom.exe", "RemCom", Cat::PsExec, Dir::Out, SEV_HIGH, ["T1569.002", "T1021.002"], false, "PsExec"),
    tool!("mstsc.exe", "Remote Desktop client (mstsc)", Cat::Rdp, Dir::Out, SEV_LOW, ["T1021.001"], true, "RDP"),
    tool!("rdcman.exe", "Remote Desktop Connection Manager", Cat::Rdp, Dir::Out, SEV_LOW, ["T1021.001"], false, "RDP"),
    tool!("msrdc.exe", "Remote Desktop app (msrdc)", Cat::Rdp, Dir::Out, SEV_LOW, ["T1021.001"], false, "RDP"),
    tool!("msrdcw.exe", "Remote Desktop app (msrdcw)", Cat::Rdp, Dir::Out, SEV_LOW, ["T1021.001"], false, "RDP"),
    tool!("mremoteng.exe", "mRemoteNG", Cat::Rdp, Dir::Out, SEV_LOW, ["T1021.001"], false, "RDP"),
    tool!("royalts.exe", "Royal TS", Cat::Rdp, Dir::Out, SEV_LOW, ["T1021.001"], false, "RDP"),
    tool!("remotedesktopmanager.exe", "Devolutions Remote Desktop Manager", Cat::Rdp, Dir::Out, SEV_LOW, ["T1021.001"], false, "RDP"),
    tool!("remotedesktopmanager64.exe", "Devolutions Remote Desktop Manager", Cat::Rdp, Dir::Out, SEV_LOW, ["T1021.001"], false, "RDP"),
    tool!("wfreerdp.exe", "FreeRDP client", Cat::Rdp, Dir::Out, SEV_MED, ["T1021.001"], false, "RDP"),
    tool!("rdpwinst.exe", "RDP Wrapper (several RDP sessions on desktop Windows)", Cat::Rdp, Dir::Local, SEV_HIGH, ["T1021.001", "T1505.005"], false, ""),
    tool!("rdpconf.exe", "RDP Wrapper configuration", Cat::Rdp, Dir::Local, SEV_HIGH, ["T1021.001", "T1505.005"], false, ""),
    tool!("nlbrute.exe", "NLBrute (RDP password guessing)", Cat::Rdp, Dir::Out, SEV_CRIT, ["T1110", "T1021.001"], false, ""),
    tool!("sdelete.exe", "SDelete (secure deletion)", Cat::Evasion, Dir::Local, SEV_MED, ["T1070.004"], false, ""),
    tool!("sdelete64.exe", "SDelete (secure deletion)", Cat::Evasion, Dir::Local, SEV_MED, ["T1070.004"], false, ""),
    tool!("wmiexec.exe", "Impacket wmiexec", Cat::Exec, Dir::Out, SEV_CRIT, ["T1047"], false, "Impacket"),
    tool!("smbexec.exe", "Impacket smbexec", Cat::Exec, Dir::Out, SEV_CRIT, ["T1569.002", "T1021.002"], false, "Impacket"),
    tool!("atexec.exe", "Impacket atexec", Cat::Exec, Dir::Out, SEV_CRIT, ["T1053.005"], false, "Impacket"),
    tool!("adexplorer.exe", "AD Explorer", Cat::Discovery, Dir::Local, SEV_MED, ["T1087.002"], false, ""),
    tool!("adexplorer64.exe", "AD Explorer", Cat::Discovery, Dir::Local, SEV_MED, ["T1087.002"], false, ""),
    tool!("ultraviewer_desktop.exe", "UltraViewer", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "UltraViewer"),
    tool!("ultraviewer_service.exe", "UltraViewer service", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "UltraViewer"),
    tool!("action1_agent.exe", "Action1 agent", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Action1"),
    tool!("ninjarmmagent.exe", "NinjaOne agent", Cat::Rat, Dir::Local, SEV_LOW, ["T1219"], false, "NinjaOne"),
    tool!("tacticalrmm.exe", "Tactical RMM agent", Cat::Rat, Dir::Local, SEV_HIGH, ["T1219"], false, "Tactical RMM"),
    tool!("todesk.exe", "ToDesk", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "ToDesk"),
    tool!("awesun.exe", "AweSun / AweRay Remote", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "AweSun"),
    tool!("getscreen.exe", "Getscreen.me", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Getscreen"),
    tool!("hoptodesk.exe", "HopToDesk", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "HopToDesk"),
    tool!("parsecd.exe", "Parsec", Cat::Rat, Dir::Local, SEV_LOW, ["T1219"], false, "Parsec"),
    tool!("dwrcs.exe", "DameWare remote control service", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "DameWare"),
    tool!("dwrcc.exe", "DameWare remote control client", Cat::Rat, Dir::Out, SEV_MED, ["T1219"], false, "DameWare"),
    tool!("tailscale.exe", "Tailscale", Cat::Vpn, Dir::Out, SEV_LOW, ["T1133", "T1572"], false, "VPN"),
    tool!("zerotier-one_x64.exe", "ZeroTier", Cat::Vpn, Dir::Out, SEV_LOW, ["T1133", "T1572"], false, "VPN"),
    tool!("devtunnel.exe", "Microsoft dev tunnel", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1572"], false, "Tunnel"),
    tool!("localtonet.exe", "Localtonet tunnel", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1572"], false, "Tunnel"),
    tool!("wmic.exe", "WMIC", Cat::Wmi, Dir::Local, SEV_LOW, ["T1047"], true, ""),
    tool!("winrs.exe", "WinRS client", Cat::WinRm, Dir::Out, SEV_MED, ["T1021.006"], true, "WinRM"),
    tool!("at.exe", "AT scheduler", Cat::Task, Dir::Local, SEV_MED, ["T1053.002"], true, ""),
    tool!("ssh.exe", "OpenSSH client", Cat::Ssh, Dir::Out, SEV_LOW, ["T1021.004"], true, "SSH"),
    tool!("scp.exe", "OpenSSH scp", Cat::Transfer, Dir::Out, SEV_MED, ["T1570", "T1021.004"], true, "SSH"),
    tool!("sftp.exe", "OpenSSH sftp", Cat::Transfer, Dir::Out, SEV_MED, ["T1570", "T1021.004"], true, "SSH"),
    tool!("sshd.exe", "OpenSSH server", Cat::Ssh, Dir::In, SEV_LOW, ["T1021.004"], false, "SSH"),
    tool!("putty.exe", "PuTTY", Cat::Ssh, Dir::Out, SEV_LOW, ["T1021.004"], false, "SSH"),
    tool!("plink.exe", "Plink", Cat::Ssh, Dir::Out, SEV_MED, ["T1021.004", "T1572"], false, "SSH"),
    tool!("pscp.exe", "PSCP", Cat::Transfer, Dir::Out, SEV_MED, ["T1570"], false, "SSH"),
    tool!("psftp.exe", "PSFTP", Cat::Transfer, Dir::Out, SEV_MED, ["T1570"], false, "SSH"),
    tool!("winscp.exe", "WinSCP", Cat::Transfer, Dir::Out, SEV_MED, ["T1570", "T1021.004"], false, "SSH"),
    tool!("kitty.exe", "KiTTY", Cat::Ssh, Dir::Out, SEV_LOW, ["T1021.004"], false, "SSH"),
    tool!("mobaxterm.exe", "MobaXterm", Cat::Ssh, Dir::Out, SEV_LOW, ["T1021.004"], false, "SSH"),
    tool!("crackmapexec.exe", "CrackMapExec", Cat::Exec, Dir::Out, SEV_CRIT, ["T1021.002", "T1047"], false, ""),
    tool!("nxc.exe", "NetExec", Cat::Exec, Dir::Out, SEV_CRIT, ["T1021.002", "T1047"], false, ""),
    tool!("sharprdp.exe", "SharpRDP", Cat::Rdp, Dir::Out, SEV_HIGH, ["T1021.001"], false, "RDP"),
    tool!("sharpwmi.exe", "SharpWMI", Cat::Wmi, Dir::Out, SEV_HIGH, ["T1047"], false, "WMI"),
    // --- credential access ---
    tool!("mimikatz.exe", "Mimikatz", Cat::CredAccess, Dir::Local, SEV_CRIT, ["T1003.001", "T1550.002"], false, ""),
    tool!("mimilib.dll", "Mimikatz library", Cat::CredAccess, Dir::Local, SEV_CRIT, ["T1003.001"], false, ""),
    tool!("rubeus.exe", "Rubeus", Cat::CredAccess, Dir::Local, SEV_CRIT, ["T1558", "T1550.003"], false, ""),
    tool!("kekeo.exe", "Kekeo", Cat::CredAccess, Dir::Local, SEV_CRIT, ["T1558"], false, ""),
    tool!("safetykatz.exe", "SafetyKatz", Cat::CredAccess, Dir::Local, SEV_CRIT, ["T1003.001"], false, ""),
    tool!("procdump.exe", "ProcDump", Cat::CredAccess, Dir::Local, SEV_MED, ["T1003.001"], false, ""),
    tool!("procdump64.exe", "ProcDump (x64)", Cat::CredAccess, Dir::Local, SEV_MED, ["T1003.001"], false, ""),
    tool!("nanodump.exe", "NanoDump", Cat::CredAccess, Dir::Local, SEV_CRIT, ["T1003.001"], false, ""),
    tool!("lazagne.exe", "LaZagne", Cat::CredAccess, Dir::Local, SEV_HIGH, ["T1555"], false, ""),
    tool!("pwdump.exe", "pwdump", Cat::CredAccess, Dir::Local, SEV_CRIT, ["T1003.002"], false, ""),
    tool!("gsecdump.exe", "gsecdump", Cat::CredAccess, Dir::Local, SEV_CRIT, ["T1003"], false, ""),
    tool!("wce.exe", "Windows Credential Editor", Cat::CredAccess, Dir::Local, SEV_CRIT, ["T1003", "T1550.002"], false, ""),
    tool!("secretsdump.exe", "secretsdump", Cat::CredAccess, Dir::Local, SEV_CRIT, ["T1003.002", "T1003.003"], false, ""),
    tool!("ntdsutil.exe", "ntdsutil", Cat::CredAccess, Dir::Local, SEV_MED, ["T1003.003"], true, ""),
    // --- discovery ---
    tool!("adfind.exe", "AdFind", Cat::Discovery, Dir::Local, SEV_MED, ["T1087.002", "T1482"], false, ""),
    tool!("sharphound.exe", "SharpHound (BloodHound)", Cat::Discovery, Dir::Local, SEV_HIGH, ["T1087.002", "T1069"], false, ""),
    tool!("advanced_ip_scanner.exe", "Advanced IP Scanner", Cat::Discovery, Dir::Local, SEV_MED, ["T1046", "T1018"], false, ""),
    tool!("advanced ip scanner.exe", "Advanced IP Scanner", Cat::Discovery, Dir::Local, SEV_MED, ["T1046", "T1018"], false, ""),
    tool!("netscan.exe", "SoftPerfect Network Scanner", Cat::Discovery, Dir::Local, SEV_MED, ["T1046", "T1135"], false, ""),
    tool!("netscan64.exe", "SoftPerfect Network Scanner", Cat::Discovery, Dir::Local, SEV_MED, ["T1046", "T1135"], false, ""),
    tool!("ipscan.exe", "Angry IP Scanner", Cat::Discovery, Dir::Local, SEV_MED, ["T1046"], false, ""),
    tool!("nmap.exe", "Nmap", Cat::Discovery, Dir::Local, SEV_MED, ["T1046"], false, ""),
    tool!("pingcastle.exe", "PingCastle", Cat::Discovery, Dir::Local, SEV_MED, ["T1087.002"], false, ""),
    tool!("nltest.exe", "nltest", Cat::Discovery, Dir::Local, SEV_LOW, ["T1482"], true, ""),
    // --- remote access software ---
    tool!("anydesk.exe", "AnyDesk", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "AnyDesk"),
    tool!("teamviewer.exe", "TeamViewer", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "TeamViewer"),
    tool!("teamviewer_service.exe", "TeamViewer service", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "TeamViewer"),
    tool!("tv_w32.exe", "TeamViewer", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "TeamViewer"),
    tool!("screenconnect.clientservice.exe", "ScreenConnect / ConnectWise Control", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "ScreenConnect"),
    tool!("screenconnect.windowsclient.exe", "ScreenConnect / ConnectWise Control", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "ScreenConnect"),
    tool!("connectwisecontrol.client.exe", "ConnectWise Control", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "ScreenConnect"),
    tool!("rustdesk.exe", "RustDesk", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "RustDesk"),
    tool!("atera_agent.exe", "Atera agent", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Atera"),
    tool!("ateraagent.exe", "Atera agent", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Atera"),
    tool!("srservice.exe", "Splashtop streamer", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Splashtop"),
    tool!("srmanager.exe", "Splashtop", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Splashtop"),
    tool!("strwinclt.exe", "Splashtop client", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Splashtop"),
    tool!("logmein.exe", "LogMeIn", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "LogMeIn"),
    tool!("lmiguardiansvc.exe", "LogMeIn", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "LogMeIn"),
    tool!("lmi_rescue.exe", "LogMeIn Rescue", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "LogMeIn"),
    tool!("rutserv.exe", "Remote Utilities host", Cat::Rat, Dir::Local, SEV_HIGH, ["T1219"], false, "Remote Utilities"),
    tool!("rfusclient.exe", "Remote Utilities", Cat::Rat, Dir::Local, SEV_HIGH, ["T1219"], false, "Remote Utilities"),
    tool!("client32.exe", "NetSupport Manager client", Cat::Rat, Dir::Local, SEV_HIGH, ["T1219"], false, "NetSupport"),
    tool!("dwagent.exe", "DWService agent", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "DWService"),
    tool!("aa_v3.exe", "Ammyy Admin", Cat::Rat, Dir::Local, SEV_HIGH, ["T1219"], false, "Ammyy"),
    tool!("ammyy_admin.exe", "Ammyy Admin", Cat::Rat, Dir::Local, SEV_HIGH, ["T1219"], false, "Ammyy"),
    tool!("rserver3.exe", "Radmin server", Cat::Rat, Dir::Local, SEV_HIGH, ["T1219"], false, "Radmin"),
    tool!("radmin.exe", "Radmin viewer", Cat::Rat, Dir::Out, SEV_MED, ["T1219"], false, "Radmin"),
    tool!("tvnserver.exe", "TightVNC server", Cat::Rat, Dir::Local, SEV_MED, ["T1021.005", "T1219"], false, "VNC"),
    tool!("winvnc.exe", "VNC server", Cat::Rat, Dir::Local, SEV_MED, ["T1021.005", "T1219"], false, "VNC"),
    tool!("vncserver.exe", "VNC server", Cat::Rat, Dir::Local, SEV_MED, ["T1021.005", "T1219"], false, "VNC"),
    tool!("vncviewer.exe", "VNC viewer", Cat::Rat, Dir::Out, SEV_LOW, ["T1021.005"], false, "VNC"),
    tool!("tvnviewer.exe", "TightVNC viewer", Cat::Rat, Dir::Out, SEV_LOW, ["T1021.005"], false, "VNC"),
    tool!("remoting_host.exe", "Chrome Remote Desktop host", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Chrome Remote Desktop"),
    tool!("supremo.exe", "Supremo", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Supremo"),
    tool!("supremoservice.exe", "Supremo", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Supremo"),
    tool!("meshagent.exe", "MeshCentral agent", Cat::Rat, Dir::Local, SEV_HIGH, ["T1219"], false, "MeshCentral"),
    tool!("zaservice.exe", "Zoho Assist", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Zoho Assist"),
    tool!("bomgar-scc.exe", "BeyondTrust Remote Support", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "BeyondTrust"),
    tool!("gotoassist.exe", "GoTo Assist", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "GoTo"),
    tool!("g2ax_comm_expert.exe", "GoTo Assist", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "GoTo"),
    tool!("isllight.exe", "ISL Light", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "ISL"),
    tool!("pcmonitorsrv.exe", "Pulseway", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], false, "Pulseway"),
    tool!("agentmon.exe", "Kaseya agent", Cat::Rat, Dir::Local, SEV_LOW, ["T1219"], false, "Kaseya"),
    tool!("quickassist.exe", "Microsoft Quick Assist", Cat::Rat, Dir::Local, SEV_MED, ["T1219"], true, "Quick Assist"),
    tool!("msra.exe", "Windows Remote Assistance", Cat::Rat, Dir::Local, SEV_LOW, ["T1219"], true, "Remote Assistance"),
    // --- tunnelling / proxy ---
    tool!("ngrok.exe", "ngrok tunnel", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1572"], false, "Tunnel"),
    tool!("cloudflared.exe", "Cloudflare tunnel", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1572"], false, "Tunnel"),
    tool!("chisel.exe", "Chisel tunnel", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1572", "T1090"], false, "Tunnel"),
    tool!("frpc.exe", "FRP client", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1572", "T1090"], false, "Tunnel"),
    tool!("ligolo.exe", "Ligolo", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1572"], false, "Tunnel"),
    tool!("agent.exe.ligolo", "Ligolo agent", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1572"], false, "Tunnel"),
    tool!("gost.exe", "GOST proxy", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1090"], false, "Tunnel"),
    tool!("tor.exe", "Tor", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1090.003"], false, "Tunnel"),
    tool!("revsocks.exe", "revsocks", Cat::Tunnel, Dir::Out, SEV_HIGH, ["T1090"], false, "Tunnel"),
    // --- VPN clients ---
    tool!("openvpn.exe", "OpenVPN", Cat::Vpn, Dir::Out, SEV_INFO, ["T1133"], false, "VPN"),
    tool!("openvpn-gui.exe", "OpenVPN", Cat::Vpn, Dir::Out, SEV_INFO, ["T1133"], false, "VPN"),
    tool!("vpnui.exe", "Cisco AnyConnect", Cat::Vpn, Dir::Out, SEV_INFO, ["T1133"], false, "VPN"),
    tool!("vpnagent.exe", "Cisco AnyConnect agent", Cat::Vpn, Dir::Out, SEV_INFO, ["T1133"], false, "VPN"),
    tool!("forticlient.exe", "FortiClient", Cat::Vpn, Dir::Out, SEV_INFO, ["T1133"], false, "VPN"),
    tool!("pangpa.exe", "GlobalProtect", Cat::Vpn, Dir::Out, SEV_INFO, ["T1133"], false, "VPN"),
    tool!("wireguard.exe", "WireGuard", Cat::Vpn, Dir::Out, SEV_LOW, ["T1133"], false, "VPN"),
    tool!("softether vpn client.exe", "SoftEther VPN", Cat::Vpn, Dir::Out, SEV_MED, ["T1133", "T1572"], false, "VPN"),
    tool!("vpnclient_x64.exe", "SoftEther VPN", Cat::Vpn, Dir::Out, SEV_MED, ["T1133", "T1572"], false, "VPN"),
    tool!("rasdial.exe", "RAS dialer", Cat::Vpn, Dir::Out, SEV_LOW, ["T1133"], true, "VPN"),
    tool!("rasphone.exe", "RAS phonebook", Cat::Vpn, Dir::Out, SEV_LOW, ["T1133"], true, "VPN"),
    // --- exfil / transfer ---
    tool!("rclone.exe", "Rclone", Cat::Transfer, Dir::Out, SEV_HIGH, ["T1567.002"], false, ""),
    tool!("megasync.exe", "MEGAsync", Cat::Transfer, Dir::Out, SEV_MED, ["T1567.002"], false, ""),
    tool!("megacmd.exe", "MEGAcmd", Cat::Transfer, Dir::Out, SEV_HIGH, ["T1567.002"], false, ""),
    tool!("filezilla.exe", "FileZilla", Cat::Transfer, Dir::Out, SEV_LOW, ["T1048"], false, ""),
    // --- log clearing ---
    tool!("wevtutil.exe", "wevtutil", Cat::Evasion, Dir::Local, SEV_LOW, ["T1070.001"], true, ""),
];

pub fn tool_by_exe(name_lower: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.exe == name_lower)
}

/// ATT&CK technique id -> (name, tactic)
pub fn mitre_info(id: &str) -> (&'static str, &'static str) {
    match id {
        "T1021" => ("Remote Services", "Lateral Movement"),
        "T1021.001" => ("Remote Desktop Protocol", "Lateral Movement"),
        "T1021.002" => ("SMB/Windows Admin Shares", "Lateral Movement"),
        "T1021.003" => ("Distributed Component Object Model", "Lateral Movement"),
        "T1021.004" => ("SSH", "Lateral Movement"),
        "T1021.005" => ("VNC", "Lateral Movement"),
        "T1021.006" => ("Windows Remote Management", "Lateral Movement"),
        "T1563.002" => ("RDP Hijacking", "Lateral Movement"),
        "T1570" => ("Lateral Tool Transfer", "Lateral Movement"),
        "T1550.002" => ("Pass the Hash", "Lateral Movement"),
        "T1550.003" => ("Pass the Ticket", "Lateral Movement"),
        "T1047" => ("Windows Management Instrumentation", "Execution"),
        "T1053.002" => ("At", "Execution"),
        "T1053.005" => ("Scheduled Task", "Execution"),
        "T1569.002" => ("Service Execution", "Execution"),
        "T1059.001" => ("PowerShell", "Execution"),
        "T1059.003" => ("Windows Command Shell", "Execution"),
        "T1543.003" => ("Windows Service", "Persistence"),
        "T1546.003" => ("WMI Event Subscription", "Persistence"),
        "T1136" => ("Create Account", "Persistence"),
        "T1136.001" => ("Create Account: Local Account", "Persistence"),
        "T1136.002" => ("Create Account: Domain Account", "Persistence"),
        "T1098" => ("Account Manipulation", "Persistence"),
        "T1098.004" => ("SSH Authorized Keys", "Persistence"),
        "T1078" => ("Valid Accounts", "Initial Access"),
        "T1133" => ("External Remote Services", "Initial Access"),
        "T1110" => ("Brute Force", "Credential Access"),
        "T1110.001" => ("Password Guessing", "Credential Access"),
        "T1110.003" => ("Password Spraying", "Credential Access"),
        "T1003" => ("OS Credential Dumping", "Credential Access"),
        "T1003.001" => ("LSASS Memory", "Credential Access"),
        "T1003.002" => ("Security Account Manager", "Credential Access"),
        "T1003.003" => ("NTDS", "Credential Access"),
        "T1003.006" => ("DCSync", "Credential Access"),
        "T1555" => ("Credentials from Password Stores", "Credential Access"),
        "T1558" => ("Steal or Forge Kerberos Tickets", "Credential Access"),
        "T1558.003" => ("Kerberoasting", "Credential Access"),
        "T1558.004" => ("AS-REP Roasting", "Credential Access"),
        "T1219" => ("Remote Access Software", "Command and Control"),
        "T1572" => ("Protocol Tunneling", "Command and Control"),
        "T1090" => ("Proxy", "Command and Control"),
        "T1090.003" => ("Multi-hop Proxy", "Command and Control"),
        "T1105" => ("Ingress Tool Transfer", "Command and Control"),
        "T1197" => ("BITS Jobs", "Defense Evasion"),
        "T1567.002" => ("Exfiltration to Cloud Storage", "Exfiltration"),
        "T1048" => ("Exfiltration Over Alternative Protocol", "Exfiltration"),
        "T1070" => ("Indicator Removal", "Defense Evasion"),
        "T1070.001" => ("Clear Windows Event Logs", "Defense Evasion"),
        "T1562.001" => ("Disable or Modify Tools", "Defense Evasion"),
        "T1562.004" => ("Disable or Modify System Firewall", "Defense Evasion"),
        "T1112" => ("Modify Registry", "Defense Evasion"),
        "T1012" => ("Query Registry", "Discovery"),
        "T1018" => ("Remote System Discovery", "Discovery"),
        "T1046" => ("Network Service Discovery", "Discovery"),
        "T1069" => ("Permission Groups Discovery", "Discovery"),
        "T1087.002" => ("Domain Account Discovery", "Discovery"),
        "T1135" => ("Network Share Discovery", "Discovery"),
        "T1482" => ("Domain Trust Discovery", "Discovery"),
        "T1548.002" => ("Bypass User Account Control", "Privilege Escalation"),
        "T1134" => ("Access Token Manipulation", "Privilege Escalation"),
        _ => ("", ""),
    }
}

pub const TACTIC_ORDER: &[&str] = &[
    "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Command and Control", "Exfiltration",
];

#[allow(dead_code)]
pub fn logon_type_name(t: u8) -> &'static str {
    match t {
        0 => "System",
        2 => "Interactive",
        3 => "Network",
        4 => "Batch",
        5 => "Service",
        7 => "Unlock",
        8 => "NetworkCleartext",
        9 => "NewCredentials",
        10 => "RemoteInteractive",
        11 => "CachedInteractive",
        12 => "CachedRemoteInteractive",
        13 => "CachedUnlock",
        _ => "",
    }
}

/// Hex code in one spelling: lowercase, no leading zeros ("0x00000018" and
/// "0x18" are the same code; plaso pads, Windows does not).
pub fn canon_hex(code: &str) -> String {
    let t = code.trim().to_ascii_lowercase();
    match t.strip_prefix("0x") {
        Some(h) if !h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit()) => {
            let h = h.trim_start_matches('0');
            format!("0x{}", if h.is_empty() { "0" } else { h })
        }
        _ => t,
    }
}

/// NTSTATUS codes seen in 4625 / 4776 and SMB events.
pub fn ntstatus(code: &str) -> &'static str {
    match canon_hex(code).as_str() {
        "0xc000006a" => "bad password",
        "0xc0000064" => "unknown user name",
        "0xc000006d" => "bad user name or password",
        "0xc000006e" => "account restriction",
        "0xc000006f" => "logon outside allowed hours",
        "0xc0000070" => "workstation restriction",
        "0xc0000071" => "password expired",
        "0xc0000072" => "account disabled",
        "0xc0000133" => "clock skew",
        "0xc000015b" => "logon type not granted",
        "0xc0000192" => "netlogon not started",
        "0xc0000193" => "account expired",
        "0xc0000224" => "password must change",
        "0xc0000225" => "Windows bug (not a risk)",
        "0xc0000234" => "account locked out",
        "0xc00002ee" => "unknown error",
        "0xc0000413" => "authentication firewall",
        "0xc000005e" => "no logon servers",
        "0xc0000371" => "local account store missing secret",
        "0x0" => "success",
        _ => "",
    }
}

/// Kerberos result codes (4768 / 4769 / 4771).
pub fn kerb_status(code: &str) -> &'static str {
    match canon_hex(code).as_str() {
        "0x0" => "success",
        "0x6" => "unknown principal (user does not exist)",
        "0x7" => "unknown server principal",
        "0xc" => "policy restriction",
        "0x12" => "account disabled, expired or locked",
        "0x17" => "password expired",
        "0x18" => "bad password (pre-authentication failed)",
        "0x1f" => "integrity check failed",
        "0x20" => "ticket expired",
        "0x25" => "clock skew too great",
        "0x26" => "bad address",
        "0x29" => "message modified",
        _ => "",
    }
}

pub fn kerb_enc(code: &str) -> &'static str {
    match canon_hex(code).as_str() {
        "0x1" => "DES-CBC-CRC",
        "0x3" => "DES-CBC-MD5",
        "0x11" => "AES128",
        "0x12" => "AES256",
        "0x17" => "RC4-HMAC",
        "0x18" => "RC4-HMAC-EXP",
        "0xffffffff" => "failure",
        _ => "",
    }
}

/// Named pipes over IPC$ that betray remote administration / execution.
pub fn pipe_info(name_lower: &str) -> Option<(Cat, &'static str, u8, &'static [&'static str], &'static str)> {
    let n = name_lower.trim_start_matches('\\');
    let r: (Cat, &'static str, u8, &'static [&'static str], &'static str) = if n == "svcctl" {
        (Cat::Service, "Remote Service Control Manager (svcctl pipe)", SEV_MED, &["T1021.002", "T1569.002"], "Service (SCM)")
    } else if n == "atsvc" {
        (Cat::Task, "Remote Task Scheduler (atsvc pipe)", SEV_MED, &["T1053.005", "T1021.002"], "Scheduled task")
    } else if n == "winreg" {
        (Cat::RemoteRegistry, "Remote Registry access (winreg pipe)", SEV_MED, &["T1012", "T1112"], "Remote registry")
    } else if n.starts_with("psexesvc") || n.ends_with("-stdin") || n.ends_with("-stdout") || n.ends_with("-stderr") {
        (Cat::PsExec, "PsExec named pipe", SEV_HIGH, &["T1569.002", "T1021.002"], "PsExec")
    } else if n.starts_with("remcom") || n.starts_with("paexec") || n.starts_with("csexec") || n.starts_with("winexesvc") {
        (Cat::PsExec, "PsExec-clone named pipe", SEV_HIGH, &["T1569.002", "T1021.002"], "PsExec")
    } else if n.starts_with("msse-") || n.starts_with("postex_") || n.starts_with("status_") || n.starts_with("msagent_") || n.starts_with("mojo.5688.8052") {
        (Cat::Exec, "Cobalt Strike default named pipe", SEV_CRIT, &["T1021.002"], "SMB beacon")
    } else if n == "samr" || n == "lsarpc" || n == "srvsvc" || n == "wkssvc" {
        (Cat::Discovery, "Remote SAM/LSA/server enumeration pipe", SEV_INFO, &["T1087.002", "T1135"], "")
    } else if n == "drsuapi" {
        (Cat::CredAccess, "Directory replication pipe (drsuapi)", SEV_HIGH, &["T1003.006"], "")
    } else {
        return None;
    };
    Some(r)
}

/// Privileged / remote-access relevant groups.
pub fn privileged_group(g: &str) -> bool {
    let l = g.trim().to_ascii_lowercase();
    [
        "administrators",
        "domain admins",
        "enterprise admins",
        "schema admins",
        "account operators",
        "backup operators",
        "server operators",
        "print operators",
        "remote desktop users",
        "remote management users",
        "dnsadmins",
        "group policy creator owners",
        "enterprise key admins",
        "key admins",
        "administratoren",
        "administrateurs",
        "administradores",
    ]
    .contains(&l.as_str())
}

/// Service names / image paths linked to remote execution frameworks.
pub fn service_verdict(name: &str, image: &str) -> Option<(Cat, &'static str, u8, &'static str)> {
    let n = name.to_ascii_lowercase();
    let i = image.to_ascii_lowercase();
    if n.contains("psexesvc") || i.contains("psexesvc") {
        return Some((Cat::PsExec, "PsExec service installed", SEV_HIGH, "PsExec"));
    }
    if n.contains("paexec") || i.contains("paexec") || n.contains("remcom") || i.contains("remcomsvc") || n.contains("csexec") || n.contains("winexesvc") {
        return Some((Cat::PsExec, "PsExec-clone service installed", SEV_HIGH, "PsExec"));
    }
    if i.contains("%comspec%") && (i.contains("echo") || i.contains("\\\\127.0.0.1\\") || i.contains("__output")) {
        return Some((Cat::Service, "Impacket smbexec-style service (cmd via %COMSPEC%)", SEV_CRIT, "Service (SCM)"));
    }
    if i.contains("\\\\127.0.0.1\\admin$") || i.contains("\\\\localhost\\admin$") {
        return Some((Cat::Service, "Service binary on local ADMIN$ share", SEV_HIGH, "Service (SCM)"));
    }
    if (i.contains("cmd.exe /c") || i.contains("cmd /c") || i.contains("cmd.exe /q") || i.contains("%comspec%")) && !i.contains("program files") {
        return Some((Cat::Service, "Service runs a command shell", SEV_HIGH, "Service (SCM)"));
    }
    if i.contains("powershell") && (i.contains("-enc") || i.contains("-e ") || i.contains("frombase64") || i.contains("iex") || i.contains("downloadstring") || i.contains("-nop")) {
        return Some((Cat::Service, "Service runs encoded / download PowerShell", SEV_CRIT, "Service (SCM)"));
    }
    if i.contains("powershell") || i.contains("rundll32") || i.contains("mshta") || i.contains("regsvr32") || i.contains("wscript") || i.contains("cscript") {
        return Some((Cat::Service, "Service launches a script host / LOLBin", SEV_HIGH, "Service (SCM)"));
    }
    // Impacket psexec: random 4-8 letter service name with random exe at %SystemRoot%
    let base = crate::util::base_lower(&i);
    let stem = base.trim_end_matches(".exe");
    let is_rand = |s: &str| s.len() >= 4 && s.len() <= 8 && s.chars().all(|c| c.is_ascii_alphabetic());
    if base.ends_with(".exe") && is_rand(stem) && n.len() == 4 && n.chars().all(|c| c.is_ascii_alphabetic()) && (i.starts_with("%systemroot%\\") || i.starts_with("c:\\windows\\")) && !i.contains("system32") {
        return Some((Cat::PsExec, "Random service/binary name (Impacket psexec pattern)", SEV_HIGH, "PsExec"));
    }
    for t in TOOLS.iter().filter(|t| t.cat == Cat::Rat || t.cat == Cat::Tunnel) {
        let stem = t.exe.trim_end_matches(".exe");
        if base == t.exe || (stem.len() > 5 && n.replace(' ', "").contains(&stem.replace(' ', ""))) {
            return Some((t.cat, "Remote access / tunnelling software service installed", SEV_MED.max(t.sev), t.method));
        }
    }
    for (kw, label) in [("anydesk", "AnyDesk"), ("teamviewer", "TeamViewer"), ("screenconnect", "ScreenConnect"), ("splashtop", "Splashtop"), ("logmein", "LogMeIn"), ("rustdesk", "RustDesk"), ("atera", "Atera"), ("meshagent", "MeshCentral"), ("vnc", "VNC"), ("radmin", "Radmin"), ("netsupport", "NetSupport"), ("ammyy", "Ammyy")] {
        if n.contains(kw) || i.contains(kw) {
            let _ = label;
            return Some((Cat::Rat, "Remote access software service installed", SEV_MED, "RAT"));
        }
    }
    if i.contains("\\users\\") || i.contains("\\temp\\") || i.contains("\\appdata\\") || i.contains("\\programdata\\") || i.contains("\\perflogs\\") || i.contains("\\windows\\temp\\") || i.contains("\\users\\public\\") {
        return Some((Cat::Service, "Service binary in a user-writable directory", SEV_HIGH, "Service (SCM)"));
    }
    None
}

/// Prefilter keywords (ASCII case-insensitive). A row containing none of these
/// cannot match any rule and is skipped without parsing.
pub fn triggers() -> Vec<String> {
    let mut v: Vec<String> = [
        // event log providers
        "security-auditing", "microsoft-windows-eventlog", "service control manager", "terminalservices", "remotedesktopservices", "rdpcorets", "rdpclient", "clientactivexcore", "openssh", "winrm",
        "powershell", "wmi-activity", "taskscheduler", "smbclient", "smbserver", "sysmon", "windows defender", "rasclient", "remoteaccess", "microsoft-windows-ntlm", "bits-client",
        "screenconnect", "firewall with advanced security", "mssql", "anyconnect", "vpn",
        // linux / ssh
        "sshd", "ssh", "accepted ", "failed password", "invalid user", "authentication failure", "session opened", "new session", "utmp", "known_hosts", "authorized_keys", "useradd", "usermod",
        "sudo", "command executed", "connection closed", "disconnect",
        // rdp client artefacts
        ".rdp", "mstsc", "terminal server client", "bcache", "cache0000",
        // registry & misc artefacts
        "sysinternals", "psexe", "paexec", "remcom", "csexec", "winexe", "fdenytsconnections", "winstations", "restrictedadmin", "localaccounttokenfilterpolicy", "uselogoncredential",
        "map network drive", "mountpoints2", "remoteserver", "remote_server", "network path", "runmru", "typedpaths", "simontatham", "putty", "winscp", "user_access_logging", "source ip address",
        "firewall", "connections_incoming", "connections_outgoing", "teamviewer", "anydesk", "ad.trace", "connection_trace", "\\\\",
        // credential / tooling keywords
        "ntds.dit", "lsass", "mimikatz", "sekurlsa", "procdump", "comsvcs", "rubeus", "kerberoast", "wevtutil", "clear-eventlog", "invoke-", "pssession", "computername", "wsmprovhost",
        "wmiprvse", "winrshost", "winrs", "/node:", "wmic", "schtasks", "sc.exe", "at.exe", "net.exe", "net1.exe", "net use", "net user", "net localgroup", "net group", "copy-item", "xcopy",
        "robocopy", "admin$", "c$", "ipc$", "ngrok", "cloudflared", "chisel", "frpc", "rclone", "certutil", "bitsadmin", "nltest", "adfind", "sharphound", "bloodhound", "crackmapexec",
        "netexec", "impacket", "secretsdump", "wmiexec", "smbexec", "atexec", "dcomexec", "mmc20", "shellwindows", "shellbrowserwindow", "gettypefrom", "portproxy", "advfirewall",
        "enable-psremoting", "winrm", "megasync", "megacmd", "plink", "scp", "sftp", "lazagne", "nanodump", "reg save", "vssadmin", "ntdsutil", "wce.exe", "pwdump", "new-localuser",
        "add-localgroupmember", "new-aduser", "add-adgroupmember", "set-mppreference", "disablerealtime", "wdigest", "parameters\\interfaces", "control\\timezoneinformation",
        "terminput_bus", "image file execution options", "tsclient",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for t in TOOLS {
        let stem = t.exe.trim_end_matches(".exe").trim_end_matches(".dll");
        if stem.len() >= 4 && !v.iter().any(|x| x == stem) {
            v.push(stem.to_string());
        }
    }
    v
}

/// The rule catalogue shown in the report (id, title, description, ATT&CK, references).
pub struct RuleDoc {
    pub id: &'static str,
    pub title: &'static str,
    pub logic: &'static str,
    pub refs: &'static str,
}

pub static RULES: &[RuleDoc] = &[
    RuleDoc { id: "SEC-4624-RDP", title: "RDP logon (4624 type 10/12)", logic: "Security 4624 with LogonType 10 (RemoteInteractive) or 12; source = IpAddress/WorkstationName.", refs: "SANS Hunt Evil; JPCERT LM; Hayabusa 'Logon (RDP)'" },
    RuleDoc { id: "SEC-4624-NET", title: "Network logon (4624 type 3)", logic: "Security 4624 LogonType 3 from a remote address by a non-machine, non-service account (SMB, WinRM, WMI, PsExec all use type 3).", refs: "JPCERT LM; LogonTracer" },
    RuleDoc { id: "SEC-4624-RDPRECON", title: "RDP reconnect / unlock (4624 type 7 remote)", logic: "4624 LogonType 7 with a remote source address.", refs: "SANS RDP poster" },
    RuleDoc { id: "SEC-4624-CLEAR", title: "Cleartext network logon (type 8)", logic: "4624 LogonType 8 (NetworkCleartext: IIS basic auth, WinRM Basic, some scripts).", refs: "Microsoft 4624 documentation" },
    RuleDoc { id: "SEC-4624-NEWCRED", title: "NewCredentials logon (type 9 / seclogo)", logic: "4624 LogonType 9 with LogonProcess seclogo: runas /netonly or Mimikatz sekurlsa::pth (overpass-the-hash).", refs: "Sigma 'Pass the Hash Activity 2'; JPCERT" },
    RuleDoc { id: "SEC-4624-PTH", title: "Pass-the-hash indicator (NTLM, KeyLength 0)", logic: "4624 type 3, AuthenticationPackage NTLM, LogonProcess NtLmSsp, KeyLength 0, not ANONYMOUS.", refs: "Sigma 'Pass the Hash Activity'; DeepBlueCLI" },
    RuleDoc { id: "SEC-4624-RESTRICTED", title: "RDP Restricted Admin logon", logic: "4624 with RestrictedAdminMode = Yes: credentials not sent, pass-the-hash over RDP possible.", refs: "Microsoft; SpecterOps" },
    RuleDoc { id: "SEC-4625", title: "Failed logon (4625)", logic: "Security 4625 with decoded Status/SubStatus; feeds brute-force and spraying correlation.", refs: "DeepBlueCLI; APT-Hunter" },
    RuleDoc { id: "SEC-4648", title: "Explicit credentials to a remote server (4648)", logic: "4648 whose TargetServerName is not the local host: runas, net use /user, PsExec -u (source side).", refs: "JPCERT LM; SANS" },
    RuleDoc { id: "SEC-4778", title: "RDP session reconnect/disconnect (4778/4779)", logic: "Session reconnected/disconnected with ClientName and ClientAddress.", refs: "SANS RDP poster" },
    RuleDoc { id: "SEC-4768", title: "Kerberos TGT request (4768)", logic: "Failures feed spraying correlation; RC4 TGTs for user accounts flagged (overpass-the-hash indicator).", refs: "Sigma; Hayabusa" },
    RuleDoc { id: "SEC-4769", title: "Kerberos service ticket (4769)", logic: "RC4 service tickets for user SPNs (Kerberoasting indicator); many in a short window = Kerberoasting.", refs: "Sigma 'Suspicious Kerberos RC4 Ticket Encryption'" },
    RuleDoc { id: "SEC-4771", title: "Kerberos pre-authentication failed (4771)", logic: "Failure codes decoded; feeds spraying correlation.", refs: "APT-Hunter" },
    RuleDoc { id: "SEC-4776", title: "NTLM credential validation (4776)", logic: "DC/NTLM validation; failures feed brute-force correlation by workstation.", refs: "DeepBlueCLI" },
    RuleDoc { id: "SEC-ACCOUNT", title: "Account creation & group membership", logic: "4720/4722/4724/4725/4726/4741 account events; 4728/4732/4756 group additions (privileged groups escalate severity).", refs: "Sigma; Hayabusa" },
    RuleDoc { id: "SEC-4740", title: "Account lockout (4740)", logic: "Lockouts with the caller computer.", refs: "Microsoft" },
    RuleDoc { id: "SEC-5140", title: "Network share access (5140)", logic: "Admin shares (C$, ADMIN$, other $) and IPC$ with the client address.", refs: "JPCERT LM" },
    RuleDoc { id: "SEC-5145", title: "Share object access (5145)", logic: "Named pipes over IPC$ (svcctl, atsvc, winreg, PSEXESVC, RemCom, Cobalt Strike) and executables written to shares.", refs: "JPCERT LM; Sigma 'Impacket/PsExec pipes'" },
    RuleDoc { id: "SEC-5156", title: "Windows Filtering Platform connection (5156)", logic: "Allowed connections involving remote-access ports (3389, 22, 445, 5985/5986, 135, 5900, 5938, 7070).", refs: "Microsoft" },
    RuleDoc { id: "SEC-4688", title: "Process creation (4688)", logic: "Parent/child patterns: wmiprvse, wsmprovhost, winrshost, PSEXESVC, services.exe -> shells, mmc.exe (DCOM); command-line rules; processes inside remote logon sessions.", refs: "SANS Hunt Evil; Sigma" },
    RuleDoc { id: "SEC-4662-DCSYNC", title: "DCSync (4662 replication rights)", logic: "4662 with DS-Replication-Get-Changes(-All) GUIDs by a non-machine account.", refs: "Sigma 'Mimikatz DC Sync'" },
    RuleDoc { id: "SEC-TASK", title: "Scheduled task created/deleted (4698/4699)", logic: "Task XML decoded; suspicious actions escalate; create+delete within minutes = atexec pattern.", refs: "Sigma; JPCERT" },
    RuleDoc { id: "SVC-7045", title: "Service installed (7045 / 4697)", logic: "PsExec and clones, Impacket smbexec/psexec patterns, shells/LOLBins, user-writable paths, remote access software.", refs: "Sigma; Hayabusa; DeepBlueCLI" },
    RuleDoc { id: "SVC-7036", title: "Lateral-movement service state change (7036)", logic: "State changes of PSEXESVC and remote-access software services.", refs: "SANS" },
    RuleDoc { id: "SVC-7040", title: "Remote access service start type changed (7040)", logic: "RemoteRegistry, TermService, WinRM, sshd start types changed.", refs: "APT-Hunter" },
    RuleDoc { id: "LOG-CLEAR", title: "Event log cleared (1102 / 104)", logic: "Security log cleared (1102) or other log cleared (104).", refs: "Sigma; DeepBlueCLI" },
    RuleDoc { id: "LSM", title: "RDP session events (LocalSessionManager 21-25, 39, 40)", logic: "Logon, shell start, reconnect, disconnect, logoff of RDP sessions with source address.", refs: "SANS RDP poster; JPCERT" },
    RuleDoc { id: "RCM-1149", title: "RDP user authentication succeeded (1149)", logic: "RemoteConnectionManager 1149 with user, domain and source IP.", refs: "SANS RDP poster" },
    RuleDoc { id: "RDPCORE", title: "RDP transport (RdpCoreTS 131/140)", logic: "Inbound TCP connections (131) and failed credential connections (140) with client IP.", refs: "Hayabusa" },
    RuleDoc { id: "RDPCLIENT", title: "Outbound RDP client (RDPClient 1024/1102/1029)", logic: "mstsc connection attempts with destination server (source side).", refs: "SANS RDP poster; JPCERT" },
    RuleDoc { id: "SSH", title: "SSH authentication (OpenSSH/Operational, auth.log, secure, journal, utmp)", logic: "Accepted/Failed password|publickey, invalid user, disconnects, sessions; Windows OpenSSH event 4 payloads.", refs: "SANS Linux poster; Sigma" },
    RuleDoc { id: "WINRM", title: "WinRM / PowerShell remoting", logic: "WinRM 6 (client), 91/169 (server), wsmprovhost host application in 4103/400, remoting cmdlets in 4104.", refs: "JPCERT LM; Sigma" },
    RuleDoc { id: "PS-4104", title: "PowerShell script block / module logging", logic: "Command-line knowledge base applied to 4103/4104/800 content.", refs: "Sigma; DeepBlueCLI" },
    RuleDoc { id: "WMI", title: "WMI activity (5858/5860/5861)", logic: "Remote ClientMachine operations (Win32_Process::Create), permanent event consumers.", refs: "Sigma; JPCERT" },
    RuleDoc { id: "TS-OP", title: "Task Scheduler operational (106/141/200)", logic: "Task registration/deletion; actions launching shells or user-writable binaries.", refs: "Hayabusa" },
    RuleDoc { id: "SMB-CLIENT", title: "SMB client / server operational", logic: "SMBClient 31001 (failed share logon), connectivity failures; SMBServer 551/1006/3000.", refs: "Microsoft" },
    RuleDoc { id: "SYSMON", title: "Sysmon (1, 3, 8, 10, 11, 13, 17/18)", logic: "Process trees, remote-access ports, LSASS access, PsExec/RAT files, registry tampering, lateral-movement pipes.", refs: "Sigma; SwiftOnSecurity/olafhartong configs" },
    RuleDoc { id: "DEFENDER", title: "Microsoft Defender detections (1116/1117/5001/5007)", logic: "Threat detections (HackTool, Mimikatz, PsExec...), real-time protection disabled, exclusion changes.", refs: "Hayabusa" },
    RuleDoc { id: "VPN", title: "VPN / RAS", logic: "RasClient 20225-20227, RemoteAccess (RRAS) 20271-20275, VPN profiles, VPN client execution.", refs: "Microsoft" },
    RuleDoc { id: "NTLM-OP", title: "NTLM operational audit (8001/8004)", logic: "Outgoing NTLM to remote targets; DC-side NTLM with workstation names.", refs: "Microsoft" },
    RuleDoc { id: "BITS", title: "BITS transfers (59/60)", logic: "BITS jobs with URLs (tool transfer).", refs: "Sigma" },
    RuleDoc { id: "REG", title: "Registry artefacts", logic: "Terminal Server Client history, PsExec EULA, PSEXESVC service key, MountPoints2/Map Network Drive MRU, PuTTY host keys, RDP/NLA/RestrictedAdmin/LocalAccountTokenFilterPolicy/WDigest settings, Run keys with RATs.", refs: "SANS Hunt Evil; RegRipper plugins" },
    RuleDoc { id: "EXEC-ART", title: "Execution artefacts (Prefetch, Amcache, ShimCache, BAM, UserAssist, LNK, Jump Lists)", logic: "Known lateral-movement, credential, RAT, tunnelling and VPN tools from the tool catalogue.", refs: "SANS Hunt Evil" },
    RuleDoc { id: "FILE", title: "File-system artefacts", logic: "PSEXESVC.exe, RDP bitmap cache, .rdp files, SSH known_hosts/authorized_keys, AnyDesk/TeamViewer traces, LSASS dumps, NTDS.dit copies.", refs: "SANS Hunt Evil" },
    RuleDoc { id: "CMD", title: "Command-line knowledge base", logic: "mstsc /v, psexec \\\\host, wmic /node, Invoke-Command, Enter-PSSession, winrs -r, schtasks /s, sc \\\\host, net use, copy to admin shares, reg \\\\host, DCOM ProgIDs, ssh/scp/plink, Mimikatz, Rubeus, LSASS dumping, NTDS extraction, wevtutil cl, firewall/RDP/WinRM enablement, account creation, tunnelling tools, certutil/bitsadmin downloads, discovery tools.", refs: "Sigma; LOLBAS; Hayabusa" },
    RuleDoc { id: "RDP-OUT-ART", title: "Outgoing RDP outside the event logs", logic: "Jump list of mstsc, .rdp files (server, shared drives, saved password), LocalDevices list, recently opened .rdp files, RDP bitmap cache.", refs: "SANS Hunt Evil; ANSSI bmc-tools; ZeroFox RDP artifacts" },
    RuleDoc { id: "RDP-IN-ART", title: "Incoming RDP outside the event logs", logic: "Virtual keyboard and mouse of RDP sessions (Enum\\TERMINPUT_BUS: first, last connect and last disconnect time), files used through \\\\tsclient (shellbags, shortcuts, jump lists, MountPoints2). rdpclip.exe and tstheme.exe are reported by EXEC-ART.", refs: "SANS Hunt Evil; Windows device property keys" },
    RuleDoc { id: "RDP-SHADOW", title: "RDP shadowing without consent", logic: "Terminal Services policy Shadow = 2 or 4.", refs: "Microsoft; MITRE T1563.002" },
    RuleDoc { id: "BACKDOOR", title: "Image File Execution Options debugger", logic: "A Debugger value for sethc, utilman, osk, magnify, narrator, displayswitch or atbroker gives a SYSTEM shell at the RDP logon screen.", refs: "MITRE T1546.008, T1546.012; Sigma" },
    RuleDoc { id: "ACCT-ART", title: "Accounts in the SAM and SOFTWARE hives", logic: "Accounts hidden from the logon screen, RID hijacking (F value differs from the key), members of Administrators / Remote Desktop Users / Remote Management Users, first and last logon from user profiles.", refs: "MITRE T1564.002, T1098" },
    RuleDoc { id: "TASK-ART", title: "Scheduled tasks on disk and in the registry", logic: "Tasks hidden by a missing SD value or Index 0, tasks with script hosts or user-writable paths; every task command also runs through the command-line rules.", refs: "Microsoft DART 'Tarrask'; Sigma" },
    RuleDoc { id: "PORTPROXY", title: "Port forwarding (netsh portproxy)", logic: "Services\\PortProxy entries: listen address and destination.", refs: "MITRE T1090.001; Mandiant" },
    RuleDoc { id: "FW-ART", title: "Firewall configuration", logic: "Firewall switched off per profile; added inbound allow rules for RDP, SSH, WinRM, VNC and remote access tools.", refs: "MITRE T1562.004" },
    RuleDoc { id: "LOG-OFF", title: "Event logging switched off", logic: "EventLog service disabled, MiniNt key, Autologger sessions off, RDP / PowerShell / WinRM / Defender channels disabled.", refs: "MITRE T1562.002" },
    RuleDoc { id: "RAT-LOG", title: "Logs of remote access tools", logic: "AnyDesk (ad_svc.trace, ad.trace, connection_trace.txt), RustDesk logs, the UltraViewer connection log, VNC viewer history.", refs: "Synacktiv; Inversecos" },
    RuleDoc { id: "SAVED-CONN", title: "Saved connections", logic: "Servers saved in RDCMan, mRemoteNG, WinSCP, FileZilla and MobaXterm.", refs: "vendor formats" },
    RuleDoc { id: "SSH-ART", title: "SSH client and server files", logic: "Every server in known_hosts, every key in authorized_keys.", refs: "SANS Linux poster" },
    RuleDoc { id: "USN", title: "NTFS change journal", logic: "Creation and deletion times of tools, PSEXESVC and PSEXEC-<source>.key, .rdp files, RDP cache writes, deleted event logs and prefetch files.", refs: "SANS Hunt Evil; Aurora IR" },
    RuleDoc { id: "DELETED", title: "Recycle Bin", logic: "Deleted tools, .rdp, .evtx, .dmp, .kirbi and script files with the time of deletion.", refs: "SANS Windows poster" },
    RuleDoc { id: "TV", title: "TeamViewer connection logs", logic: "connections_incoming.txt / connections.txt entries parsed by plaso.", refs: "plaso" },
    RuleDoc { id: "UAL", title: "User Access Logging (servers)", logic: "Per-client access records (account, source IP, role).", refs: "KPMG UAL research" },
    RuleDoc { id: "FW-LOG", title: "Windows Firewall log", logic: "Allowed/dropped packets to remote-access ports.", refs: "Microsoft" },
    RuleDoc { id: "COR-BRUTE", title: "Brute force / password spraying (correlation)", logic: ">=10 failures from one source to one host within 10 minutes (>=5 distinct accounts = spraying).", refs: "DeepBlueCLI; APT-Hunter; Sigma" },
    RuleDoc { id: "COR-BRUTE-OK", title: "Success after brute force (correlation)", logic: "Successful logon from the same source to the same host within 60 minutes after a brute-force burst.", refs: "APT-Hunter" },
    RuleDoc { id: "COR-KERBEROAST", title: "Kerberoasting burst (correlation)", logic: ">=3 distinct RC4 service tickets requested by one account within 60 minutes.", refs: "Sigma" },
    RuleDoc { id: "COR-SVC-SRC", title: "Service/task/WMI execution source (correlation)", logic: "Inbound execution artefacts without a source are linked to a network logon on the same host within 120 s before (marked as inferred).", refs: "JPCERT LM" },
    RuleDoc { id: "COR-SESSION-PROC", title: "Processes inside remote logon sessions (correlation)", logic: "4688/Sysmon 1 processes whose logon ID matches a remote logon session.", refs: "LogonTracer; JPCERT" },
    RuleDoc { id: "COR-RDP-OUT", title: "Outgoing RDP confirmed by several sources (correlation)", logic: "Two or more independent artifacts (registry history, jump list, .rdp file, trusted devices, saved connections, event logs) name the same destination.", refs: "SANS Hunt Evil" },
    RuleDoc { id: "COR-RDP-IN", title: "Incoming RDP session without an event-log record (correlation)", logic: "rdpclip / tstheme execution, virtual input devices or \\\\tsclient use at a time without an RDP event within 15 minutes; high severity when the logs cover that time.", refs: "SANS Hunt Evil" },
    RuleDoc { id: "COR-LOG-GAP", title: "Event logs missing, restarted or cut (correlation)", logic: "Disk images: a standard log is missing; a log that Windows fills from the first day starts long after the installation with record number 1; record numbers missing inside a log.", refs: "Microsoft; MITRE T1070.001" },
    RuleDoc { id: "COR-TASK-SHORT", title: "Short-lived scheduled task (correlation)", logic: "Task created and deleted within 10 minutes (atexec / schtasks /s pattern).", refs: "JPCERT LM" },
];
