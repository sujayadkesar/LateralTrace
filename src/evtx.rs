//! Windows event record view: event id, provider, computer and named fields,
//! recovered from plaso's evtx message text, structured JSON attributes, or the
//! XML representation when present.

#[derive(Clone, Debug, Default)]
pub struct Evtx {
    pub eid: u32,
    pub provider: String,
    pub computer: String,
    pub record: String,
    pub channel: String,
    pub strings: Vec<String>,
    pub names: &'static [&'static str],
    pub xml_fields: Vec<(String, String)>,
    pub message_string: String,
}

impl Evtx {
    /// Named field lookup: XML first, then positional strings by template.
    pub fn f(&self, name: &str) -> &str {
        for (k, v) in &self.xml_fields {
            if k.eq_ignore_ascii_case(name) {
                return v.as_str();
            }
        }
        for (i, n) in self.names.iter().enumerate() {
            if n.eq_ignore_ascii_case(name) {
                return self.strings.get(i).map(|s| s.as_str()).unwrap_or("");
            }
        }
        ""
    }
    pub fn s(&self, i: usize) -> &str {
        self.strings.get(i).map(|s| s.as_str()).unwrap_or("")
    }
    pub fn prov(&self) -> String {
        self.provider.to_ascii_lowercase()
    }
    /// All strings joined, for text heuristics.
    pub fn joined(&self) -> String {
        let mut s = self.strings.join(" | ");
        if s.is_empty() {
            for (_, v) in &self.xml_fields {
                s.push_str(v);
                s.push_str(" | ");
            }
        }
        if !self.message_string.is_empty() {
            s.push_str(" | ");
            s.push_str(&self.message_string);
        }
        s
    }
    pub fn finalize(&mut self) {
        self.names = field_names(&self.provider.to_ascii_lowercase(), self.eid);
    }
}

/// Parse a Python list repr (`['a', "b's", None]`) starting at `s[0] == '['`.
/// Returns (items, bytes consumed).
pub fn parse_pylist(s: &str) -> (Vec<String>, usize) {
    let b = s.as_bytes();
    let mut items = Vec::new();
    if b.first() != Some(&b'[') {
        return (items, 0);
    }
    let mut i = 1;
    loop {
        while i < b.len() && (b[i] == b' ' || b[i] == b',') {
            i += 1;
        }
        if i >= b.len() {
            return (items, i);
        }
        if b[i] == b']' {
            return (items, i + 1);
        }
        if b[i] == b'\'' || b[i] == b'"' {
            let q = b[i];
            i += 1;
            let mut out: Vec<u8> = Vec::new();
            while i < b.len() && b[i] != q {
                if b[i] == b'\\' && i + 1 < b.len() {
                    let c = b[i + 1];
                    i += 2;
                    match c {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'0' => out.push(0),
                        b'\\' => out.push(b'\\'),
                        b'\'' => out.push(b'\''),
                        b'"' => out.push(b'"'),
                        b'x' if i + 2 <= b.len() => {
                            if let Ok(v) = u32::from_str_radix(&s[i..i + 2], 16) {
                                push_char(&mut out, v);
                            }
                            i += 2;
                        }
                        b'u' if i + 4 <= b.len() => {
                            if let Ok(v) = u32::from_str_radix(&s[i..i + 4], 16) {
                                push_char(&mut out, v);
                            }
                            i += 4;
                        }
                        b'U' if i + 8 <= b.len() => {
                            if let Ok(v) = u32::from_str_radix(&s[i..i + 8], 16) {
                                push_char(&mut out, v);
                            }
                            i += 8;
                        }
                        other => {
                            out.push(b'\\');
                            out.push(other);
                        }
                    }
                } else {
                    out.push(b[i]);
                    i += 1;
                }
            }
            i += 1; // closing quote
            items.push(String::from_utf8_lossy(&out).into_owned());
        } else {
            // bare token (None, numbers)
            let start = i;
            while i < b.len() && b[i] != b',' && b[i] != b']' {
                i += 1;
            }
            let tok = s[start..i].trim();
            items.push(if tok == "None" { String::new() } else { tok.to_string() });
        }
    }
}

fn push_char(out: &mut Vec<u8>, v: u32) {
    if let Some(c) = char::from_u32(v) {
        let mut buf = [0u8; 4];
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
}

/// Parse plaso's evtx message format:
/// `[4624 / 0x1210] Provider identifier: {..} Source Name: X Strings: [...] Hostname: H Record Number: N Event Level: L Message string: ...`
pub fn from_message(msg: &str) -> Option<Evtx> {
    let m = msg.trim_start();
    if !m.starts_with('[') {
        return None;
    }
    let close = m.find(']')?;
    let head = &m[1..close];
    let eid: u32 = head.split('/').next()?.trim().parse().ok()?;
    let mut e = Evtx { eid, ..Default::default() };
    let rest = &m[close + 1..];
    if let Some(p) = rest.find("Source Name: ") {
        let after = &rest[p + 13..];
        let end = after.find(" Strings: ").or_else(|| after.find(" Hostname: ")).or_else(|| after.find(" Computer Name: ")).unwrap_or(after.len().min(200));
        e.provider = after[..end].trim().to_string();
    }
    let mut tail_start = 0;
    if let Some(p) = rest.find("Strings: [") {
        let (items, used) = parse_pylist(&rest[p + 9..]);
        e.strings = items;
        tail_start = p + 9 + used;
    }
    let tail = &rest[tail_start.min(rest.len())..];
    for key in [" Hostname: ", " Computer Name: ", "Hostname: "] {
        if let Some(p) = tail.find(key) {
            let after = &tail[p + key.len()..];
            let end = after.find(" Record Number: ").or_else(|| after.find(" Event Level: ")).unwrap_or(after.len().min(255));
            e.computer = after[..end].trim().to_string();
            break;
        }
    }
    if let Some(p) = tail.find("Record Number: ") {
        let after = &tail[p + 15..];
        e.record = after.split_whitespace().next().unwrap_or("").to_string();
    }
    if let Some(p) = tail.find("Message string: ") {
        e.message_string = tail[p + 16..].trim().to_string();
    }
    e.finalize();
    Some(e)
}

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        let r = &rest[p..];
        if let Some(e) = r.find(';') {
            let ent = &r[1..e];
            let rep = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(c) = rep {
                out.push(c);
                rest = &r[e + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &r[1..];
    }
    out.push_str(rest);
    out
}

/// Extract named data from event XML: `<Data Name='X'>v</Data>` plus leaf
/// elements inside `<UserData>`; also System/Computer and Provider Name.
pub fn parse_xml(xml: &str, e: &mut Evtx) {
    // Provider / Computer / EventID / Channel
    if let Some(p) = xml.find("<Provider Name=") {
        let r = &xml[p + 15..];
        let q = r.chars().next().unwrap_or('"');
        if let Some(end) = r[1..].find(q) {
            if e.provider.is_empty() {
                e.provider = r[1..1 + end].to_string();
            }
        }
    }
    for (tag, slot) in [("Computer", 0), ("Channel", 1), ("EventRecordID", 2)] {
        let open = format!("<{}>", tag);
        if let Some(p) = xml.find(&open) {
            let r = &xml[p + open.len()..];
            if let Some(end) = r.find('<') {
                let v = xml_unescape(r[..end].trim());
                match slot {
                    0 if e.computer.is_empty() => e.computer = v,
                    1 => e.channel = v,
                    2 if e.record.is_empty() => e.record = v,
                    _ => {}
                }
            }
        }
    }
    if e.eid == 0 {
        if let Some(p) = xml.find("<EventID") {
            let r = &xml[p..];
            if let Some(gt) = r.find('>') {
                let r2 = &r[gt + 1..];
                if let Some(end) = r2.find('<') {
                    e.eid = r2[..end].trim().parse().unwrap_or(0);
                }
            }
        }
    }
    // <Data Name='X'>value</Data>
    let mut rest = xml;
    while let Some(p) = rest.find("<Data") {
        let r = &rest[p + 5..];
        let Some(gt) = r.find('>') else { break };
        let attrs = &r[..gt];
        if attrs.ends_with('/') {
            rest = &r[gt + 1..];
            continue;
        }
        let name = attrs
            .find("Name=")
            .map(|np| {
                let a = &attrs[np + 5..];
                let q = a.chars().next().unwrap_or('"');
                a[1..].split(q).next().unwrap_or("").to_string()
            })
            .unwrap_or_default();
        let body = &r[gt + 1..];
        let end = body.find("</Data>").unwrap_or(0);
        let val = xml_unescape(&body[..end]);
        if !name.is_empty() {
            e.xml_fields.push((name, val));
        }
        rest = &body[end..];
    }
    // UserData leaf elements
    if let Some(p) = xml.find("<UserData>") {
        let ud = &xml[p + 10..];
        let ud = &ud[..ud.find("</UserData>").unwrap_or(ud.len())];
        let mut r = ud;
        // skip wrapper element
        while let Some(lt) = r.find('<') {
            let after = &r[lt + 1..];
            if after.starts_with('/') {
                r = &after[after.find('>').map(|x| x + 1).unwrap_or(after.len())..];
                continue;
            }
            let Some(gt) = after.find('>') else { break };
            let tag_full = &after[..gt];
            let tag = tag_full.split_whitespace().next().unwrap_or("").trim_end_matches('/');
            let content = &after[gt + 1..];
            if tag_full.ends_with('/') {
                r = content;
                continue;
            }
            let close = format!("</{}>", tag);
            if let Some(cp) = content.find(&close) {
                let inner = &content[..cp];
                if !inner.contains('<') {
                    e.xml_fields.push((tag.to_string(), xml_unescape(inner.trim())));
                    r = &content[cp + close.len()..];
                    continue;
                }
            }
            r = content;
        }
    }
}

/// Record view from natively rendered event XML (see `evtxfile`): named fields
/// from the XML, plus every `<Data>` value in order (empty ones included) as the
/// positional strings, matching plaso's `strings` attribute.
/// The record's creation time from its XML (`<TimeCreated SystemTime="…"/>`), µs since 1970.
pub fn time_created(xml: &str) -> Option<i64> {
    let i = xml.find("<TimeCreated")?;
    let rest = &xml[i..xml.len().min(i + 200)];
    let j = rest.find("SystemTime=")? + "SystemTime=".len();
    let q = rest[j..].chars().next()?;
    if q != '"' && q != '\'' {
        return None;
    }
    let v = &rest[j + 1..];
    let end = v.find(q)?;
    crate::util::parse_iso(&v[..end]).filter(|&t| t != 0)
}

pub fn from_native(xml: &str) -> Evtx {
    let mut e = Evtx::default();
    parse_xml(xml, &mut e);
    e.strings = data_values(xml);
    e.finalize();
    e
}

/// `<EventData>` `<Data>` values in document order (self-closing = empty), or the
/// leaf values of `<UserData>` when there is no EventData.
pub fn data_values(xml: &str) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(ed) = xml.find("<EventData") {
        let body = &xml[ed..];
        let body = &body[..body.find("</EventData>").unwrap_or(body.len())];
        let mut rest = body;
        while let Some(p) = rest.find("<Data") {
            let r = &rest[p + 5..];
            // `<DataX` is another element
            if !r.starts_with(' ') && !r.starts_with('>') && !r.starts_with('/') {
                rest = r;
                continue;
            }
            let Some(gt) = r.find('>') else { break };
            if r[..gt].ends_with('/') {
                v.push(String::new());
                rest = &r[gt + 1..];
                continue;
            }
            let b = &r[gt + 1..];
            let end = b.find("</Data>").unwrap_or(b.len());
            v.push(xml_unescape(&b[..end]));
            rest = &b[end..];
        }
        return v;
    }
    if let Some(p) = xml.find("<UserData>") {
        let ud = &xml[p + 10..];
        let ud = &ud[..ud.find("</UserData>").unwrap_or(ud.len())];
        let mut r = ud;
        let mut depth = 0usize;
        while let Some(lt) = r.find('<') {
            let after = &r[lt + 1..];
            let Some(gt) = after.find('>') else { break };
            let tag = &after[..gt];
            if tag.starts_with('/') {
                depth = depth.saturating_sub(1);
                r = &after[gt + 1..];
                continue;
            }
            let content = &after[gt + 1..];
            if tag.ends_with('/') {
                if depth >= 1 {
                    v.push(String::new());
                }
                r = content;
                continue;
            }
            let name = tag.split_whitespace().next().unwrap_or("");
            let close = format!("</{}>", name);
            match content.find('<') {
                Some(np) if content[np..].starts_with(&close) && depth >= 1 => {
                    v.push(xml_unescape(content[..np].trim()));
                    r = &content[np + close.len()..];
                }
                _ => {
                    depth += 1;
                    r = content;
                }
            }
        }
    }
    v
}

/// Positional EventData templates (order of <Data> elements == order of strings).
pub fn field_names(provider: &str, eid: u32) -> &'static [&'static str] {
    const SEC_4624: &[&str] = &[
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType", "LogonProcessName",
        "AuthenticationPackageName", "WorkstationName", "LogonGuid", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort", "ImpersonationLevel",
        "RestrictedAdminMode", "TargetOutboundUserName", "TargetOutboundDomainName", "VirtualAccount", "TargetLinkedLogonId", "ElevatedToken",
    ];
    const SEC_4625: &[&str] = &[
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason", "SubStatus", "LogonType",
        "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort",
    ];
    const SEC_4634: &[&str] = &["TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType"];
    const SEC_4648: &[&str] = &[
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "LogonGuid", "TargetUserName", "TargetDomainName", "TargetLogonGuid", "TargetServerName", "TargetInfo", "ProcessId",
        "ProcessName", "IpAddress", "IpPort",
    ];
    const SEC_SUBJ: &[&str] = &["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "PrivilegeList"];
    const SEC_4768: &[&str] = &[
        "TargetUserName", "TargetDomainName", "TargetSid", "ServiceName", "ServiceSid", "TicketOptions", "Status", "TicketEncryptionType", "PreAuthType", "IpAddress", "IpPort", "CertIssuerName",
        "CertSerialNumber", "CertThumbprint",
    ];
    const SEC_4769: &[&str] = &[
        "TargetUserName", "TargetDomainName", "ServiceName", "ServiceSid", "TicketOptions", "TicketEncryptionType", "IpAddress", "IpPort", "Status", "LogonGuid", "TransmittedServices",
    ];
    const SEC_4771: &[&str] = &["TargetUserName", "TargetSid", "ServiceName", "TicketOptions", "Status", "PreAuthType", "IpAddress", "IpPort"];
    const SEC_4776: &[&str] = &["PackageName", "TargetUserName", "Workstation", "Status"];
    const SEC_4778: &[&str] = &["AccountName", "AccountDomain", "LogonID", "SessionName", "ClientName", "ClientAddress"];
    const SEC_ACCT: &[&str] = &["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "PrivilegeList", "SamAccountName"];
    const SEC_GROUP: &[&str] = &["MemberName", "MemberSid", "TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "PrivilegeList"];
    const SEC_TASK: &[&str] = &["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TaskName", "TaskContent"];
    const SEC_4697: &[&str] = &["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ServiceName", "ServiceFileName", "ServiceType", "ServiceStartType", "ServiceAccount"];
    const SEC_5140: &[&str] = &["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectType", "IpAddress", "IpPort", "ShareName", "ShareLocalPath", "AccessMask", "AccessList"];
    const SEC_5145: &[&str] = &[
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectType", "IpAddress", "IpPort", "ShareName", "ShareLocalPath", "RelativeTargetName", "AccessMask", "AccessList",
        "AccessReason",
    ];
    const SEC_4688: &[&str] = &[
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "NewProcessId", "NewProcessName", "TokenElevationType", "ProcessId", "CommandLine", "TargetUserSid", "TargetUserName",
        "TargetDomainName", "TargetLogonId", "ParentProcessName", "MandatoryLabel",
    ];
    const SEC_4662: &[&str] = &[
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectServer", "ObjectType", "ObjectName", "OperationType", "HandleId", "AccessList", "AccessMask", "Properties",
        "AdditionalInfo", "AdditionalInfo2",
    ];
    const SEC_4740: &[&str] = &["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"];
    const SEC_5156: &[&str] = &[
        "ProcessID", "Application", "Direction", "SourceAddress", "SourcePort", "DestAddress", "DestPort", "Protocol", "FilterRTID", "LayerName", "LayerRTID", "RemoteUserID", "RemoteMachineID",
    ];
    const SEC_1102: &[&str] = &["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"];
    const SYS_104: &[&str] = &["SubjectUserName", "SubjectDomainName", "Channel", "BackupPath"];
    const SYS_7045: &[&str] = &["ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName"];
    const SYS_7036: &[&str] = &["param1", "param2", "param3"];
    const SYS_7040: &[&str] = &["param1", "param2", "param3", "param4"];
    const LSM_21: &[&str] = &["User", "SessionID", "Address"];
    const LSM_23: &[&str] = &["User", "SessionID"];
    const LSM_39: &[&str] = &["TargetSession", "Source"];
    const LSM_40: &[&str] = &["Session", "Reason"];
    const RCM_1149: &[&str] = &["Param1", "Param2", "Param3"];
    const CORE_131: &[&str] = &["ConnType", "ClientIP"];
    const CORE_140: &[&str] = &["IPString"];
    const RDPC_1024: &[&str] = &["Value", "CustomLevel", "Name"];
    const RDPC_1029: &[&str] = &["TraceMessage", "CustomLevel"];
    const SSH_4: &[&str] = &["process", "payload"];
    const WINRM_6: &[&str] = &["connection"];
    const WINRM_91: &[&str] = &["resourceUri", "shellId"];
    const WINRM_169: &[&str] = &["username", "authenticationMechanism"];
    const PS_4104: &[&str] = &["MessageNumber", "MessageTotal", "ScriptBlockText", "ScriptBlockId", "Path"];
    const PS_4103: &[&str] = &["ContextInfo", "UserData", "Payload"];
    const PSC_400: &[&str] = &["NewEngineState", "PreviousEngineState", "HostApplicationDetails"];
    const PSC_800: &[&str] = &["DetailSequence", "DetailTotal", "SequenceNumber", "UserId", "HostName", "HostVersion", "HostId", "HostApplication", "EngineVersion", "RunspaceId", "PipelineId", "ScriptName", "CommandLine"];
    const WMI_5858: &[&str] = &["Id", "ClientMachine", "User", "ClientProcessId", "Component", "Operation", "ResultCode", "PossibleCause"];
    const WMI_5861: &[&str] = &["Namespace", "ESS", "CONSUMER", "PossibleCause"];
    const WMI_5860: &[&str] = &["NamespaceName", "Query", "User", "processid", "MachineName", "PossibleCause"];
    const TS_106: &[&str] = &["TaskName", "UserContext"];
    const TS_200: &[&str] = &["TaskName", "ActionName", "TaskInstanceId", "EnginePID"];
    const TS_201: &[&str] = &["TaskName", "TaskInstanceId", "ActionName", "ResultCode", "EnginePID"];
    const TS_129: &[&str] = &["TaskName", "Path", "ProcessID", "Priority"];
    const NTLM_8001: &[&str] = &["TargetName", "ProcessId", "ProcessName", "ClientLUID", "ClientUserName", "ClientDomainName", "MechanismOID"];
    const NTLM_8004: &[&str] = &["SChannelName", "UserName", "DomainName", "WorkstationName", "SChannelType"];
    const SYSMON_1: &[&str] = &[
        "RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "FileVersion", "Description", "Product", "Company", "OriginalFileName", "CommandLine", "CurrentDirectory", "User", "LogonGuid",
        "LogonId", "TerminalSessionId", "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser",
    ];
    const SYSMON_3: &[&str] = &[
        "RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "User", "Protocol", "Initiated", "SourceIsIpv6", "SourceIp", "SourceHostname", "SourcePort", "SourcePortName", "DestinationIsIpv6",
        "DestinationIp", "DestinationHostname", "DestinationPort", "DestinationPortName",
    ];
    const SYSMON_8: &[&str] = &["RuleName", "UtcTime", "SourceProcessGuid", "SourceProcessId", "SourceImage", "TargetProcessGuid", "TargetProcessId", "TargetImage", "NewThreadId", "StartAddress", "StartModule", "StartFunction", "SourceUser", "TargetUser"];
    const SYSMON_10: &[&str] = &["RuleName", "UtcTime", "SourceProcessGUID", "SourceProcessId", "SourceThreadId", "SourceImage", "TargetProcessGUID", "TargetProcessId", "TargetImage", "GrantedAccess", "CallTrace", "SourceUser", "TargetUser"];
    const SYSMON_11: &[&str] = &["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetFilename", "CreationUtcTime", "User"];
    const SYSMON_13: &[&str] = &["RuleName", "EventType", "UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetObject", "Details", "User"];
    const SYSMON_17: &[&str] = &["RuleName", "EventType", "UtcTime", "ProcessGuid", "ProcessId", "PipeName", "Image", "User"];
    const DEF_1116: &[&str] = &[
        "Product Name", "Product Version", "Detection ID", "Detection Time", "Unused", "Unused2", "Threat ID", "Threat Name", "Severity ID", "Severity Name", "Category ID", "Category Name", "FWLink",
        "Status Code", "Status Description", "State", "Source ID", "Source Name", "Process Name", "Detection User", "Unused3", "Path",
    ];

    let p = provider;
    if p.contains("security-auditing") {
        return match eid {
            4624 => SEC_4624,
            4625 => SEC_4625,
            4634 => SEC_4634,
            4647 => &SEC_4634[..4],
            4648 => SEC_4648,
            4672 => SEC_SUBJ,
            4768 => SEC_4768,
            4769 => SEC_4769,
            4771 => SEC_4771,
            4776 => SEC_4776,
            4778 | 4779 => SEC_4778,
            4720 | 4722 | 4723 | 4724 | 4725 | 4726 | 4738 | 4741 | 4767 => SEC_ACCT,
            4728 | 4729 | 4732 | 4733 | 4746 | 4751 | 4756 | 4757 | 4761 => SEC_GROUP,
            4698 | 4699 | 4700 | 4701 | 4702 => SEC_TASK,
            4697 => SEC_4697,
            5140 => SEC_5140,
            5145 => SEC_5145,
            4688 => SEC_4688,
            4662 => SEC_4662,
            4740 => SEC_4740,
            5156 | 5157 => SEC_5156,
            _ => &[],
        };
    }
    if p.contains("eventlog") {
        return match eid {
            1102 => SEC_1102,
            104 => SYS_104,
            _ => &[],
        };
    }
    if p.contains("service control manager") {
        return match eid {
            7045 => SYS_7045,
            7036 => SYS_7036,
            7040 => SYS_7040,
            _ => &[],
        };
    }
    if p.contains("localsessionmanager") {
        return match eid {
            21 | 22 | 24 | 25 => LSM_21,
            23 => LSM_23,
            39 => LSM_39,
            40 => LSM_40,
            _ => &[],
        };
    }
    if p.contains("remoteconnectionmanager") {
        return match eid {
            1149 => RCM_1149,
            _ => &[],
        };
    }
    if p.contains("rdpcorets") {
        return match eid {
            131 => CORE_131,
            140 => CORE_140,
            _ => &[],
        };
    }
    if p.contains("clientactivexcore") || p.contains("rdpclient") {
        return match eid {
            1024 | 1102 | 1026 | 1027 => RDPC_1024,
            1029 => RDPC_1029,
            _ => &[],
        };
    }
    if p.contains("openssh") || p == "sshd" {
        return SSH_4;
    }
    if p.contains("winrm") {
        return match eid {
            6 => WINRM_6,
            91 => WINRM_91,
            169 => WINRM_169,
            _ => &[],
        };
    }
    if p.contains("microsoft-windows-powershell") {
        return match eid {
            4104 => PS_4104,
            4103 => PS_4103,
            _ => &[],
        };
    }
    if p == "powershell" {
        return match eid {
            400 | 403 | 600 => PSC_400,
            800 => PSC_800,
            _ => &[],
        };
    }
    if p.contains("wmi-activity") {
        return match eid {
            5858 => WMI_5858,
            5861 => WMI_5861,
            5860 => WMI_5860,
            _ => &[],
        };
    }
    if p.contains("taskscheduler") {
        return match eid {
            106 | 140 | 141 | 100 | 102 => TS_106,
            200 => TS_200,
            201 => TS_201,
            129 => TS_129,
            _ => &[],
        };
    }
    if p.contains("microsoft-windows-ntlm") {
        return match eid {
            8001 | 8002 | 8003 => NTLM_8001,
            8004 => NTLM_8004,
            _ => &[],
        };
    }
    if p.contains("sysmon") {
        return match eid {
            1 => SYSMON_1,
            3 => SYSMON_3,
            8 => SYSMON_8,
            10 => SYSMON_10,
            11 => SYSMON_11,
            12 | 13 | 14 => SYSMON_13,
            17 | 18 => SYSMON_17,
            _ => &[],
        };
    }
    if p.contains("windows defender") {
        return match eid {
            1116 | 1117 => DEF_1116,
            _ => &[],
        };
    }
    &[]
}

/// Sysmon schemas drift across versions; re-align positional strings using the
/// UtcTime anchor and simple shape checks. Only used when no XML is available.
pub fn sysmon_align(e: &mut Evtx) {
    if !e.xml_fields.is_empty() || e.strings.is_empty() {
        return;
    }
    let looks_time = |s: &str| s.len() >= 19 && s.as_bytes().get(4) == Some(&b'-') && s.as_bytes().get(10) == Some(&b' ');
    // Events whose template starts with RuleName, UtcTime
    let ut_index = match e.eid {
        1 | 3 | 8 | 10 | 11 => 1,
        12 | 13 | 14 | 17 | 18 => 2,
        _ => return,
    };
    if e.strings.len() > ut_index && looks_time(&e.strings[ut_index]) {
        // modern; for event 1 older layouts lack some fields -> fix up below
    } else if ut_index >= 1 && !e.strings.is_empty() && looks_time(&e.strings[ut_index - 1]) {
        // missing RuleName (old schema): prepend empty
        e.strings.insert(0, String::new());
    } else {
        return;
    }
    if e.eid == 1 && e.strings.len() < 22 {
        // Older event-1 layouts: locate fields heuristically and rebuild modern order.
        let s = e.strings.clone();
        let is_exe = |x: &str| {
            let l = x.to_ascii_lowercase();
            (l.contains('\\') || l.contains('/')) && (l.ends_with(".exe") || l.ends_with(".com") || l.ends_with(".scr"))
        };
        let exe_idx: Vec<usize> = (0..s.len()).filter(|&i| is_exe(&s[i])).collect();
        if exe_idx.is_empty() {
            return;
        }
        let image_i = exe_idx[0];
        let parent_i = *exe_idx.last().unwrap();
        let image = s[image_i].clone();
        let base = crate::util::base_lower(&image);
        let cmd = s
            .iter()
            .skip(image_i + 1)
            .find(|x| x.to_ascii_lowercase().contains(base.trim_end_matches(".exe")))
            .cloned()
            .unwrap_or_default();
        let user = s.iter().skip(image_i + 1).find(|x| x.contains('\\') && !x.contains(':') && x.len() < 120).cloned().unwrap_or_default();
        let logon = s.iter().skip(image_i + 1).find(|x| x.starts_with("0x") || x.starts_with("0X")).cloned().unwrap_or_default();
        let parent = if parent_i != image_i { s[parent_i].clone() } else { String::new() };
        let pcmd = if parent_i != image_i { s.get(parent_i + 1).cloned().unwrap_or_default() } else { String::new() };
        let mut v = vec![String::new(); 23];
        v[1] = s[1].clone();
        v[4] = image;
        v[10] = cmd;
        v[12] = user;
        v[14] = logon;
        v[20] = parent;
        v[21] = pcmd;
        e.strings = v;
    }
    if e.eid == 3 {
        // locate Protocol ("tcp"/"udp") and realign around it
        if let Some(pi) = e.strings.iter().position(|x| x.eq_ignore_ascii_case("tcp") || x.eq_ignore_ascii_case("udp")) {
            if pi != 6 && pi >= 5 {
                let mut v = vec![String::new(); 18];
                v[1] = e.strings[1].clone();
                v[4] = e.strings[4].clone();
                for k in 0..12 {
                    if pi + k < e.strings.len() {
                        v[6 + k] = e.strings[pi + k].clone();
                    }
                }
                e.strings = v;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pylist() {
        let (v, n) = parse_pylist("['S-1-5-18', 'A\\\\B', \"it's\", None] tail");
        assert_eq!(v, vec!["S-1-5-18", "A\\B", "it's", ""]);
        assert_eq!(&"['S-1-5-18', 'A\\\\B', \"it's\", None] tail"[n..], " tail");
    }
    #[test]
    fn record_time_created() {
        let x = "<Event><System><EventID>4624</EventID><TimeCreated SystemTime=\"2026-03-14T05:30:01.1234567Z\"/></System></Event>";
        assert_eq!(time_created(x), crate::util::parse_iso("2026-03-14T05:30:01.123456Z"));
        assert_eq!(time_created("<Event><System><TimeCreated SystemTime='2026-03-14T05:30:01Z'/></System></Event>"), crate::util::parse_iso("2026-03-14T05:30:01Z"));
        assert_eq!(time_created("<Event/>"), None);
    }

    #[test]
    fn native_values() {
        let x = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4624</EventID><EventRecordID>7</EventRecordID><Channel>Security</Channel><Computer>WS1.corp.local</Computer><Security/></System><EventData><Data Name='TargetUserName'>bob</Data><Data Name='Empty'></Data><Data Name='Gone'/><Data Name='IpAddress'>10.0.0.5</Data><Data Name='Cmd'>a &amp; b</Data></EventData></Event>";
        let e = from_native(x);
        assert_eq!(e.eid, 4624);
        assert_eq!(e.record, "7");
        assert_eq!(e.f("IpAddress"), "10.0.0.5");
        assert_eq!(e.strings, vec!["bob", "", "", "10.0.0.5", "a & b"]);
        let u = "<Event><System><EventID>21</EventID></System><UserData><EventXML xmlns='Event_NS'><User>CORP\\amy</User><SessionID>3</SessionID><Address>10.1.1.9</Address><Empty/></EventXML></UserData></Event>";
        let e = from_native(u);
        assert_eq!(e.strings, vec!["CORP\\amy", "3", "10.1.1.9", ""]);
        assert_eq!(e.f("Address"), "10.1.1.9");
    }
    #[test]
    fn msg() {
        let m = "[4624 / 0x1210] Provider identifier: {54849625-5478-4994-a5ba-3e3b0328c30d} Source Name: Microsoft-Windows-Security-Auditing Strings: ['S-1-0-0', '-', '-', '0x0', 'S-1-5-21-1', 'admin', 'CORP', '0x1234', '10', 'User32', 'Negotiate', 'WS99', '{0}', '-', '-', '0', '0x0', '-', '10.0.0.9', '5555'] Hostname: FS01.corp.local Record Number: 99 Event Level: 0";
        let e = from_message(m).unwrap();
        assert_eq!(e.eid, 4624);
        assert_eq!(e.f("IpAddress"), "10.0.0.9");
        assert_eq!(e.f("LogonType"), "10");
        assert_eq!(e.computer, "FS01.corp.local");
    }
}
