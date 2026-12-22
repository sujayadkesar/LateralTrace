<p align="center">
  <img src="docs/images/logo.png" width="128" alt="LateralTrace logo">
</p>

<h1 align="center">LateralTrace</h1>

<p align="center">
  <b>Follow an intruder from host to host: straight from a disk image, from Windows event logs or from plaso timelines.</b><br>
  Remote access and lateral movement analysis for Windows and Linux. One exe, nothing to install, and one offline HTML report.
</p>

<p align="center">
  <a href="https://github.com/sujayadkesar/LateralTrace/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/sujayadkesar/LateralTrace?label=release&color=4f46e5"></a>
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-0ea5e9">
  <img alt="No dependencies" src="https://img.shields.io/badge/runtime-none%20(single%20exe)-22c55e">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-64748b"></a>
</p>

<p align="center">
  <a href="https://github.com/sujayadkesar/LateralTrace/releases/latest/download/LateralTrace.exe"><b>⬇ Download LateralTrace.exe</b></a>
  &nbsp;·&nbsp; <a href="docs/sample-report.html">Sample report</a>
  &nbsp;·&nbsp; <a href="docs/media/lateraltrace-demo.mp4">▶ Demo video</a>
  &nbsp;·&nbsp; <a href="#quick-start">Quick start</a>
  &nbsp;·&nbsp; <a href="#what-it-detects">What it detects</a>
</p>

<p align="center">
  <a href="docs/media/lateraltrace-demo.mp4"><img src="docs/media/lateraltrace-preview.gif" alt="LateralTrace demo: an intrusion spreading from host to host, up to the domain controller" width="900"></a><br>
  <a href="docs/media/lateraltrace-demo.mp4"><b>▶ Watch the 90-second demo</b></a> (with sound)
</p>

<p align="center">
  <img src="docs/images/report-hero.png" alt="LateralTrace incident report" width="900">
</p>

LateralTrace reads the timelines that [plaso](https://github.com/log2timeline/plaso) produces, or a host's Windows event logs (`.evtx`) directly, without plaso: one host or a whole incident at once. It finds every way in and every way out: RDP, SSH, SMB and admin shares, PsExec, WMI, WinRM, scheduled tasks, remote-access tools, tunnels and stolen credentials. It then links those hops into the attacker's path across the network.

The result is a single HTML report that tells the story of the intrusion. Every sentence links to the timeline row that proves it.

## Highlights

- **A report that reads like an incident write-up.** It opens with the headline, key numbers and an executive summary. Then comes a scroll-driven story: a fixed visual on the left replays the attack while the clock ticks forward, and the narrative on the right walks through each step with its evidence and how to detect it.
- **An attack flow you can follow.** Hosts are laid out left to right in the order they were reached, and time runs downwards. Every arrow is one hop: who went where, how, with which account, and when. Inbound and outbound are always clear.
- **A propagation map**, from entry points to each further hop. Double-click any host to see only what came in (left) and what went out (right).
- **A forensic report to hand over.** One click builds a print-ready A4 document: cover, document control, an executive summary with an *incident at a glance* table, the propagation map and activity charts, scope and evidence items, methodology, key findings with their original fields, attack path, activity by phase, timeline, hosts, accounts, indicators of compromise, ATT&CK mapping, recommendations, limitations and an evidence index. Open it and print to PDF, or keep the HTML. **Advanced settings** limit it to chosen hosts, accounts, a time range or a minimum severity, and the same scope can be saved as an **Excel workbook** with every finding and its raw event fields.
- **Large cases stay usable.** The report packs its data compressed and unpacks it in the browser, so a multi-server case with more than a million findings still opens, with every finding and every raw field kept.
- **Replay and export.** You can play the intrusion back at up to 8× speed, filter by method (RDP, SSH, SMB, PsExec, WinRM and more), and save the playback as an **MP4/WebM video** (with live progress while it records) or the view as a PNG.
- **Filters that apply everywhere:**
  - a calendar date and time range;
  - account and host checklists ("everything except these two");
  - a severity filter and full-text search;
  - Excel-style sort and filter on every column.

  Category counts follow the filters, and *Clear all filters* resets everything.
- **Any time zone.** Servers in IST, PST and UTC are correlated on one UTC time line. Each host's own configured zone is read from its registry and listed, l2tcsv exported in local time is converted, and the report shows every timestamp in UTC, IST, your local zone or any IANA zone, including the calendar, the charts and the exports.
- **Disk images, straight in.** Give it an E01, raw, VHD(X), VMDK, VDI or QCOW2 image and it hunts through the Windows volumes for some thirty kinds of remote-access artifacts, in volume shadow copies too. Nothing is mounted, nothing is extracted, the image is only read. An 85 GB E01 set takes about 20 seconds.
- **When the event logs are gone.** RDP sessions in and out, PsExec and remote-access tools are also proven from the registry, prefetch, SRUM, BAM, jump lists, `.rdp` files, the RDP bitmap cache and the NTFS change journal. Missing, cleared and edited event logs are findings of their own.
- **Event logs in seconds.** Point it at a triage collection's `winevt\Logs` folder and it reads the `.evtx` files itself: no plaso run first. Records left in unused space by a cleared or overwritten log are recovered and marked as such.
- **Evidence first.** Click any finding to see the source file, row and line (or event log and record), the parser, the original fields, and the rule that flagged it with its references.
- **Deterministic.** The same input always gives the same findings, IDs, chains and story. Conclusions come from documented rules applied to concrete rows, not from statistics.
- **Fast and self-contained:**
  - a native 5 MB exe for Windows 10/11 x64 that uses only system DLLs;
  - streams millions of rows on every core;
  - runs fully offline;
  - the report has no CDN or network access, so it works from a USB stick and can be archived with the case.

## Quick start

1. **Download** [`LateralTrace.exe`](https://github.com/sujayadkesar/LateralTrace/releases/latest/download/LateralTrace.exe) from the [latest release](https://github.com/sujayadkesar/LateralTrace/releases/latest). No installer is needed.
2. **Take what you have:** a disk image (its first segment), a triage collection (KAPE, Velociraptor, CyLR …), a folder of event logs, or plaso timelines. You can mix them: one report covers all hosts.
3. **Run** `LateralTrace.exe`, drag the files or folders onto the window (or use **Add files**, **Disk image**, **Add folder** or **Event logs**, which open the Explorer picker), and click **Analyze**.
4. Click **Open report**.

<p align="center"><img src="docs/images/gui.png" alt="LateralTrace window: evidence list with type badges, case and run, activity log" width="760"></p>

For scripts, the same exe also has a command line:

```powershell
LateralTrace.exe analyze -o C:\Cases\IR-42\report.html --case "IR-42" D:\Evidence\WS03.E01 C:\Cases\IR-42\timelines
```

> **Windows SmartScreen.** The exe is not code-signed, so on first run SmartScreen may say *"Windows protected your PC"*. Choose *More info → Run anyway*. You can check the download against the SHA-256 published with each release:
> ```powershell
> Get-FileHash .\LateralTrace.exe -Algorithm SHA256
> ```

## Inputs

| Format | How to produce it | Notes |
|---|---|---|
| **Disk image** | FTK Imager, EnCase, Guymager, `dd`, or the disk of a virtual machine | E01 and Ex01 (all segments), raw/dd/img (also split into `.001`, `.002` …), VHD, VHDX, VMDK, VDI, QCOW2. Give the first file. See [Disk images](#disk-images-and-collected-folders). |
| **Collected folder** | KAPE, Velociraptor, CyLR or any copy of a system drive | A folder with `Windows\System32` or `Users` in it is one host; the same artifacts are read as from an image. Single artifact files (`NTUSER.DAT`, `SRUDB.dat`, `*.pf` …) work too. |
| `.plaso` storage | `log2timeline.py --storage-file host.plaso image.E01` | Read directly by a built-in read-only SQLite reader. Supports the current and the legacy layout. |
| psort **dynamic** CSV | `psort.py -o dynamic -w host.csv host.plaso` | Default fields are enough. Extra fields such as `--additional_fields event_identifier,source_name,strings,xml_string` are used when present. |
| psort **l2tcsv** | `psort.py -o l2tcsv -w host.csv host.plaso` | Export with psort's default UTC output time zone (see [Time zones](#time-zones)). |
| psort **json_line** | `psort.py -o json_line -w host.jsonl host.plaso` | Full event attributes, including `strings` and `xml_string`. |
| Windows **event logs** (`.evtx`) | none: a host's `C:\Windows\System32\winevt\Logs` folder, as a triage collection (KAPE, Velociraptor, CyLR …) copies it | Read natively, without plaso. Each folder that holds `.evtx` files is one host. See [Event logs without plaso](#event-logs-without-plaso). |

You can load any number of files or folders; folders are searched recursively. Each file's host is taken from, in order of preference:

1. the most frequent event-log `Computer` value;
2. the most frequent plaso `hostname` value;
3. the file name (for example `FS01_dynamic.csv`).

You can force it with `--host file=HOST`.

### Disk images and collected folders

Attackers clear event logs. What they rarely clean is everything else Windows writes when somebody uses Remote Desktop or PsExec. LateralTrace opens the image itself, finds these artifacts, and correlates them with whatever is left of the logs.

| Question | Artifacts read |
|---|---|
| **Who connected out from here with RDP, and where to?** | `NTUSER.DAT\Software\Microsoft\Terminal Server Client` (Default MRU, Servers, UsernameHint, LocalDevices), jump lists of mstsc, `Default.rdp` and every other `.rdp` file, the RDP bitmap cache, and mstsc.exe or the Remote Desktop app (msrdc.exe) in prefetch, UserAssist, BAM, SRUM (with bytes sent and received), Amcache, ShimCache and the Windows 11 compatibility assistant |
| **Who came in with RDP?** | The virtual keyboard and mouse that Windows creates for each RDP session (`Enum\TERMINPUT_BUS`), with first and last use per session number; rdpclip.exe and tstheme.exe in prefetch, BAM, SRUM and the change journal; User Access Logging on servers (account, address, day); RDP settings, port, NLA, shadowing and firewall rules |
| **Was PsExec or another tool used?** | PSEXESVC service key, prefetch, its key files (which name the source computer), EULA registry values, tools known by name anywhere on the disk, shellbags, LNK files, MountPoints2, PowerShell history and transcripts, scheduled tasks (also ones hidden from the Task Scheduler), Defender's support log |
| **Remote-access tools and saved connections** | TeamViewer, AnyDesk, RustDesk and UltraViewer logs; servers saved in or visited with PuTTY, WinSCP, mRemoteNG, MobaXterm, FileZilla, RDCMan and VNC viewers; OpenSSH known hosts and keys |
| **What was removed?** | The NTFS change journal (deleted `.rdp`, prefetch and log files with their exact time), deleted entries of the file table, the Recycle Bin, volume shadow copies |
| **Were the event logs tampered with?** | Logs that are missing, start anew after the installation date or have gaps in their record numbers; RDP sessions that other artifacts prove but the logs do not contain |

- **Built to take any image.** The readers are written for damaged evidence and need no driver, no mounting and no administrator rights. A missing segment, an image that was cut off, a damaged chunk or a broken boot sector costs only what it held; the report says at the top what is missing. MBR, GPT and single-volume images are recognised. Registry hives are read with their transaction logs, compressed and sparse files are supported, and files are read in volume shadow copies when they differ from the live disk.
- **Checked against reference implementations.** Image content, file lists, registry values, prefetch, LNK, jump lists, SRUM and change-journal records were compared with the libyal libraries plaso uses. On every build the CI writes one synthetic Windows volume in all formats and checks that each gives the same findings, and that damaged images are handled.
- **What an artifact proves.** ShimCache shows that a file was present, not that it ran; a saved server name shows an intention, not a session. Findings say so, and an outgoing session is raised in severity only when independent artifacts agree.
- **Not read natively:** BitLocker volumes (unlock and image the unlocked volume first), and FAT, exFAT, ReFS, Linux and macOS file systems. The report names them; process those with plaso and add the result.
- **Tools for the command line:** `image-info` shows container, partitions and volumes; `image-verify` reads the whole image and compares it with the hashes stored in it; `artifacts <image> --save <folder>` copies the artifact files out for use in other tools.

### Event logs without plaso

Most of LateralTrace's detections come from Windows event logs: logons and logon failures, explicit credentials, Kerberos and NTLM, RDP and its session logs, SMB shares, services, scheduled tasks, WinRM and PowerShell, WMI, Sysmon, account changes and log clearing. For these, a folder of `.evtx` files is enough, and reading it takes seconds instead of a plaso run.

- **Reader.** A built-in EVTX reader (no external library) reads every chunk of every log, renders each record's Binary XML the way Windows does, and feeds it to the same rules as plaso input. It reads logs that were not closed cleanly (copied from a live system), including chunks the file header does not count yet.
- **Recovered records.** Records left in the unused space of a chunk by a cleared or overwritten log are recovered (only when they still decode to a complete event with a matching record number) and marked *recovered* in their evidence.
- **Damaged logs.** A damaged record costs only that record; a truncated copy is read up to its last complete record; empty and non-EVTX files are skipped. Each case is listed in the report's warnings and in *Sources & method*, which shows every log with its record count, recovered and damaged records, and time span.
- **The host's own address.** When the collection also holds the SYSTEM hive next to the logs (`…\System32\config\SYSTEM`), its computer name and TCP/IP interfaces give the host's own addresses and gateway, as the registry does for plaso input. Without it, the report says the host's own IP address is unknown.
- **Evidence** is cited as the log and its EventRecordID, for example `Security.evtx record 48211`, in the report, the CSV/JSON exports and the forensic report.
- **Accuracy.** Records read exactly as Windows' own event log API (`EvtRender`) renders them: every System value and every EventData and UserData value. This was checked on more than a million records of real Windows 10/11 and Server logs, and the CI checks it on every build with synthetic logs. On the same host, the event-log findings are the same as from a plaso timeline of that host.
- **Give the whole collection if you have it.** A folder that holds only event logs is read as described here. When the collection also has registry hives, prefetch and so on, add its top folder instead: everything is read ([Disk images and collected folders](#disk-images-and-collected-folders)). Browser history and Linux artifacts still need plaso; you can analyse all kinds of input together.

## The report

<table>
<tr>
<td width="50%"><img src="docs/images/report-story.png" alt="Scroll-driven attack story"><br><b>The story.</b> Chapters group the intrusion into phases. As you scroll, the stage on the left replays each hop and the clock follows.</td>
<td width="50%"><img src="docs/images/attack-flow.png" alt="Attack flow"><br><b>Attack flow.</b> One lane per host in order of compromise, with time running downwards. Each hop shows its method, account and event count. You can play it back and record it to video.</td>
</tr>
<tr>
<td><img src="docs/images/propagation-map.png" alt="Propagation map"><br><b>Propagation map.</b> Entry points come first, then each further hop. A focus mode shows one host's inbound and outbound connections side by side.</td>
<td><img src="docs/images/timeline.png" alt="Timeline"><br><b>Timeline.</b> Every finding in one virtual table that handles millions of rows. It has a time histogram with a drag-to-select range, Excel-style column filters, and CSV/JSON export of exactly what is shown.</td>
</tr>
</table>

The report has these views:

- **Incident report:**
  - the headline, key numbers and executive summary;
  - the attack path as chain cards;
  - the scroll-driven story;
  - key findings, hosts and accounts;
  - recommendations.
- **Attack flow** and **Propagation map:** playback, method filter, *Attack path* / *All hops*, failed-only and inferred hops, PNG and video export.
- **Timeline**, **Categories** (one card per technique family; counts follow the filters), **Hosts** (inbound and outbound peers per host), **Accounts**, **Sessions** (logon sessions joined on host and Logon ID) and **ATT&CK** (observed techniques by tactic).
- **Forensic report** (in the sidebar and on the incident report): see below.
- **Sources & method:**
  - input files and how their times were read;
  - warnings and caps;
  - how IPs were resolved to hosts;
  - the full rule catalogue with logic and references.

You can try it with [`docs/sample-report.html`](docs/sample-report.html): download the file and open it in any modern browser. It comes from the synthetic scenario in `testdata/`: five hosts as plaso timelines, and a workstation with cleared event logs as an E01 image.

### Forensic report export

<p align="center"><img src="docs/images/forensic-report.png" alt="Forensic report export" width="900"></p>

*Forensic report* builds a self-contained, print-ready document from the analysis, in the time zone the report is showing. You fill in the title, case reference, analyst, organisation and classification (Confidential, TLP and so on), choose the sections, how much of the timeline to include, and whether to use all findings or only the ones matching the current filters. You can add your own notes to the executive summary.

**Advanced settings** narrow the document to what you choose: hosts and accounts (checklists with search), a time range and a minimum severity. The panel shows how many findings are in scope, and the cover and executive summary state the scope. **Excel workbook** saves the same scope as an `.xlsx` with one sheet each for the summary, findings, raw event fields, paths, chains, hosts, accounts, addresses, ATT&CK, evidence items and rules.

The document has a cover page, document control and contents, then:

1. executive summary with key figures, an *incident at a glance* table (each aspect of the intrusion with its evidence), the propagation map, activity over time and findings by severity;
2. scope and evidence: each input file as an evidence item (E1, E2 …) with its host, rows, size, time span and parse errors, each host's own address and default gateway, and each host's configured time zone;
3. methodology;
4. key findings, each with time, host, source, account, process, command line, the reasons it was flagged, ATT&CK, the rule, and its original plaso fields;
5. attack path: first access, pivot chains and every source → target path, and the activity by phase, one table per phase;
6. timeline of significant events, grouped by day;
7. hosts and 8. accounts;
9. indicators of compromise: addresses, URLs, accounts, persistence, tools and command lines;
10. ATT&CK mapping, 11. recommendations, 12. limitations and processing notes;
13. appendices: the rules that fired, and an index from every cited finding (`#id`) to its evidence item, row and log source.

Pages carry the classification at the top and the case and page number at the bottom. *Open, print or save as PDF* opens it in a new tab with a print button; *Download HTML* keeps it as one file.

## Time zones

**What plaso gives you:** plaso stores every timestamp in UTC. psort writes UTC unless you pass `--output_time_zone`.

- **json_line and `.plaso`:** timestamps are UTC microseconds.
- **Dynamic CSV:** the `datetime` column is ISO 8601 with an explicit offset, so any output zone is converted correctly.
- **l2tcsv:** has separate `date`, `time` and `timezone` columns; date and time are in the zone the `timezone` column names. LateralTrace converts them to UTC: fixed offsets directly, named zones with daylight saving through the ICU library that ships with Windows 10 1903+ and 11. A zone it cannot convert is listed in the file's warnings.
- **Event logs read natively:** each record's creation time is a Windows FILETIME in UTC; it is rounded to the microsecond as plaso does.

**Servers in different zones.** Windows records event times in UTC whatever the computer's time zone is, and plaso keeps them in UTC. So when one server is set to IST, one to PST and one to UTC, their events are compared on one time line and pivot chains across them are in the right order. Each host's configured zone (`TimeZoneKeyName` and offset) is read from its registry rows or from the SYSTEM hive next to its event logs, and listed in *Sources & method* and in the forensic report. It matters for times that applications write in local time, and for what the users of that host saw.

**What LateralTrace does:** it normalises everything to UTC internally. The report opens in UTC. The **Show times in** menu (bottom left) switches the whole report to another zone and converts every view: the story, both graphs, the tables, the calendar, the histograms and the CSV/JSON exports. The zones offered are:

- UTC, your browser's local zone and India (IST);
- the main European, Middle-East, Asian, Australian and American zones;
- any IANA zone you type in.

The choice is remembered in that browser. Daylight-saving changes are handled for each timestamp.

## Command line

```
LateralTrace.exe                       start the graphical interface
LateralTrace.exe gui <input>...        start it with these inputs already listed
LateralTrace.exe analyze [options] <input>...
LateralTrace.exe evtx-xml <file.evtx>  print every record of an event log as XML, one per line
LateralTrace.exe image-info <image>    show the container, partitions and volumes of an image
LateralTrace.exe image-verify <image>  read the whole image and compare it with its stored hashes
LateralTrace.exe artifacts <input> [--save <empty folder>]
                                       print every record read from the artifacts of an image or
                                       a collected folder; --save also copies the files out

  <input> is a disk image (its first file), a collected folder, a plaso timeline (.plaso,
  dynamic CSV, l2tcsv, json_line), a folder of .evtx event logs (one host), a single .evtx
  file, or a folder to search recursively.

  -o, --output <file.html>     report path (default: LateralTrace_report.html)
      --case <name>            case name shown in the report
      --host <file>=<HOST>     force the host name of one input file
      --json <file.json>       also write the analysis data as JSON
      --max-per-rule <n>       keep at most n low/info findings per rule (default 20000;
                               medium+ and findings referenced by others are always kept)
      --chain-window <hours>   a pivot-chain hop must follow the previous hop within this
                               many hours (default 24; 0 = no limit)
      --threads <n>            parser worker threads (default: CPU count)
  -q, --quiet                  no progress output
  -h, --help                   this help
  -V, --version                version
```

## What it detects

Every finding is mapped to MITRE ATT&CK. The rule catalogue in the report (*Sources & method*) documents the logic and references of each rule.

| Route | Evidence |
|---|---|
| **RDP (inbound)** | 4624 type 10/12/7 (and NLA type 3), 4625, 4778/4779, LSM 21/22/23/24/25/39/40, RCM 1149, RdpCoreTS 131/140, Restricted Admin logons; virtual input devices of each session, rdpclip and tstheme execution, User Access Logging |
| **RDP (outbound)** | RDPClient/ClientActiveXCore 1024/1102/1029, 4648 `TERMSRV/`, Terminal Server Client MRU and `UsernameHint`, `Default.rdp`, bitmap cache, mstsc execution (prefetch, UserAssist, BAM, SRUM, Amcache), Jump Lists, LNK and `.rdp` files; *confirmed by n sources* when independent artifacts name the same server |
| **SSH** | Windows OpenSSH (event 4), Linux auth.log/secure/journal (Accepted/Failed/Invalid/PAM), plaso `syslog:ssh:*`, utmp/wtmp/btmp, ssh/scp/sftp/plink/PuTTY/WinSCP client traces, known_hosts, authorized_keys |
| **SMB / shares** | 5140/5145 (admin shares, executable writes to `ADMIN$`/`C$`, named pipes svcctl, atsvc, winreg, samr/lsarpc and the pipes of common remote-execution tools), SMBClient/SMBServer, `net use`, MountPoints2 / Map Network Drive MRU |
| **PsExec & clones** | 7045/4697 PSEXESVC and Impacket-style random services, `%COMSPEC%` services, PsExec pipes, prefetch, Sysinternals `EulaAccepted` |
| **WMI** | WmiPrvSE children, `wmic /node:`, WMI-Activity 5858/5860/5861 (permanent event consumers) |
| **WinRM / PowerShell remoting** | WSMan 6/91/169, wsmprovhost children, `Enter-PSSession`/`Invoke-Command`, 4103/4104 and classic 400/800 with offensive content |
| **Scheduled tasks, DCOM, remote registry** | 4698–4702, TaskScheduler 106/140/141/200/201 (short-lived tasks are correlated), `schtasks /s`, MMC20/ShellWindows/Excel DCOM, `reg /s`, winreg pipe |
| **Credentials** | 4768/4769/4771/4776/4648/4672, Kerberoasting bursts (RC4), AS-REP roasting, pass-the-hash patterns (NTLM KeyLength 0, logon type 9), NTLMv1, brute force and spraying with "success after brute force", lockouts, LSASS access (Sysmon 10), credential-dumping tools, DCSync (4662), SAM/NTDS access |
| **Accounts** | 4720/4722/4724/4738, group additions 4728/4732/4756 (privileged groups raise severity) |
| **Remote-access tools** | AnyDesk, TeamViewer (connection logs), ScreenConnect, Splashtop, RustDesk, Atera, NetSupport, LogMeIn, VNC and more (about 120 tools in the knowledge base) |
| **VPN / tunnels** | RasClient/RemoteAccess, AnyConnect, OpenVPN, WireGuard; ngrok, cloudflared, chisel, frp, plink -R, netsh portproxy |
| **Tool transfer & exfiltration** | executables written over SMB, certutil/bitsadmin/curl downloads, rclone/MEGAsync, scp to external hosts |
| **Defence evasion** | 1102/104 log clearing, missing logs, gaps in record numbers, logs that start anew, deleted logs, prefetch and `.rdp` files (change journal), hidden tasks and accounts, `wevtutil cl`, `Clear-EventLog`, firewall/RDP/WDigest/LocalAccountTokenFilterPolicy changes, Defender exclusions |
| **Sysmon** | 1, 3, 8, 10, 11, 12–14, 17/18 |

### How the findings are correlated

- **Logon sessions** are joined on (host, Logon ID):
  - 4624 logons, 4672 admin rights and 4634/4647 logoffs;
  - the processes and share accesses inside the session.

  A process started inside a remote session is reported as remote execution.
- **IP → host** attribution comes from events that carry both an IP and a workstation name, and from each host's own interface configuration in its registry (`Tcpip\Parameters\Interfaces`), so events from a host's own address are recognised as local. An address used by several machines over time (DHCP) is resolved per event, only when the names seen within 12 hours agree. A host's default gateway is labelled as such, because sources behind it may be hidden by NAT.
- **Duplicate records:** newer plaso versions write each event-log record twice (Creation Time and Content Modification Time). Each record is counted once.
- **WinRM** shells (event 91) are attributed to the client address and account Windows records in the resource URI; a shell from `::1` is local.
- **Accounts** are normalised to `DOMAIN\user`. A bare user name is matched to the account only when one domain-qualified match exists.
- **Execution source:** a service, task or WMI execution that has no source is linked to the network logon that preceded it within 120 s. These links are marked *inferred*.
- **Brute force** is at least 10 failures with no gap longer than 5 minutes. **Spraying** is at least 5 accounts. Both are checked for a success, for one of the guessed accounts, within the next 60 minutes. Bursts from a gateway or from an address seen with three or more workstation names are marked *shared address* and graded one level lower.
- **Kerberoasting** is at least 3 RC4 service tickets for different services within 60 minutes.
- **Pivot chains** only follow hops forward in time, from where the attacker arrived to where they went next. Each hop must come within the chain window (24 h by default).
- **First access** is chosen in this order, and the report states which rule was used:
  1. the earliest successful inbound access from a public IP;
  2. otherwise, the first step of the longest chain;
  3. otherwise, the earliest medium-or-higher inbound access.
- **Implausible timestamps** (before 1995, or more than a year after the analysis) are reported and left out of time ranges.

Very noisy low and info rules are capped deterministically, keeping the earliest. Every medium-or-higher finding is always embedded, and so is every finding that a session, chain or other finding references. The caps are listed in the report.

## Performance

**Disk images:** a 200 GB Windows 11 volume in an 85 GB E01 set of 44 segments takes about **18 s** to a finished report from an internal drive (3,200 artifact files, 415,000 records), and 11 s when Windows still has the files in its cache; a 97 GB volume in a 40 GB set takes 10 s and 5 s. Only the parts of the image that hold the file table and the artifacts are read, so the time hardly depends on the size of the disk. On slow external drives, reading is the limit.

On a 12-core machine, the five-host scenario scaled with `--noise 400000` takes **2.4 s**. That is 2,000,114 rows (780 MB) across dynamic CSV, l2tcsv, json_line and `.plaso`. It gives the same 119 findings as the small scenario. Files are streamed through a keyword pre-filter and a worker pool, so memory stays low however large the input.

Event logs are read the same way, chunk by chunk across all cores: a server's `winevt\Logs` folder of about 600 MB (900,000 records) takes **under 8 s**.

Large cases: three servers with about ten million rows and 1.2 million findings take under a minute from start to report. The report packs its data compressed (raw event fields are unpacked only when you open a finding), so it stays small enough for a browser to open.

## Building from source

LateralTrace builds with the Rust GNU toolchain, so Visual Studio is not needed.

1. Install Rust: run the installer from <https://rustup.rs> with
   ```powershell
   rustup-init.exe -y --default-toolchain stable-x86_64-pc-windows-gnu --profile minimal
   ```
2. Build:
   ```powershell
   .\build.ps1          # writes release\LateralTrace.exe
   .\build.ps1 -Test    # also runs the unit tests and the end-to-end scenario (needs Python 3)
   ```

After building, the script checks that the exe imports only DLLs that ship with every Windows 10/11 installation. `build.rs` embeds the icon, version information and manifest without an external resource compiler. The report is a self-contained web app in `assets/report/`, compiled into the exe.

## Tests

- **`cargo test`** covers time parsing, IP and host normalisation, the plaso evtx message, strings and XML parsers, the Sysmon schema alignment, the EVTX value formats and damaged chunks, the hive reader, and status-code normalisation.
- **`testdata/gen_testdata.py`** writes a synthetic five-host intrusion in all four input formats, and the Windows hosts again as `.evtx` event logs (written by `testdata/evtx_writer.py` in the layout Windows uses), with a SYSTEM hive for FS01. It includes:
  - an SSH brute force;
  - RDP password spraying;
  - LSASS dumping, PsExec, Kerberoasting, WinRM and DCSync;
  - a new domain admin and an encoded-PowerShell scheduled task;
  - log clearing, TeamViewer, rclone and a chisel tunnel.

  Benign noise is mixed in, including machine-account logons that must be ignored.
- **`testdata/verify_report.py`** runs the analyser and makes 98 checks:
  - every detection and edge;
  - first access and the `203.0.113.45 → WS01 → FS01 → DC01` pivot chain;
  - host and account summaries, story references and evidence;
  - real-world plaso variants: duplicate evtx records, WinRM client attribution, a host's own address and gateway from its registry, SMB share reconnect noise;
  - run-to-run determinism;
  - that the HTML has no external resources, includes the forensic report export, and that its packed data unpacks to exactly the analysis;
  - time zones: each host's configured zone from CSV, `.plaso` and the SYSTEM hive, and l2tcsv exports in Asia/Kolkata and America/Los_Angeles giving the same findings at the same UTC times as the UTC export;
  - RDP client server names as Windows logs them: an address with a trailing dot and mistyped addresses reach the right target;
  - native event logs: every record reads exactly as Windows' event log API renders it (on Windows), every event-log finding, edge and the pivot chain of the plaso run are found again from the `.evtx` folders, evidence cites log and record, and damaged logs are handled: a record recovered from a cleared log, a corrupted record, a truncated copy, empty and non-EVTX files;
  - disk images: the same findings from every container format, RDP and PsExec activity that the event logs no longer show, a deleted `.rdp` file, tampered logs, and images that are incomplete, damaged, encrypted or hold another file system.
- **`testdata/gen_image.py`** writes the image scenario: an NTFS volume with registry hives, event logs, prefetch, a jump list, an RDP cache and a change journal, as raw, split raw, GPT, E01, Ex01, VHD, VHDX, VMDK, VDI and QCOW2, plus damaged variants.

Every push and pull request is built and tested by GitHub Actions ([`.github/workflows/build.yml`](.github/workflows/build.yml)); pushing a `v*` tag publishes the release with the exe and its SHA-256 ([`release.yml`](.github/workflows/release.yml)).

### Antivirus note

The detection rules contain the command-line strings of attack tools, so a signature engine can mistake the analyzer for the tool it detects. Every release build is scanned with Microsoft Defender before it is published. If your antivirus flags a build, please report it as a false positive and open an issue.

## Limitations

- Disk images: see [what is not read natively](#disk-images-and-collected-folders). Free space is not carved: a deleted artifact is found only while its entry in the file table, the change journal or a shadow copy still exists.
- A timeline only contains what was logged, retained and parsed. When there is no finding, that does not prove there was no activity.
- In dynamic and l2tcsv output, event messages come from plaso's formatter. The `Strings: [...]` list is parsed by position, using the documented EventData order for each event ID. When `xml_string` is available (json_line, `.plaso` or additional fields), names are read from the XML instead.
- Artefacts without a host field (registry, prefetch, file system) are attributed to the host of their timeline file.
- Very large inputs, such as a domain controller's multi-gigabyte Security log, can give more than a million findings (most of them the DC authenticating the rest of the domain). They need several GB of memory, and the report takes a few seconds to unpack when it opens.
- Event logs read natively: only the `.evtx` format (Windows Vista and later); legacy `.evt` logs need plaso. A string value ends at its first NUL character, as Windows shows it. Records Windows itself no longer lists (in chunks the header does not count yet, or in unused space) are still read, so counts can be higher than in Event Viewer.

## Project layout

| Path | Purpose |
|---|---|
| `src/main.rs` | command line and the shared analysis pipeline |
| `src/gui.rs` | Win32 GUI (windows-sys, no framework; GDI and GDI+ drawing) |
| `src/tz.rs` | time zone conversion for l2tcsv local times (fixed offsets and ICU) |
| `src/input.rs` | format detection, streaming readers, worker pool |
| `src/disk/` | disk images: E01/Ex01, raw, VHD(X), VMDK, VDI, QCOW2; partitions; NTFS; volume shadow copies |
| `src/art/` | artifact readers: registry, prefetch, LNK and jump lists, SRUM and User Access Logging (ESE), `.rdp`, RDP cache, change journal, tool logs; `hunt.rs` finds them in an image or folder |
| `src/rules_art.rs`, `src/cor_art.rs` | rules for these artifacts; correlation across them and tests for missing or edited event logs |
| `src/imgcmd.rs` | the `image-info`, `image-verify` and `artifacts` commands |
| `src/sqlite.rs` | read-only SQLite B-tree reader for `.plaso` |
| `src/evtx.rs` | plaso evtx message, strings and XML parsing; EventData templates |
| `src/evtxfile.rs` | native EVTX reader: chunks, Binary XML templates, recovery of records in unused space |
| `src/regf.rs` | registry hive reader with transaction-log replay |
| `src/rules.rs` | detection rules |
| `src/kb.rs` | knowledge base: tools, pipes, status codes, ATT&CK, rule catalogue |
| `src/correlate.rs` | sessions, brute force, Kerberoasting, inference, graph, chains, summaries |
| `src/story.rs` | deterministic narrative |
| `src/report.rs` | report data serialisation |
| `assets/report/` | the offline report app (HTML, CSS, JavaScript; no external libraries) |
| `build.rs` | embeds the icon, version information and manifest |
| `tools/make_icon.py` | renders `assets/logo.svg` into `assets/LateralTrace.ico` |
| `testdata/` | synthetic scenario generators (plaso formats, `.evtx`, disk images), EVTX, hive, NTFS and image writers, end-to-end verification |
| `.github/workflows/` | CI build and test, and the tag-driven release |

## Credits

LateralTrace is written from scratch. The report's interface, graphs and animations use no third-party code. The exe is built from these Rust crates:

| Crate | Used for | License |
|---|---|---|
| [csv](https://github.com/BurntSushi/rust-csv) | reading psort CSV output | MIT or Unlicense |
| [serde_json](https://github.com/serde-rs/json) | reading json_line timelines and plaso event data | MIT or Apache-2.0 |
| [memchr](https://github.com/BurntSushi/memchr) | fast byte searching while streaming | MIT or Unlicense |
| [aho-corasick](https://github.com/BurntSushi/aho-corasick) | keyword pre-filter for timeline rows | MIT or Unlicense |
| [regex](https://github.com/rust-lang/regex) | rule patterns | MIT or Apache-2.0 |
| [miniz_oxide](https://github.com/Frommi/miniz_oxide) | zlib-compressed data in `.plaso` files and disk images | MIT, Zlib or Apache-2.0 |
| [windows-sys](https://github.com/microsoft/windows-rs) | Win32 API bindings for the GUI | MIT or Apache-2.0 |

[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) lists every crate compiled into the exe, including the ones these crates depend on, and the statically linked MinGW-w64 runtime.

## License

[MIT](LICENSE)
