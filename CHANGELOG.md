# Changelog

## 2.4.0

### Disk images
- **New input: disk images.** Give LateralTrace the first file of an E01 or Ex01 set, a raw/dd image (also split into `.001`, `.002` …), or a VHD, VHDX, VMDK, VDI or QCOW2 disk, and it hunts for traces of remote access in it. The window has a **Disk image** button; images can also be dropped on it. Nothing is mounted or extracted, no administrator rights are needed, and the image is only read.
- **Built-in readers** for these containers, MBR and GPT partitions, NTFS (compressed, sparse and system-compressed files, fragmented file tables) and volume shadow copies. A 200 GB volume in an 85 GB E01 set takes about 20 seconds, because only the file table and the artifacts are read.
- **Damaged and incomplete images** are read as far as possible: missing segments, images that were cut off, chunks that fail their checksum, a broken boot sector or file table start. What is missing is named in the log, at the top of the report's limitations and in *Sources & method*, so an incomplete copy is not mistaken for a clean computer. BitLocker volumes and other file systems are named, with what to do about them.
- **Collected folders** (KAPE, Velociraptor, CyLR or a plain copy of the system drive) and single artifact files are read the same way.
- **New commands:** `image-info`, `image-verify` (reads the whole image and compares its stored hashes) and `artifacts` (prints every record read; `--save` copies the artifact files out of the image).

### Remote access without event logs
- **Outgoing RDP:** Terminal Server Client registry keys (Default, Servers, LocalDevices), jump lists, `.rdp` files (also deleted ones), the RDP bitmap cache, and mstsc or msrdc execution from prefetch, UserAssist, BAM, SRUM, Amcache, ShimCache and the Windows 11 compatibility assistant. When independent artifacts name the same server, one finding says so: *Outgoing RDP to X confirmed by n independent sources*.
- **Incoming RDP:** the virtual keyboard and mouse Windows creates for every RDP session, execution of rdpclip.exe and tstheme.exe, User Access Logging on servers, RDP port, NLA and shadowing settings, and firewall rules.
- **PsExec, tools and other clients:** PSEXESVC traces and PsExec key files that name the source computer, about 120 tools by name anywhere on the disk, TeamViewer, AnyDesk, RustDesk and UltraViewer logs, saved connections of PuTTY, WinSCP, mRemoteNG, MobaXterm, FileZilla, RDCMan and VNC viewers, OpenSSH files, PowerShell history and transcripts, shellbags, LNK files, scheduled tasks (also ones hidden from the Task Scheduler), hidden accounts and Defender's support log.
- **Deleted evidence:** the NTFS change journal gives the exact time a `.rdp`, prefetch or event-log file was created or deleted; deleted files are read again when they are provably intact.
- **Tampered event logs:** a log that is missing, that starts anew after Windows was installed, or that has gaps in its record numbers is a finding. So is an RDP session that other artifacts prove but the event logs, although they cover that time, do not contain.

### Report
- *Sources & method* lists every kind of artifact searched for, with files, records, time span and what could not be read, and the facts of each image (acquisition data, hashes, partitions, Windows version, shadow copies). The Excel workbook has the same as sheets.
- **Peak of activity:** when most critical and high findings fall into a short period of a long time span, the summary says so and the date filter offers that period.
- Findings show which artifact they come from, and tables tell apart a time of use from the last-written time of a file or registry key.

### Fixes
- The report location is tested before the analysis starts, and a file that is part of the evidence is refused as the report file.
- JSON files that are not plaso output are no longer taken for a timeline.
- In the window, long texts no longer overlap in small windows.

### Tests
- `verify_report.py` makes 98 checks. A synthetic Windows volume (`gen_image.py`) is written in every supported format: each must give the same findings, sessions and tools must be found although the event logs were cleared or edited, and damaged, incomplete, encrypted and foreign images must be reported as such.

## 2.3.1

### Fixes
- **RDP targets logged with a trailing dot** (the RDP client writes some server names as fully qualified names, e.g. `10.1.2.3.`) were cut at the first dot and shown as a host named `10` in the propagation map, the attack flow and the tables. They are now read as the IP address (`10.1.2.3`) and join that address's other connections.
- **Mistyped server names** such as `10.1.2.300` or `10.1..5` were also cut to `10`, so different targets were merged into one host. A dotted all-number value that is not a valid address is now kept whole as it was entered, and its finding says that the name is not a valid IP address.

### Tests
- `verify_report.py` makes 84 checks: RDP client events with a trailing-dot address, a trailing-dot host name and two mistyped addresses must each reach the right target, with no host named `10`.

## 2.3.0

### Large cases open in the browser
- **Packed report data.** The report stores its findings and raw event fields compressed (deflate, base64) in blocks that the browser unpacks when the report opens, with a progress bar. Raw event fields are decoded only when a finding is opened or searched. A multi-server case with more than a million findings now gives a report that is many times smaller and opens in any modern browser, where before it could be hundreds of MB and stay blank. Nothing is left out: every finding, every evidence field and every view is still in the one offline HTML file.
- **Faster correlation of large cases:** brute-force and spraying bursts look up the following successful logons through an index instead of a scan. On a three-server case of about ten million rows this took correlation from about 8 minutes to 16 seconds, with identical output.

### Servers in different time zones
- **l2tcsv in local time** is converted to UTC: psort writes l2tcsv date and time in the zone of its `timezone` column (`--output_time_zone`). Fixed offsets are converted directly, named zones (with daylight saving) through the ICU library that Windows 10 1903+ and 11 ship. Before, those times were read as UTC. A zone that cannot be converted is reported in the file's warnings.
- **Each host's own time zone** (TimeZoneKeyName and offset) is read from its registry rows (plaso) or from the SYSTEM hive next to its event logs, and shown in *Sources & method* and in the forensic report's scope section. Windows records event times in UTC whatever this setting is, so events from an IST, a PST and a UTC server are compared on one time line.
- Checked with an l2tcsv rewritten in Asia/Kolkata and in America/Los_Angeles: the same findings at the same UTC times as the UTC export.

### Forensic report export
- **Advanced settings:** export the report for chosen hosts, accounts, a time range and a minimum severity only. The panel shows how many findings are in scope, and the scope is stated on the cover and in the executive summary.
- **Excel workbook:** every finding in scope with its evidence and raw event fields, the paths, chains, hosts, accounts, addresses, ATT&CK techniques, evidence items and rules, one sheet each (.xlsx, written by the report itself).
- **Figures:** the propagation map (hosts in the order they were reached, line colour by access method, the first access outlined; large cases draw the most significant hosts and group the rest), activity over time by severity, and findings by severity.
- **Tables instead of long text:** the narrative is now an *Incident at a glance* table (initial access, access from the internet, password guessing, lateral movement, pivot chains, accounts, remote execution and so on, each with its evidence) and an *Activity by phase* section with one table per phase.
- **Appendices no longer run off the page:** long values wrap, wide tables fit the A4 width, and dates and times stack in narrow columns.

### Window
- **New look:** a dark window in three cards (Evidence, Case & run, Activity), anti-aliased and drawn by LateralTrace itself with Windows' own GDI and GDI+, so it still needs no runtime. The evidence list shows each input's type (PLASO, CSV, JSONL, EVTX, FOLDER), its host for event-log folders, and its size; a status pill and a progress bar show the run.
- **Add folder** and **Event logs** use the same Explorer-style picker as *Add files* (address bar, navigation pane, several folders at once) instead of the folder tree.
- `LateralTrace.exe gui <input>...` starts the window with those inputs already listed.
- Enter starts the analysis; Delete removes the selected inputs; clicking the empty list opens *Add files*.

### Fixes
- **Records with the same record number after a log was cleared** are no longer merged: a cleared log restarts its record numbers, so a record recovered from unused space can carry the number of a different, later event. Duplicate detection now also compares the record's own creation time.
- Report text describes the evidence that was actually analysed: the incident report, *Sources & method*, the narrative and the forensic report export now speak of Windows event logs, event-log records and record numbers for native input (before, some sentences said "plaso timeline files" and "rows" for every input). Evidence panels show "Parser" and "Original event fields" for native records.
- The duplicate-record note explains both causes: plaso writing a record once per timestamp type, and a recovered record repeating a live one.
- The exe's file description and the package description mention Windows event logs.

## 2.2.0

### Event logs without plaso
- **New input: Windows event logs (`.evtx`).** Give LateralTrace a host's `winevt\Logs` folder (from a triage collection) or single `.evtx` files and it reads them itself, without a plaso run first. The GUI has an **Add event logs…** button; a folder picked there or dropped on the window is searched for folders that hold event logs, one host each.
- **Built-in EVTX reader**, no new dependency: it reads every chunk of every log (also logs that were not closed cleanly), renders each record's Binary XML as Windows does, and feeds the records to the same rules as plaso input. It reads exactly what Windows' own event log API renders, checked on more than a million records of real logs; on the same host the event-log findings, edges and chains are the same as from a plaso timeline.
- **Recovered records:** records left in unused space by a cleared or overwritten log are recovered when they still decode to a complete event with a matching record number, and are marked *recovered* in their evidence.
- **Damaged logs** cost only the damaged records: a truncated copy is read up to its last complete record, and empty or non-EVTX files are skipped, each with a warning.
- **The host's own address:** a SYSTEM hive next to the logs (`…\System32\config\SYSTEM`) gives the computer name, the host's addresses and its gateway. Without it, the report says the host's own IP address is unknown.
- **Evidence** is cited as log and EventRecordID (`Security.evtx record 48211`) in the evidence panel, the CSV/JSON exports and the forensic report. *Sources & method* lists every log with its records, recovered and damaged records and time span.
- `LateralTrace.exe evtx-xml <file.evtx>` prints every record of a log as XML, one per line.

### Analysis
- **NTLM and Kerberos status codes** are compared by value, so plaso's zero-padded `0x00000000` counts as success. Before, successful NTLM validations (4776) written that way were reported as failures, and padded Kerberos codes got no description.

### Tests
- The synthetic scenario is also written as `.evtx` event logs and a SYSTEM hive (`testdata/evtx_writer.py`). `verify_report.py` now makes 76 checks: the native run must find every event-log finding, edge and the pivot chain of the plaso run; on Windows, every record must read exactly as Windows' event log API renders it; and damaged, truncated, cleared and non-EVTX logs must be handled.

## 2.1.0

### Forensic report export
- **New:** *Forensic report* builds a print-ready A4 document (HTML, or PDF through the browser's print dialog). It has a cover, document control and contents, then an executive summary, scope and evidence items, methodology, key findings with their evidence, the attack path, a timeline of significant events, hosts, accounts, indicators of compromise, ATT&CK mapping, recommendations, limitations, the rules that fired and an evidence index. You can set the title, case, analyst, organisation, classification, sections, timeline detail and scope (all findings or the current filters).

### Analysis
- **Duplicate event-log records:** newer plaso versions write every evtx record twice (Creation Time and Content Modification Time). Each record is now counted once; before, every count was doubled.
- **A host's own address and gateway:** the interface configuration in the SYSTEM hive (`Tcpip\Parameters\Interfaces`) maps a host's static or DHCP address to the host and labels its default gateway. Events from a host's own address are no longer drawn as coming from an unknown machine.
- **DHCP addresses** seen with several names over time are resolved per event, when the names seen within 12 hours agree.
- **WinRM 91:** the client address and account in the resource URI (`… (DOMAIN\user clientIP: a.b.c.d)`) now give the hop its source and account; a shell from `::1` is reported as local.
- **Brute force:** a success after a burst must be for one of the accounts that were tried (or any account when spraying). Bursts from a gateway or a shared address are graded one level lower.
- **SMB client:** share paths are read from both `\\server\share` and `\server\share` renderings; connectivity events (30804–30808) are named precisely, aggregated per share and day, and kept out of the movement graph. On busy file-server clients this removes most of the finding volume without losing any count.
- Detail texts that contain times now say they are UTC.

### Report
- **Video recording** shows what it is doing: *Preparing the video encoder* with a timer, then the elapsed time, hop, time left and size while recording, then *Finishing the video file*, and finally the file name and size.
- **Calendar:** month and year pickers (years show their number of findings) and year-step buttons, so you no longer click month by month across years.
- Long attack windows are written as days, months or years instead of thousands of hours.

### Build
- GitHub Actions: every push and pull request is built and tested on Windows; pushing a `v*` tag publishes the release with `LateralTrace.exe` and `SHA256SUMS.txt`.

## 2.0.0

### Report
- **Redesigned report**: light theme, a new app shell, and an incident-report front page with a headline, key numbers, an executive summary, attack-path cards, key findings, hosts, accounts and recommendations.
- **Scroll-driven story**: chapter banners group the intrusion into phases. As you scroll, a fixed stage on the left replays every hop with a live clock, and the narrative on the right gives each step's evidence and how to detect it.
- **Attack flow** replaces the force graph. Hosts are lanes in the order they were reached and time runs downwards. Each hop is an arrow with its method, account and event counts, and every host card shows its inbound and outbound counts.
- **Propagation map**: columns run from the entry points to each further hop. A focus mode shows one host's inbound and outbound connections.
- **Playback for both graphs**: playback from 0.5× to 8×, a method filter (solo with Ctrl+click), *Attack path* / *All hops*, failed-only and inferred hops, and **video recording (MP4/WebM)** and PNG export.
- **Global filters**: a calendar date and time range with presets, account and host checklists, severity, and full-text search, all applied across every view. Category counts follow the filters, and *Clear all filters* resets everything.
- **Excel-style columns**: sort, text conditions and value checklists on every column of every table. You can also show or hide columns and export exactly the filtered rows to CSV or JSON.
- **Time zones**: show the whole report in UTC, IST, your local zone or any IANA zone. Daylight saving is handled for each timestamp, and the choice is remembered.
- **Hosts view**: inbound and outbound peers for each host, with links to the focus map and the timeline.

### Analysis
- Accounts are normalised to `DOMAIN\user`. A bare name is matched to its only domain-qualified account.
- New `--chain-window <hours>` option, 24 by default: a pivot-chain hop must follow the previous one within the window.
- Implausible timestamps (before 1995 or far in the future) are reported and left out of time ranges.

### Application
- New logo and icon. The exe now has embedded version information and an application manifest.

## 1.0.0
- First release: plaso dynamic CSV, l2tcsv, json_line and `.plaso` input; RDP, SSH, SMB, PsExec, WMI, WinRM, scheduled task, credential, remote-access tool and tunnel detection; logon-session correlation, pivot chains and a deterministic narrative; a single offline HTML report; GUI and CLI in one exe.
