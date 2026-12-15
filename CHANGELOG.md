# Changelog

## Unreleased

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
