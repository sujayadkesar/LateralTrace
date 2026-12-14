# Changelog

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
