# Changelog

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
