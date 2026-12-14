# Third-party notices

`LateralTrace.exe` contains code from the open-source components below. Each one is used under the license listed for it; where a crate offers a choice of licenses, LateralTrace uses it under the MIT license. The full license texts are in each project's repository.

## Rust crates

| Crate | Version | License | Repository |
|---|---|---|---|
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | https://github.com/oyvindln/adler2 |
| aho-corasick | 1.1.5 | Unlicense OR MIT | https://github.com/BurntSushi/aho-corasick |
| csv | 1.4.0 | Unlicense OR MIT | https://github.com/BurntSushi/rust-csv |
| csv-core | 0.1.13 | Unlicense OR MIT | https://github.com/BurntSushi/rust-csv |
| equivalent | 1.0.3 | Apache-2.0 OR MIT | https://github.com/indexmap-rs/equivalent |
| foldhash | 0.2.0 | Zlib | https://github.com/orlp/foldhash |
| hashbrown | 0.17.2 | MIT OR Apache-2.0 | https://github.com/rust-lang/hashbrown |
| indexmap | 2.15.0 | Apache-2.0 OR MIT | https://github.com/indexmap-rs/indexmap |
| itoa | 1.0.19 | MIT OR Apache-2.0 | https://github.com/dtolnay/itoa |
| memchr | 2.8.4 | Unlicense OR MIT | https://github.com/BurntSushi/memchr |
| miniz_oxide | 0.8.9 | MIT OR Zlib OR Apache-2.0 | https://github.com/Frommi/miniz_oxide |
| regex | 1.13.2 | MIT OR Apache-2.0 | https://github.com/rust-lang/regex |
| regex-automata | 0.4.19 | MIT OR Apache-2.0 | https://github.com/rust-lang/regex |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | https://github.com/rust-lang/regex |
| ryu | 1.0.23 | Apache-2.0 OR BSL-1.0 | https://github.com/dtolnay/ryu |
| serde_core | 1.0.230 | MIT OR Apache-2.0 | https://github.com/serde-rs/serde |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | https://github.com/serde-rs/json |
| windows-sys | 0.59.0 | MIT OR Apache-2.0 | https://github.com/microsoft/windows-rs |
| windows-targets | 0.52.6 | MIT OR Apache-2.0 | https://github.com/microsoft/windows-rs |
| windows_x86_64_gnu | 0.52.6 | MIT OR Apache-2.0 | https://github.com/microsoft/windows-rs |
| zmij | 1.0.23 | MIT | https://github.com/dtolnay/zmij |

`foldhash` is used under the Zlib license and `ryu` under Apache-2.0 / BSL-1.0, the licenses those crates offer.

## Toolchain runtime

| Component | License |
|---|---|
| Rust standard library | MIT OR Apache-2.0 (https://github.com/rust-lang/rust) |
| MinGW-w64 runtime and winpthreads, linked statically | MinGW-w64 runtime licensing, mostly public domain and MIT/ZPL-style (https://www.mingw-w64.org) |
| libgcc, linked statically | GPL-3.0 with the GCC Runtime Library Exception, which allows distributing the compiled program under any license (https://gcc.gnu.org) |

No third-party code is used in the HTML report: its interface, charts, graphs and animations are part of LateralTrace.
