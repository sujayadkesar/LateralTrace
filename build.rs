//! Embeds the Windows resources (icon, version information and application manifest) into
//! LateralTrace.exe without any external resource compiler: the resource tree is written as a
//! COFF object holding a `.rsrc` section, which the linker merges into the executable.
//! Only used for the x86_64-pc-windows-gnu target the release is built with.

use std::{env, fs, path::PathBuf};

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;
const RT_MANIFEST: u16 = 24;
const LANG_EN_US: u16 = 0x0409;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/LateralTrace.ico");
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let tenv = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if os != "windows" || tenv != "gnu" || arch != "x86_64" {
        return;
    }
    let ico = fs::read("assets/LateralTrace.ico").expect("assets/LateralTrace.ico is missing");
    let version = env::var("CARGO_PKG_VERSION").unwrap();
    let mut res: Vec<(u16, u16, Vec<u8>)> = Vec::new();
    // icon images + group directory
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    let mut group = vec![0, 0, 1, 0];
    group.extend((count as u16).to_le_bytes());
    for i in 0..count {
        let e = &ico[6 + 16 * i..6 + 16 * (i + 1)];
        let size = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
        let off = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        res.push((RT_ICON, (i + 1) as u16, ico[off..off + size].to_vec()));
        group.extend(&e[0..12]);
        group.extend(((i + 1) as u16).to_le_bytes());
    }
    res.push((RT_GROUP_ICON, 1, group));
    res.push((RT_VERSION, 1, version_info(&version)));
    res.push((RT_MANIFEST, 1, manifest(&version).into_bytes()));
    let (data, relocs) = rsrc(&mut res);
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("lateraltrace_resources.o");
    fs::write(&out, coff(&data, &relocs)).unwrap();
    println!("cargo:rustc-link-arg-bins={}", out.display());
}

fn manifest(version: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="LateralTrace" version="{}.0" processorArchitecture="amd64"/>
  <description>LateralTrace</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application><supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/></application>
  </compatibility>
</assembly>
"#,
        version
    )
}

fn pad4(b: &mut Vec<u8>) {
    while b.len() % 4 != 0 {
        b.push(0);
    }
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(std::iter::once(0)).flat_map(|c| c.to_le_bytes()).collect()
}

/// One VS_VERSIONINFO-style node: wLength, wValueLength, wType, szKey, padding, Value, padding, Children.
fn node(key: &str, value: &[u8], value_len: u16, text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0, 0];
    b.extend(value_len.to_le_bytes());
    b.extend((text as u16).to_le_bytes());
    b.extend(utf16z(key));
    pad4(&mut b);
    b.extend(value);
    for c in children {
        pad4(&mut b);
        b.extend(c);
    }
    let len = b.len() as u16;
    b[0..2].copy_from_slice(&len.to_le_bytes());
    b
}

fn version_info(version: &str) -> Vec<u8> {
    let v: Vec<u16> = version.split('.').map(|x| x.parse().unwrap_or(0)).chain([0, 0, 0, 0]).take(4).collect();
    let ms = ((v[0] as u32) << 16) | v[1] as u32;
    let ls = ((v[2] as u32) << 16) | v[3] as u32;
    let mut fixed = Vec::new();
    for x in [0xFEEF04BDu32, 0x0001_0000, ms, ls, ms, ls, 0x3F, 0, 0x0004_0004, 1, 0, 0, 0] {
        fixed.extend(x.to_le_bytes());
    }
    let strings = [
        ("CompanyName", "LateralTrace"),
        ("FileDescription", "LateralTrace - lateral movement analyzer for disk images, plaso timelines and Windows event logs"),
        ("FileVersion", version),
        ("InternalName", "LateralTrace"),
        ("LegalCopyright", "MIT License"),
        ("OriginalFilename", "LateralTrace.exe"),
        ("ProductName", "LateralTrace"),
        ("ProductVersion", version),
        ("Comments", "https://github.com/sujayadkesar/LateralTrace"),
    ];
    let kids: Vec<Vec<u8>> = strings.iter().map(|(k, s)| node(k, &utf16z(s), (s.encode_utf16().count() + 1) as u16, true, &[])).collect();
    let table = node("040904B0", &[], 0, true, &kids);
    let sfi = node("StringFileInfo", &[], 0, true, &[table]);
    let mut tr = Vec::new();
    tr.extend(LANG_EN_US.to_le_bytes());
    tr.extend(1200u16.to_le_bytes());
    let var = node("Translation", &tr, 4, false, &[]);
    let vfi = node("VarFileInfo", &[], 0, true, &[var]);
    node("VS_VERSION_INFO", &fixed, fixed.len() as u16, false, &[sfi, vfi])
}

/// Resource section contents: Type -> Name -> Language directories, data entries, then data.
/// Returns the bytes and the offsets of the data-entry RVA fields that need relocation.
fn rsrc(res: &mut Vec<(u16, u16, Vec<u8>)>) -> (Vec<u8>, Vec<u32>) {
    res.sort_by_key(|r| (r.0, r.1));
    let mut types: Vec<u16> = res.iter().map(|r| r.0).collect();
    types.dedup();
    let dir = |n: usize| 16 + 8 * n;
    let root_sz = dir(types.len());
    let mut type_dir_off = Vec::new();
    let mut off = root_sz;
    for t in &types {
        type_dir_off.push(off);
        off += dir(res.iter().filter(|r| r.0 == *t).count());
    }
    let lang_dir_start = off;
    off += res.len() * dir(1);
    let entry_start = off;
    off += res.len() * 16;
    let mut data_off = Vec::new();
    for r in res.iter() {
        off = (off + 7) & !7;
        data_off.push(off);
        off += r.2.len();
    }
    let mut b = vec![0u8; off];
    let w16 = |b: &mut Vec<u8>, at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let w32 = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    // root
    w16(&mut b, 14, types.len() as u16);
    let mut ri = 0usize;
    for (ti, t) in types.iter().enumerate() {
        w32(&mut b, 16 + 8 * ti, *t as u32);
        w32(&mut b, 16 + 8 * ti + 4, 0x8000_0000 | type_dir_off[ti] as u32);
        let names: Vec<usize> = (0..res.len()).filter(|&i| res[i].0 == *t).collect();
        let td = type_dir_off[ti];
        w16(&mut b, td + 14, names.len() as u16);
        for (ni, &i) in names.iter().enumerate() {
            let ld = lang_dir_start + i * dir(1);
            w32(&mut b, td + 16 + 8 * ni, res[i].1 as u32);
            w32(&mut b, td + 16 + 8 * ni + 4, 0x8000_0000 | ld as u32);
            w16(&mut b, ld + 14, 1);
            w32(&mut b, ld + 16, LANG_EN_US as u32);
            w32(&mut b, ld + 20, (entry_start + i * 16) as u32);
            ri += 1;
        }
    }
    debug_assert_eq!(ri, res.len());
    let mut relocs = Vec::new();
    for (i, r) in res.iter().enumerate() {
        let e = entry_start + i * 16;
        w32(&mut b, e, data_off[i] as u32);
        w32(&mut b, e + 4, r.2.len() as u32);
        relocs.push(e as u32);
        b[data_off[i]..data_off[i] + r.2.len()].copy_from_slice(&r.2);
    }
    (b, relocs)
}

/// A minimal AMD64 COFF object with one `.rsrc` section and ADDR32NB relocations against it.
fn coff(data: &[u8], relocs: &[u32]) -> Vec<u8> {
    let raw_at = 20 + 40;
    let rel_at = raw_at + data.len();
    let sym_at = rel_at + 10 * relocs.len();
    let mut o = Vec::new();
    o.extend(0x8664u16.to_le_bytes());
    o.extend(1u16.to_le_bytes());
    o.extend(0u32.to_le_bytes());
    o.extend((sym_at as u32).to_le_bytes());
    o.extend(2u32.to_le_bytes());
    o.extend(0u16.to_le_bytes());
    o.extend(0u16.to_le_bytes());
    o.extend(b".rsrc\0\0\0");
    o.extend(0u32.to_le_bytes());
    o.extend(0u32.to_le_bytes());
    o.extend((data.len() as u32).to_le_bytes());
    o.extend((raw_at as u32).to_le_bytes());
    o.extend((rel_at as u32).to_le_bytes());
    o.extend(0u32.to_le_bytes());
    o.extend((relocs.len() as u16).to_le_bytes());
    o.extend(0u16.to_le_bytes());
    o.extend(0xC030_0040u32.to_le_bytes());
    o.extend(data);
    for r in relocs {
        o.extend(r.to_le_bytes());
        o.extend(0u32.to_le_bytes());
        o.extend(3u16.to_le_bytes()); // IMAGE_REL_AMD64_ADDR32NB
    }
    o.extend(b".rsrc\0\0\0");
    o.extend(0u32.to_le_bytes());
    o.extend(1i16.to_le_bytes());
    o.extend(0u16.to_le_bytes());
    o.push(3); // IMAGE_SYM_CLASS_STATIC
    o.push(1);
    o.extend((data.len() as u32).to_le_bytes());
    o.extend((relocs.len() as u16).to_le_bytes());
    o.extend(0u16.to_le_bytes());
    o.extend(0u32.to_le_bytes());
    o.extend(0u16.to_le_bytes());
    o.extend([0u8; 4]);
    o.extend(4u32.to_le_bytes());
    o
}
