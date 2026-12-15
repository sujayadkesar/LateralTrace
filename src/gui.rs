//! Native Win32 front-end (no runtime, no framework, only system DLLs).
//!
//! The window holds a file list (drag & drop or Add files / Add folder), the
//! case name, the report path, Analyze / Cancel / Open report, a progress bar
//! and a log. The analysis runs on a worker thread; the UI polls the shared
//! `Progress` on a timer and receives completion through `WM_APP + 1`.

use crate::input::Progress;
use crate::{run_analysis, RunConfig, RunResult};
use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{ActivateActCtx, CreateActCtxW, ACTCTXW};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::Controls::Dialogs::*;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const ID_LIST: i32 = 101;
const ID_ADDF: i32 = 102;
const ID_ADDD: i32 = 103;
const ID_REM: i32 = 104;
const ID_CLR: i32 = 105;
const ID_CASE: i32 = 106;
const ID_OUT: i32 = 107;
const ID_BROWSE: i32 = 108;
const ID_RUN: i32 = 109;
const ID_CANCEL: i32 = 110;
const ID_OPEN: i32 = 111;
const ID_PROG: i32 = 112;
const ID_STAGE: i32 = 113;
const ID_LOG: i32 = 114;
const ID_ADDE: i32 = 115;
const ID_L1: i32 = 120;
const ID_L2: i32 = 121;
const ID_L3: i32 = 122;

const WM_DONE: u32 = WM_APP + 1;
const TIMER_ID: usize = 1;

// Progress bar messages (commctrl.h) – defined locally to avoid feature coupling.
const PBM_SETRANGE32: u32 = WM_USER + 6;
const PBM_SETPOS: u32 = WM_USER + 2;
const PBS_SMOOTH: u32 = 0x01;
const EM_SETSEL: u32 = 0x00B1;
const EM_REPLACESEL: u32 = 0x00C2;
const EM_SETLIMITTEXT: u32 = 0x00C5;
const SS_ENDELLIPSIS: u32 = 0x4000;

#[derive(Clone, Copy, Default)]
struct Ctl {
    main: isize,
    list: isize,
    addf: isize,
    addd: isize,
    adde: isize,
    rem: isize,
    clr: isize,
    case: isize,
    out: isize,
    browse: isize,
    run: isize,
    cancel: isize,
    open: isize,
    prog: isize,
    stage: isize,
    log: isize,
    l1: isize,
    l2: isize,
    l3: isize,
    dpi: i32,
}

thread_local! {
    static CTL: Cell<Ctl> = Cell::new(Ctl::default());
    static RUNNING: Cell<bool> = Cell::new(false);
    static OUT_USER_SET: Cell<bool> = Cell::new(false);
    static LOG_SEEN: Cell<usize> = Cell::new(0);
    static PROG: RefCell<Option<Arc<Progress>>> = RefCell::new(None);
    static LAST_REPORT: RefCell<Option<PathBuf>> = RefCell::new(None);
    static FONT: Cell<isize> = Cell::new(0);
}

static RESULT: Mutex<Option<Result<RunResult, String>>> = Mutex::new(None);

fn wz(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn h(v: isize) -> HWND {
    v as HWND
}

fn ctl() -> Ctl {
    CTL.with(|c| c.get())
}

fn sc(v: i32) -> i32 {
    let dpi = ctl().dpi.max(96);
    (v * dpi + 48) / 96
}

/// When started by double-click the console subsystem gives us a fresh
/// console that only we use: release it so only the GUI window remains.
pub fn detach_console_if_owned() {
    unsafe {
        let mut ids = [0u32; 4];
        let n = GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32);
        if n == 1 {
            FreeConsole();
        }
    }
}

/// Enables Common Controls v6 (visual styles) through a runtime activation
/// context, so no manifest resource / resource compiler is needed at build time.
unsafe fn enable_visual_styles() {
    let manifest = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency><dependentAssembly>
    <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"
      processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
  </dependentAssembly></dependency>
</assembly>"#;
    let path = std::env::temp_dir().join(format!("LateralTrace_{}.manifest", std::process::id()));
    if std::fs::write(&path, manifest).is_err() {
        return;
    }
    let src = wz(&path.display().to_string());
    let mut act: ACTCTXW = std::mem::zeroed();
    act.cbSize = std::mem::size_of::<ACTCTXW>() as u32;
    act.lpSource = src.as_ptr();
    let hctx = CreateActCtxW(&act);
    if hctx != INVALID_HANDLE_VALUE && !hctx.is_null() {
        let mut cookie: usize = 0;
        ActivateActCtx(hctx, &mut cookie);
    }
    let _ = std::fs::remove_file(&path);
    // comctl32 v6 is now resolved through the activation context.
    #[repr(C)]
    struct Icc {
        size: u32,
        icc: u32,
    }
    let lib = LoadLibraryW(wz("comctl32.dll").as_ptr());
    if !lib.is_null() {
        if let Some(p) = GetProcAddress(lib, b"InitCommonControlsEx\0".as_ptr()) {
            let f: unsafe extern "system" fn(*const Icc) -> i32 = std::mem::transmute(p);
            let icc = Icc { size: 8, icc: 0x0000_0020 | 0x0000_4000 | 0x0000_00ff };
            f(&icc);
        }
    }
}

unsafe fn set_dpi_awareness() {
    let user = GetModuleHandleW(wz("user32.dll").as_ptr());
    if !user.is_null() {
        if let Some(p) = GetProcAddress(user, b"SetProcessDpiAwarenessContext\0".as_ptr()) {
            let f: unsafe extern "system" fn(isize) -> i32 = std::mem::transmute(p);
            // DPI_AWARENESS_CONTEXT_SYSTEM_AWARE
            if f(-2) != 0 {
                return;
            }
        }
        if let Some(p) = GetProcAddress(user, b"SetProcessDPIAware\0".as_ptr()) {
            let f: unsafe extern "system" fn() -> i32 = std::mem::transmute(p);
            f();
        }
    }
}

unsafe fn system_dpi() -> i32 {
    let dc = GetDC(std::ptr::null_mut());
    let d = GetDeviceCaps(dc, LOGPIXELSY as _);
    ReleaseDC(std::ptr::null_mut(), dc);
    if d <= 0 {
        96
    } else {
        d
    }
}

unsafe fn ui_font() -> HFONT {
    let mut ncm: NONCLIENTMETRICSW = std::mem::zeroed();
    ncm.cbSize = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
    if SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, ncm.cbSize, &mut ncm as *mut _ as *mut c_void, 0) != 0 {
        let f = CreateFontIndirectW(&ncm.lfMessageFont);
        if !f.is_null() {
            return f;
        }
    }
    GetStockObject(DEFAULT_GUI_FONT) as HFONT
}

unsafe fn child(parent: HWND, class: &str, text: &str, style: u32, ex: u32, id: i32) -> isize {
    let hw = CreateWindowExW(
        ex,
        wz(class).as_ptr(),
        wz(text).as_ptr(),
        WS_CHILD | WS_VISIBLE | style,
        0,
        0,
        10,
        10,
        parent,
        id as usize as HMENU,
        GetModuleHandleW(std::ptr::null()),
        std::ptr::null(),
    );
    let font = FONT.with(|f| f.get());
    SendMessageW(hw, WM_SETFONT, font as usize, 1);
    hw as isize
}

fn get_text(hw: isize) -> String {
    unsafe {
        let n = GetWindowTextLengthW(h(hw));
        if n <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; n as usize + 1];
        let got = GetWindowTextW(h(hw), buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..got.max(0) as usize])
    }
}

fn set_text(hw: isize, s: &str) {
    unsafe {
        SetWindowTextW(h(hw), wz(s).as_ptr());
    }
}

fn append_log(s: &str) {
    let c = ctl();
    unsafe {
        let len = GetWindowTextLengthW(h(c.log)).max(0) as usize;
        // keep the control bounded
        if len > 900_000 {
            SendMessageW(h(c.log), EM_SETSEL, 0, 200_000);
            SendMessageW(h(c.log), EM_REPLACESEL, 0, wz("").as_ptr() as isize);
        }
        let len = GetWindowTextLengthW(h(c.log)).max(0) as usize;
        SendMessageW(h(c.log), EM_SETSEL, len, len as isize);
        let line = format!("{}\r\n", s.replace('\n', "\r\n"));
        SendMessageW(h(c.log), EM_REPLACESEL, 0, wz(&line).as_ptr() as isize);
    }
}

fn list_items() -> Vec<String> {
    let c = ctl();
    let mut v = Vec::new();
    unsafe {
        let n = SendMessageW(h(c.list), LB_GETCOUNT, 0, 0);
        for i in 0..n.max(0) {
            let l = SendMessageW(h(c.list), LB_GETTEXTLEN, i as usize, 0);
            if l < 0 {
                continue;
            }
            let mut buf = vec![0u16; l as usize + 1];
            let got = SendMessageW(h(c.list), LB_GETTEXT, i as usize, buf.as_mut_ptr() as isize);
            if got > 0 {
                v.push(String::from_utf16_lossy(&buf[..got as usize]));
            }
        }
    }
    v
}

fn add_paths(paths: Vec<String>) {
    let c = ctl();
    let mut existing: std::collections::HashSet<String> = list_items().into_iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut first: Option<String> = None;
    let mut widest = 0usize;
    for p in paths {
        let p = p.trim().to_string();
        if p.is_empty() || !existing.insert(p.to_ascii_lowercase()) {
            continue;
        }
        if first.is_none() {
            first = Some(p.clone());
        }
        widest = widest.max(p.len());
        unsafe {
            SendMessageW(h(c.list), LB_ADDSTRING, 0, wz(&p).as_ptr() as isize);
        }
    }
    unsafe {
        let cur = SendMessageW(h(c.list), LB_GETHORIZONTALEXTENT, 0, 0) as usize;
        let px = (widest * sc(7) as usize).max(cur);
        SendMessageW(h(c.list), LB_SETHORIZONTALEXTENT, px, 0);
    }
    if let Some(f) = first {
        if !OUT_USER_SET.with(|x| x.get()) && get_text(c.out).trim().is_empty() {
            let pb = PathBuf::from(&f);
            let dir = if pb.is_dir() { pb.clone() } else { pb.parent().map(|x| x.to_path_buf()).unwrap_or_default() };
            let case = get_text(c.case);
            let name = if case.trim().is_empty() { "LateralTrace_report.html".to_string() } else { format!("LateralTrace_{}.html", sanitize(&case)) };
            set_text(c.out, &dir.join(name).display().to_string());
            OUT_USER_SET.with(|x| x.set(false));
        }
    }
    update_buttons();
}

fn sanitize(s: &str) -> String {
    s.trim().chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect()
}

fn update_buttons() {
    let c = ctl();
    let running = RUNNING.with(|r| r.get());
    let has = unsafe { SendMessageW(h(c.list), LB_GETCOUNT, 0, 0) } > 0;
    let has_report = LAST_REPORT.with(|r| r.borrow().as_ref().map(|p| p.exists()).unwrap_or(false));
    unsafe {
        EnableWindow(h(c.run), (!running && has) as i32);
        EnableWindow(h(c.cancel), running as i32);
        EnableWindow(h(c.open), (!running && has_report) as i32);
        for x in [c.addf, c.addd, c.adde, c.rem, c.clr, c.case, c.out, c.browse, c.list] {
            EnableWindow(h(x), (!running) as i32);
        }
    }
}

unsafe fn pick_files(owner: HWND) -> Vec<String> {
    let mut buf = vec![0u16; 65536];
    let filter: Vec<u16> = "Plaso timelines and event logs (*.csv;*.jsonl;*.json;*.plaso;*.evtx)\0*.csv;*.jsonl;*.json;*.plaso;*.txt;*.tsv;*.evtx\0Windows event logs (*.evtx)\0*.evtx\0All files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = wz("Select plaso timelines (psort dynamic / l2tcsv / json_line, .plaso) or Windows event logs (.evtx)");
    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    if GetOpenFileNameW(&mut ofn) == 0 {
        return Vec::new();
    }
    // Explorer multi-select: dir \0 file1 \0 file2 \0\0 ; single: full path \0\0
    let mut parts = Vec::new();
    let mut start = 0;
    for i in 0..buf.len() {
        if buf[i] == 0 {
            if i == start {
                break;
            }
            parts.push(String::from_utf16_lossy(&buf[start..i]));
            start = i + 1;
        }
    }
    if parts.len() <= 1 {
        return parts;
    }
    let dir = PathBuf::from(&parts[0]);
    parts[1..].iter().map(|f| dir.join(f).display().to_string()).collect()
}

unsafe fn pick_folder(owner: HWND, title: &str) -> Option<String> {
    let mut name = vec![0u16; 1024];
    let title = wz(title);
    let mut bi: BROWSEINFOW = std::mem::zeroed();
    bi.hwndOwner = owner;
    bi.pszDisplayName = name.as_mut_ptr();
    bi.lpszTitle = title.as_ptr();
    bi.ulFlags = (BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE) as _;
    let pidl = SHBrowseForFolderW(&bi);
    if pidl.is_null() {
        return None;
    }
    let mut path = vec![0u16; 4096];
    let ok = SHGetPathFromIDListW(pidl, path.as_mut_ptr());
    CoTaskMemFree(pidl as *const c_void);
    if ok == 0 {
        return None;
    }
    let n = path.iter().position(|&c| c == 0).unwrap_or(0);
    Some(String::from_utf16_lossy(&path[..n]))
}

unsafe fn pick_output(owner: HWND, current: &str) -> Option<String> {
    let mut buf = vec![0u16; 4096];
    let init: Vec<u16> = if current.is_empty() { "LateralTrace_report.html".encode_utf16().collect() } else { current.encode_utf16().collect() };
    for (i, c) in init.iter().take(4000).enumerate() {
        buf[i] = *c;
    }
    let filter: Vec<u16> = "HTML report (*.html)\0*.html\0\0".encode_utf16().collect();
    let ext = wz("html");
    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrDefExt = ext.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_EXPLORER;
    if GetSaveFileNameW(&mut ofn) == 0 {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
    Some(String::from_utf16_lossy(&buf[..n]))
}

fn layout() {
    let c = ctl();
    unsafe {
        let mut rc: RECT = std::mem::zeroed();
        GetClientRect(h(c.main), &mut rc);
        let w = rc.right - rc.left;
        let hh = rc.bottom - rc.top;
        let m = sc(12);
        let bw = sc(120);
        let bh = sc(28);
        let gap = sc(6);
        let mut y = m;
        let mv = |x: isize, l: i32, t: i32, ww: i32, hh: i32| {
            MoveWindow(h(x), l, t, ww.max(1), hh.max(1), 1);
        };
        mv(c.l1, m, y, w - 2 * m, sc(18));
        y += sc(22);
        let list_h = ((hh as f32 * 0.30) as i32).max(sc(5 * 28 + 4 * 6));
        mv(c.list, m, y, w - 2 * m - bw - gap, list_h);
        let bx = w - m - bw;
        mv(c.addf, bx, y, bw, bh);
        mv(c.addd, bx, y + bh + gap, bw, bh);
        mv(c.adde, bx, y + 2 * (bh + gap), bw, bh);
        mv(c.rem, bx, y + 3 * (bh + gap), bw, bh);
        mv(c.clr, bx, y + 4 * (bh + gap), bw, bh);
        y += list_h + sc(12);
        let lw = sc(90);
        mv(c.l2, m, y + sc(4), lw, sc(18));
        mv(c.case, m + lw, y, w - 2 * m - lw - bw - gap, sc(24));
        y += sc(32);
        mv(c.l3, m, y + sc(4), lw, sc(18));
        mv(c.out, m + lw, y, w - 2 * m - lw - bw - gap, sc(24));
        mv(c.browse, bx, y - sc(2), bw, bh);
        y += sc(38);
        mv(c.run, m, y, sc(150), sc(32));
        mv(c.cancel, m + sc(160), y, sc(110), sc(32));
        mv(c.open, m + sc(280), y, sc(130), sc(32));
        y += sc(42);
        mv(c.prog, m, y, w - 2 * m, sc(18));
        y += sc(24);
        mv(c.stage, m, y, w - 2 * m, sc(18));
        y += sc(24);
        mv(c.log, m, y, w - 2 * m, hh - y - m);
    }
}

unsafe fn create_controls(hwnd: HWND) {
    let dpi = system_dpi();
    let mut c = Ctl { main: hwnd as isize, dpi, ..Default::default() };
    CTL.with(|x| x.set(c));
    FONT.with(|f| f.set(ui_font() as isize));
    c.l1 = child(hwnd, "STATIC", "Plaso timelines (dynamic CSV, l2tcsv, json_line, .plaso) or Windows event log folders (.evtx) - drag && drop here:", 0, 0, ID_L1);
    c.list = child(hwnd, "LISTBOX", "", WS_TABSTOP | WS_VSCROLL | WS_HSCROLL | (LBS_EXTENDEDSEL | LBS_NOINTEGRALHEIGHT | LBS_NOTIFY) as u32, WS_EX_CLIENTEDGE, ID_LIST);
    c.addf = child(hwnd, "BUTTON", "Add files...", WS_TABSTOP | BS_PUSHBUTTON as u32, 0, ID_ADDF);
    c.addd = child(hwnd, "BUTTON", "Add folder...", WS_TABSTOP | BS_PUSHBUTTON as u32, 0, ID_ADDD);
    c.adde = child(hwnd, "BUTTON", "Add event logs...", WS_TABSTOP | BS_PUSHBUTTON as u32, 0, ID_ADDE);
    c.rem = child(hwnd, "BUTTON", "Remove", WS_TABSTOP | BS_PUSHBUTTON as u32, 0, ID_REM);
    c.clr = child(hwnd, "BUTTON", "Clear", WS_TABSTOP | BS_PUSHBUTTON as u32, 0, ID_CLR);
    c.l2 = child(hwnd, "STATIC", "Case name:", 0, 0, ID_L2);
    c.case = child(hwnd, "EDIT", "", WS_TABSTOP | ES_AUTOHSCROLL as u32, WS_EX_CLIENTEDGE, ID_CASE);
    c.l3 = child(hwnd, "STATIC", "Report file:", 0, 0, ID_L3);
    c.out = child(hwnd, "EDIT", "", WS_TABSTOP | ES_AUTOHSCROLL as u32, WS_EX_CLIENTEDGE, ID_OUT);
    c.browse = child(hwnd, "BUTTON", "Browse...", WS_TABSTOP | BS_PUSHBUTTON as u32, 0, ID_BROWSE);
    c.run = child(hwnd, "BUTTON", "Analyze", WS_TABSTOP | BS_DEFPUSHBUTTON as u32, 0, ID_RUN);
    c.cancel = child(hwnd, "BUTTON", "Cancel", WS_TABSTOP | BS_PUSHBUTTON as u32, 0, ID_CANCEL);
    c.open = child(hwnd, "BUTTON", "Open report", WS_TABSTOP | BS_PUSHBUTTON as u32, 0, ID_OPEN);
    c.prog = child(hwnd, "msctls_progress32", "", PBS_SMOOTH, 0, ID_PROG);
    c.stage = child(hwnd, "STATIC", "Ready. Add timelines or event log folders, then press Analyze.", SS_ENDELLIPSIS as u32, 0, ID_STAGE);
    c.log = child(
        hwnd,
        "EDIT",
        "",
        WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
        WS_EX_CLIENTEDGE,
        ID_LOG,
    );
    CTL.with(|x| x.set(c));
    SendMessageW(h(c.prog), PBM_SETRANGE32, 0, 1000);
    SendMessageW(h(c.case), EM_SETLIMITTEXT, 200, 0);
    DragAcceptFiles(hwnd, 1);
    layout();
    append_log(&format!(
        "LateralTrace {} - deterministic remote access & lateral movement analysis of plaso timelines and Windows event logs.",
        crate::VERSION
    ));
    append_log("Everything runs locally; the report is a single offline HTML file.");
    update_buttons();
}

fn start_run() {
    let c = ctl();
    let items = list_items();
    if items.is_empty() {
        return;
    }
    let mut out = get_text(c.out).trim().trim_matches('"').to_string();
    if out.is_empty() {
        let first = PathBuf::from(&items[0]);
        let dir = if first.is_dir() { first } else { first.parent().map(|p| p.to_path_buf()).unwrap_or_default() };
        out = dir.join("LateralTrace_report.html").display().to_string();
        set_text(c.out, &out);
    }
    let mut outp = PathBuf::from(&out);
    if outp.extension().is_none() {
        outp.set_extension("html");
    }
    let cfg = RunConfig {
        inputs: items.iter().map(PathBuf::from).collect(),
        output: outp,
        json_out: None,
        case: get_text(c.case).trim().to_string(),
        host_overrides: Vec::new(),
        max_per_rule: 0,
        chain_window_h: None,
        threads: 0,
        command: format!("GUI: {} input(s)", items.len()),
    };
    let prog = Arc::new(Progress::default());
    PROG.with(|p| *p.borrow_mut() = Some(prog.clone()));
    LOG_SEEN.with(|s| s.set(0));
    RUNNING.with(|r| r.set(true));
    update_buttons();
    append_log("");
    append_log(&format!("=== Analysis started: {} input(s) -> {}", items.len(), cfg.output.display()));
    unsafe {
        SendMessageW(h(c.prog), PBM_SETPOS, 0, 0);
        SetTimer(h(c.main), TIMER_ID, 150, None);
    }
    let main = c.main;
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_analysis(&cfg, &prog)));
        let r = match r {
            Ok(x) => x,
            Err(e) => {
                let msg = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "unknown".into());
                Err(format!("Internal error: {}", msg))
            }
        };
        *RESULT.lock().unwrap() = Some(r);
        unsafe {
            PostMessageW(main as HWND, WM_DONE, 0, 0);
        }
    });
}

fn poll_progress() {
    let c = ctl();
    let prog = PROG.with(|p| p.borrow().clone());
    if let Some(p) = prog {
        let tot = p.bytes_total.load(Ordering::Relaxed).max(1);
        let done = p.bytes_done.load(Ordering::Relaxed);
        let pos = ((done as f64 / tot as f64) * 950.0).min(950.0) as usize;
        let stage = p.stage.lock().unwrap().clone();
        let pos = if stage.starts_with("Correlating") { 965 } else if stage.starts_with("Writing") { 985 } else { pos };
        unsafe {
            SendMessageW(h(c.prog), PBM_SETPOS, pos, 0);
        }
        set_text(
            c.stage,
            &format!(
                "{}   |   {} rows   |   {} candidate findings",
                stage,
                group(p.rows.load(Ordering::Relaxed)),
                group(p.findings.load(Ordering::Relaxed))
            ),
        );
        let lines: Vec<String> = {
            let log = p.log.lock().unwrap();
            let seen = LOG_SEEN.with(|s| s.get());
            let v = log[seen.min(log.len())..].to_vec();
            LOG_SEEN.with(|s| s.set(log.len()));
            v
        };
        for l in lines {
            append_log(&l);
        }
    }
}

fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn finish_run() {
    let c = ctl();
    unsafe {
        KillTimer(h(c.main), TIMER_ID);
    }
    poll_progress();
    RUNNING.with(|r| r.set(false));
    let res = RESULT.lock().unwrap().take();
    match res {
        Some(Ok(r)) => {
            unsafe {
                SendMessageW(h(c.prog), PBM_SETPOS, 1000, 0);
            }
            for s in &r.summary {
                append_log(s);
            }
            append_log(&format!(
                "=== Done in {:.1}s: {} file(s), {} rows, {} findings ({} high/critical), {} edges, {} chains",
                r.seconds,
                r.files,
                group(r.rows),
                r.findings,
                r.high,
                r.edges,
                r.chains
            ));
            append_log(&format!("Report: {}", r.output.display()));
            set_text(c.stage, &format!("Finished - report written to {}", r.output.display()));
            LAST_REPORT.with(|l| *l.borrow_mut() = Some(r.output.clone()));
            update_buttons();
            let msg = format!(
                "Analysis complete.\n\n{} findings ({} high/critical), {} lateral-movement edges, {} pivot chains.\n\nOpen the report now?",
                r.findings, r.high, r.edges, r.chains
            );
            unsafe {
                if MessageBoxW(h(c.main), wz(&msg).as_ptr(), wz("LateralTrace").as_ptr(), MB_YESNO | MB_ICONINFORMATION) == IDYES {
                    open_report();
                }
            }
        }
        Some(Err(e)) => {
            unsafe {
                SendMessageW(h(c.prog), PBM_SETPOS, 0, 0);
            }
            append_log(&format!("=== {}", e));
            set_text(c.stage, &e);
            update_buttons();
            if e != "Cancelled." {
                unsafe {
                    MessageBoxW(h(c.main), wz(&e).as_ptr(), wz("LateralTrace - error").as_ptr(), MB_OK | MB_ICONERROR);
                }
            }
        }
        None => update_buttons(),
    }
}

fn open_report() {
    let c = ctl();
    if let Some(p) = LAST_REPORT.with(|l| l.borrow().clone()) {
        unsafe {
            ShellExecuteW(h(c.main), wz("open").as_ptr(), wz(&p.display().to_string()).as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL);
        }
    }
}

unsafe fn on_command(hwnd: HWND, id: i32, code: u32) {
    let c = ctl();
    match id {
        ID_ADDF => {
            let f = pick_files(hwnd);
            add_paths(f);
        }
        ID_ADDD => {
            if let Some(d) = pick_folder(hwnd, "Select a folder: all timelines and event log folders inside it (recursively) will be analysed") {
                add_paths(vec![d]);
            }
        }
        ID_ADDE => {
            let title = "Select Windows event logs: a winevt\\Logs folder, or a triage collection (each folder holding .evtx files is analysed as one host; a SYSTEM hive next to it gives the host's IP)";
            if let Some(d) = pick_folder(hwnd, title) {
                let found: Vec<String> = crate::input::expand_inputs(&[PathBuf::from(&d)])
                    .into_iter()
                    .filter(|p| p.is_dir())
                    .map(|p| p.display().to_string())
                    .collect();
                if found.is_empty() {
                    MessageBoxW(hwnd, wz(&format!("No .evtx event logs were found in\n{}", d)).as_ptr(), wz("LateralTrace").as_ptr(), MB_OK | MB_ICONINFORMATION);
                } else {
                    add_paths(found);
                }
            }
        }
        ID_REM => {
            let n = SendMessageW(h(c.list), LB_GETSELCOUNT, 0, 0);
            if n > 0 {
                let mut sel = vec![0i32; n as usize];
                SendMessageW(h(c.list), LB_GETSELITEMS, n as usize, sel.as_mut_ptr() as isize);
                sel.sort_unstable_by(|a, b| b.cmp(a));
                for i in sel {
                    SendMessageW(h(c.list), LB_DELETESTRING, i as usize, 0);
                }
            }
            update_buttons();
        }
        ID_CLR => {
            SendMessageW(h(c.list), LB_RESETCONTENT, 0, 0);
            SendMessageW(h(c.list), LB_SETHORIZONTALEXTENT, 0, 0);
            update_buttons();
        }
        ID_BROWSE => {
            if let Some(p) = pick_output(hwnd, get_text(c.out).trim()) {
                set_text(c.out, &p);
                OUT_USER_SET.with(|x| x.set(true));
            }
        }
        ID_OUT => {
            if code == EN_CHANGE && GetFocus_is(c.out) {
                OUT_USER_SET.with(|x| x.set(true));
            }
        }
        ID_RUN => {
            if !RUNNING.with(|r| r.get()) {
                start_run();
            }
        }
        ID_CANCEL => {
            if let Some(p) = PROG.with(|p| p.borrow().clone()) {
                p.cancel.store(true, Ordering::Relaxed);
                set_text(c.stage, "Cancelling...");
            }
        }
        ID_OPEN => open_report(),
        _ => {}
    }
}

#[allow(non_snake_case)]
fn GetFocus_is(hw: isize) -> bool {
    unsafe { windows_sys::Win32::UI::Input::KeyboardAndMouse::GetFocus() as isize == hw }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_CREATE => {
            create_controls(hwnd);
            0
        }
        WM_SIZE => {
            if ctl().main != 0 {
                layout();
            }
            0
        }
        WM_GETMINMAXINFO => {
            let mmi = lp as *mut MINMAXINFO;
            if !mmi.is_null() {
                (*mmi).ptMinTrackSize.x = sc(640);
                (*mmi).ptMinTrackSize.y = sc(520);
            }
            0
        }
        WM_COMMAND => {
            let id = (wp & 0xffff) as i32;
            let code = ((wp >> 16) & 0xffff) as u32;
            on_command(hwnd, id, code);
            0
        }
        WM_DROPFILES => {
            let hdrop = wp as HDROP;
            let n = DragQueryFileW(hdrop, 0xFFFF_FFFF, std::ptr::null_mut(), 0);
            let mut v = Vec::new();
            for i in 0..n {
                let len = DragQueryFileW(hdrop, i, std::ptr::null_mut(), 0);
                let mut buf = vec![0u16; len as usize + 1];
                DragQueryFileW(hdrop, i, buf.as_mut_ptr(), buf.len() as u32);
                v.push(String::from_utf16_lossy(&buf[..len as usize]));
            }
            DragFinish(hdrop);
            if !RUNNING.with(|r| r.get()) {
                add_paths(v);
            }
            0
        }
        WM_TIMER => {
            if wp == TIMER_ID {
                poll_progress();
            }
            0
        }
        WM_DONE => {
            finish_run();
            0
        }
        WM_CTLCOLORSTATIC => {
            let c = ctl();
            if lp == c.log {
                let dc = wp as HDC;
                SetBkColor(dc, GetSysColor(COLOR_WINDOW));
                SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
                return GetSysColorBrush(COLOR_WINDOW) as LRESULT;
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_CLOSE => {
            if RUNNING.with(|r| r.get()) {
                let r = MessageBoxW(
                    hwnd,
                    wz("An analysis is still running. Stop it and exit?").as_ptr(),
                    wz("LateralTrace").as_ptr(),
                    MB_YESNO | MB_ICONQUESTION,
                );
                if r != IDYES {
                    return 0;
                }
                if let Some(p) = PROG.with(|p| p.borrow().clone()) {
                    p.cancel.store(true, Ordering::Relaxed);
                }
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

pub fn run() {
    unsafe {
        set_dpi_awareness();
        CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as _);
        enable_visual_styles();
        let hinst = GetModuleHandleW(std::ptr::null());
        let class = wz("LateralTraceMain");
        let mut wc: WNDCLASSEXW = std::mem::zeroed();
        wc.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = Some(wndproc);
        wc.hInstance = hinst;
        // icon group 1 is embedded by build.rs; fall back to the stock icon if it is missing
        let res_id = 1usize as *const u16;
        wc.hIcon = LoadImageW(hinst, res_id, IMAGE_ICON, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), 0) as HICON;
        wc.hIconSm = LoadImageW(hinst, res_id, IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0) as HICON;
        if wc.hIcon.is_null() {
            wc.hIcon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
        }
        if wc.hIconSm.is_null() {
            wc.hIconSm = wc.hIcon;
        }
        wc.hCursor = LoadCursorW(std::ptr::null_mut(), IDC_ARROW);
        wc.hbrBackground = (COLOR_BTNFACE + 1) as usize as HBRUSH;
        wc.lpszClassName = class.as_ptr();
        RegisterClassExW(&wc);
        let dpi = system_dpi();
        let s = |v: i32| (v * dpi + 48) / 96;
        let hwnd = CreateWindowExW(
            WS_EX_ACCEPTFILES,
            class.as_ptr(),
            wz(&format!("LateralTrace {} - Remote access & lateral movement analyzer", crate::VERSION)).as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            s(900),
            s(700),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        SetFocus(h(ctl().addf));
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &msg) != 0 {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
