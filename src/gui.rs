//! Native Win32 front-end (no runtime, no framework, only system DLLs).
//!
//! A dark window of three cards, drawn with GDI (text) and GDI+ (anti-aliased
//! shapes), double-buffered:
//! 1 Evidence: an owner-drawn list of inputs with type badges; drag & drop,
//!   Add files, Add folder and Event logs (folders are picked with the same
//!   Explorer dialog as files, several at once),
//! 2 Case & run: case name, report file, Analyze / Cancel / Open report, progress,
//! 3 Activity: the analysis log.
//! The analysis runs on a worker thread; the UI polls the shared `Progress` on
//! a timer and receives completion through `WM_APP + 1`.

use crate::input::Progress;
use crate::{run_analysis, RunConfig, RunResult};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{ActivateActCtx, CreateActCtxW, ACTCTXW};
use windows_sys::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryExW, LoadLibraryW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::UI::Controls::Dialogs::*;
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODT_BUTTON, ODT_LISTBOX};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetFocus, IsWindowEnabled, SetFocus, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_DELETE};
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
const ID_LOG: i32 = 114;
const ID_ADDE: i32 = 115;
const ID_ADDI: i32 = 116;

const WM_DONE: u32 = WM_APP + 1;
const TIMER_ID: usize = 1;

const EM_SETSEL: u32 = 0x00B1;
const EM_REPLACESEL: u32 = 0x00C2;
const EM_SETLIMITTEXT: u32 = 0x00C5;
const EM_SETMARGINS: u32 = 0x00D3;
const EM_SETCUEBANNER: u32 = 0x1501;
const EN_SETFOCUS: u32 = 0x0100;
const EN_KILLFOCUS: u32 = 0x0200;
const WM_MOUSELEAVE_: u32 = 0x02A3;
const ODS_SELECTED_: u32 = 0x0001;
const ODS_DISABLED_: u32 = 0x0004;
const ODS_FOCUS_: u32 = 0x0010;
const ODS_NOFOCUSRECT_: u32 = 0x0200;

/// An sRGB colour.
#[derive(Clone, Copy, PartialEq)]
struct C(u8, u8, u8);

impl C {
    /// GDI COLORREF (0x00BBGGRR)
    const fn cr(self) -> u32 {
        self.0 as u32 | (self.1 as u32) << 8 | (self.2 as u32) << 16
    }
    /// GDI+ ARGB
    const fn argb(self, a: u8) -> u32 {
        (a as u32) << 24 | (self.0 as u32) << 16 | (self.1 as u32) << 8 | self.2 as u32
    }
    /// `t` of the way from this colour to `o`
    fn mix(self, o: C, t: f32) -> C {
        let f = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round().clamp(0.0, 255.0) as u8;
        C(f(self.0, o.0), f(self.1, o.1), f(self.2, o.2))
    }
}

const BG: C = C(11, 15, 25);
const CARD: C = C(19, 25, 39);
const CARD_LINE: C = C(36, 45, 66);
const FIELD: C = C(13, 18, 30);
const FIELD_LINE: C = C(48, 59, 86);
const RAISED: C = C(32, 40, 61);
const TEXT: C = C(229, 233, 242);
const LOGTEXT: C = C(190, 198, 216);
const DIM: C = C(142, 152, 176);
const FAINT: C = C(98, 108, 132);
const ACCENT: C = C(99, 102, 241);
const ACCENT_HI: C = C(129, 132, 248);
const ACCENT_LO: C = C(79, 70, 229);
const GREEN: C = C(34, 197, 94);
const RED: C = C(239, 68, 68);
const AMBER: C = C(245, 158, 11);
const TEAL: C = C(20, 184, 166);
const BLUE: C = C(59, 130, 246);
const VIOLET: C = C(168, 85, 247);
const SLATE: C = C(148, 163, 184);
const ROSE: C = C(244, 114, 182);
const WHITE: C = C(255, 255, 255);

// Segoe Fluent Icons / Segoe MDL2 Assets code points
const G_ADD: u16 = 0xE710;
const G_FOLDER: u16 = 0xE8B7;
const G_LIST: u16 = 0xE8FD;
const G_DISK: u16 = 0xEDA2;
const G_DELETE: u16 = 0xE74D;
const G_CLEAR: u16 = 0xE75C;
const G_PLAY: u16 = 0xE768;
const G_STOP: u16 = 0xE711;
const G_OPEN: u16 = 0xE8A7;
const G_MORE: u16 = 0xE712;
const G_UPLOAD: u16 = 0xE898;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

#[derive(Clone, Copy)]
struct Btn {
    kind: Kind,
    glyph: u16,
    surface: C,
}

#[derive(Clone, Copy, Default)]
struct Ctl {
    main: isize,
    list: isize,
    addf: isize,
    addd: isize,
    adde: isize,
    addi: isize,
    rem: isize,
    clr: isize,
    case: isize,
    out: isize,
    browse: isize,
    run: isize,
    cancel: isize,
    open: isize,
    log: isize,
    dpi: i32,
}

#[derive(Clone, Copy, Default)]
struct Fonts {
    body: isize,
    body_b: isize,
    small: isize,
    title: isize,
    h2: isize,
    mono: isize,
    icon: isize,
    icon_big: isize,
    badge: isize,
}

/// Where everything the window paints itself goes (client coordinates).
#[derive(Clone, Copy)]
struct Lay {
    c1: RECT,
    c2: RECT,
    c3: RECT,
    hint1: i32,
    list_f: RECT,
    sum: RECT,
    case_l: RECT,
    out_l: RECT,
    case_f: RECT,
    out_f: RECT,
    stage: RECT,
    prog: RECT,
    log_f: RECT,
    pill: RECT,
}

impl Default for Lay {
    fn default() -> Self {
        // all-zero rectangles
        unsafe { std::mem::zeroed() }
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
enum St {
    #[default]
    Ready,
    Running,
    Done,
    Failed,
    Cancelled,
}

#[derive(Default)]
struct Ui {
    st: St,
    stage: String,
    pos: u32,
    started: Option<Instant>,
    took: f64,
}

/// What the evidence list shows for one input.
#[derive(Clone)]
struct Item {
    badge: &'static str,
    color: C,
    name: String,
    sub: String,
    info: String,
    bytes: u64,
}

thread_local! {
    static CTL: Cell<Ctl> = Cell::new(Ctl::default());
    static FONTS: Cell<Fonts> = Cell::new(Fonts::default());
    static LAY: Cell<Lay> = Cell::new(Lay::default());
    static UI: RefCell<Ui> = RefCell::new(Ui::default());
    static ITEMS: RefCell<HashMap<String, Item>> = RefCell::new(HashMap::new());
    static BTNS: RefCell<HashMap<isize, Btn>> = RefCell::new(HashMap::new());
    static HOVER: Cell<isize> = Cell::new(0);
    static FOCUSED: Cell<i32> = Cell::new(0);
    static FIELD_BRUSH: Cell<isize> = Cell::new(0);
    static APP_ICON: Cell<isize> = Cell::new(0);
    static RUNNING: Cell<bool> = Cell::new(false);
    static OUT_USER_SET: Cell<bool> = Cell::new(false);
    static LOG_SEEN: Cell<usize> = Cell::new(0);
    static PROG: RefCell<Option<Arc<Progress>>> = RefCell::new(None);
    static LAST_REPORT: RefCell<Option<PathBuf>> = RefCell::new(None);
    static INITIAL: RefCell<Vec<String>> = RefCell::new(Vec::new());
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

fn fonts() -> Fonts {
    FONTS.with(|f| f.get())
}

fn lay() -> Lay {
    LAY.with(|l| l.get())
}

fn sc(v: i32) -> i32 {
    let dpi = ctl().dpi.max(96);
    (v * dpi + 48) / 96
}

fn rect(l: i32, t: i32, r: i32, b: i32) -> RECT {
    RECT { left: l, top: t, right: r, bottom: b }
}

fn inset(r: RECT, dx: i32, dy: i32) -> RECT {
    rect(r.left + dx, r.top + dy, r.right - dx, r.bottom - dy)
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
    let dc = GetDC(null_mut());
    let d = GetDeviceCaps(dc, LOGPIXELSY as _);
    ReleaseDC(null_mut(), dc);
    if d <= 0 {
        96
    } else {
        d
    }
}

// ---------------------------------------------------------------- drawing

unsafe fn mkfont(px: i32, weight: i32, face: &str) -> isize {
    CreateFontW(-sc(px), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, CLEARTYPE_QUALITY as u32, 0, wz(face).as_ptr()) as isize
}

/// Whether a font family is installed (GDI substitutes silently otherwise).
unsafe fn has_face(face: &str) -> bool {
    let f = CreateFontW(-12, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, 0, 0, wz(face).as_ptr());
    if f.is_null() {
        return false;
    }
    let dc = GetDC(null_mut());
    let old = SelectObject(dc, f as HGDIOBJ);
    let mut buf = [0u16; 64];
    GetTextFaceW(dc, buf.len() as i32, buf.as_mut_ptr());
    SelectObject(dc, old);
    ReleaseDC(null_mut(), dc);
    DeleteObject(f as HGDIOBJ);
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n]).eq_ignore_ascii_case(face)
}

unsafe fn make_fonts() -> Fonts {
    let ui = if has_face("Segoe UI Variable Text") { "Segoe UI Variable Text" } else { "Segoe UI" };
    let disp = if has_face("Segoe UI Variable Display") { "Segoe UI Variable Display" } else { "Segoe UI" };
    let mono = if has_face("Cascadia Mono") { "Cascadia Mono" } else { "Consolas" };
    let icons = ["Segoe Fluent Icons", "Segoe MDL2 Assets"].into_iter().find(|f| has_face(f));
    Fonts {
        body: mkfont(14, 400, ui),
        body_b: mkfont(14, 600, ui),
        small: mkfont(13, 400, ui),
        title: mkfont(25, 600, disp),
        h2: mkfont(16, 600, disp),
        mono: mkfont(12, 400, mono),
        icon: icons.map(|f| mkfont(15, 400, f)).unwrap_or(0),
        icon_big: icons.map(|f| mkfont(34, 400, f)).unwrap_or(0),
        badge: mkfont(11, 700, ui),
    }
}

unsafe fn fill(dc: HDC, r: RECT, c: C) {
    let b = CreateSolidBrush(c.cr());
    FillRect(dc, &r, b);
    DeleteObject(b as HGDIOBJ);
}

/// The first of these texts that fits the width (the last one when none does).
unsafe fn fitting<'a>(dc: HDC, options: &[&'a str], font: isize, width: i32) -> &'a str {
    options.iter().find(|t| text_w(dc, t, font) <= width).or(options.last()).copied().unwrap_or("")
}

unsafe fn text_w(dc: HDC, s: &str, font: isize) -> i32 {
    let old = SelectObject(dc, font as HGDIOBJ);
    let w: Vec<u16> = s.encode_utf16().collect();
    let mut sz = SIZE { cx: 0, cy: 0 };
    GetTextExtentPoint32W(dc, w.as_ptr(), w.len() as i32, &mut sz);
    SelectObject(dc, old);
    sz.cx
}

unsafe fn text(dc: HDC, s: &str, r: RECT, font: isize, col: C, flags: u32) {
    if font == 0 {
        return;
    }
    let old = SelectObject(dc, font as HGDIOBJ);
    SetTextColor(dc, col.cr());
    SetBkMode(dc, TRANSPARENT as _);
    let w: Vec<u16> = s.encode_utf16().collect();
    let mut r = r;
    DrawTextW(dc, w.as_ptr(), w.len() as i32, &mut r, flags | DT_NOPREFIX);
    SelectObject(dc, old);
}

const LINE: u32 = DT_SINGLELINE | DT_VCENTER;

fn glyph(g: u16) -> String {
    String::from_utf16_lossy(&[g])
}

// GDI+, DWM and uxtheme are loaded when the window opens, so the command line
// never depends on them (and the exe imports nothing beyond the base set).

type Obj = *mut c_void;

/// The GDI+ flat API functions the window uses.
struct Gp {
    create_from_hdc: unsafe extern "system" fn(HDC, *mut Obj) -> i32,
    set_smoothing: unsafe extern "system" fn(Obj, i32) -> i32,
    set_pixel_offset: unsafe extern "system" fn(Obj, i32) -> i32,
    create_path: unsafe extern "system" fn(i32, *mut Obj) -> i32,
    add_arc: unsafe extern "system" fn(Obj, f32, f32, f32, f32, f32, f32) -> i32,
    add_rect: unsafe extern "system" fn(Obj, f32, f32, f32, f32) -> i32,
    close_figure: unsafe extern "system" fn(Obj) -> i32,
    fill_path: unsafe extern "system" fn(Obj, Obj, Obj) -> i32,
    draw_path: unsafe extern "system" fn(Obj, Obj, Obj) -> i32,
    create_solid: unsafe extern "system" fn(u32, *mut Obj) -> i32,
    create_pen: unsafe extern "system" fn(u32, f32, i32, *mut Obj) -> i32,
    set_dash: unsafe extern "system" fn(Obj, i32) -> i32,
    delete_path: unsafe extern "system" fn(Obj) -> i32,
    delete_brush: unsafe extern "system" fn(Obj) -> i32,
    delete_pen: unsafe extern "system" fn(Obj) -> i32,
    delete_graphics: unsafe extern "system" fn(Obj) -> i32,
}

static GP: std::sync::OnceLock<Option<Gp>> = std::sync::OnceLock::new();

unsafe fn system_lib(name: &str) -> windows_sys::Win32::Foundation::HMODULE {
    LoadLibraryExW(wz(name).as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
}

macro_rules! sym {
    ($lib:expr, $name:literal) => {
        std::mem::transmute(GetProcAddress($lib, concat!($name, "\0").as_ptr())?)
    };
}

/// Loads gdiplus.dll and starts GDI+; None if that is not possible (plain GDI is used then).
unsafe fn load_gdiplus() -> Option<Gp> {
    let lib = system_lib("gdiplus.dll");
    if lib.is_null() {
        return None;
    }
    #[repr(C)]
    struct StartupInput {
        version: u32,
        debug_cb: usize,
        no_thread: i32,
        no_codecs: i32,
    }
    let startup: unsafe extern "system" fn(*mut usize, *const StartupInput, *mut c_void) -> i32 = sym!(lib, "GdiplusStartup");
    let mut token = 0usize;
    let si = StartupInput { version: 1, debug_cb: 0, no_thread: 0, no_codecs: 0 };
    if startup(&mut token, &si, null_mut()) != 0 {
        return None;
    }
    Some(Gp {
        create_from_hdc: sym!(lib, "GdipCreateFromHDC"),
        set_smoothing: sym!(lib, "GdipSetSmoothingMode"),
        set_pixel_offset: sym!(lib, "GdipSetPixelOffsetMode"),
        create_path: sym!(lib, "GdipCreatePath"),
        add_arc: sym!(lib, "GdipAddPathArc"),
        add_rect: sym!(lib, "GdipAddPathRectangle"),
        close_figure: sym!(lib, "GdipClosePathFigure"),
        fill_path: sym!(lib, "GdipFillPath"),
        draw_path: sym!(lib, "GdipDrawPath"),
        create_solid: sym!(lib, "GdipCreateSolidFill"),
        create_pen: sym!(lib, "GdipCreatePen1"),
        set_dash: sym!(lib, "GdipSetPenDashStyle"),
        delete_path: sym!(lib, "GdipDeletePath"),
        delete_brush: sym!(lib, "GdipDeleteBrush"),
        delete_pen: sym!(lib, "GdipDeletePen"),
        delete_graphics: sym!(lib, "GdipDeleteGraphics"),
    })
}

fn gp() -> Option<&'static Gp> {
    GP.get_or_init(|| unsafe { load_gdiplus() }).as_ref()
}

/// uxtheme's SetWindowTheme: dark scroll bars for the list and the log.
unsafe fn dark_scrollbars(hw: isize) {
    let lib = system_lib("uxtheme.dll");
    if lib.is_null() {
        return;
    }
    if let Some(p) = GetProcAddress(lib, b"SetWindowTheme\0".as_ptr()) {
        let f: unsafe extern "system" fn(HWND, *const u16, *const u16) -> i32 = std::mem::transmute(p);
        f(h(hw), wz("DarkMode_Explorer").as_ptr(), std::ptr::null());
    }
}

unsafe fn gfx(gp: &Gp, dc: HDC) -> Obj {
    let mut g: Obj = null_mut();
    if (gp.create_from_hdc)(dc, &mut g) != 0 {
        return null_mut();
    }
    (gp.set_smoothing)(g, 4); // SmoothingModeAntiAlias
    (gp.set_pixel_offset)(g, 4); // PixelOffsetModeHalf
    g
}

unsafe fn rpath(gp: &Gp, x: f32, y: f32, w: f32, hh: f32, r: f32) -> Obj {
    let mut p: Obj = null_mut();
    (gp.create_path)(0, &mut p);
    let r = r.min(w / 2.0).min(hh / 2.0);
    let d = r * 2.0;
    if d < 1.0 {
        (gp.add_rect)(p, x, y, w, hh);
    } else {
        (gp.add_arc)(p, x, y, d, d, 180.0, 90.0);
        (gp.add_arc)(p, x + w - d, y, d, d, 270.0, 90.0);
        (gp.add_arc)(p, x + w - d, y + hh - d, d, d, 0.0, 90.0);
        (gp.add_arc)(p, x, y + hh - d, d, d, 90.0, 90.0);
    }
    (gp.close_figure)(p);
    p
}

/// A rounded rectangle: optional fill and outline (ARGB), anti-aliased when GDI+ is there.
unsafe fn rrect(dc: HDC, r: RECT, rad: i32, fillc: Option<u32>, line: Option<(u32, f32)>, dash: bool) {
    let (x, y, w, hh) = (r.left as f32, r.top as f32, (r.right - r.left) as f32, (r.bottom - r.top) as f32);
    if w <= 0.0 || hh <= 0.0 {
        return;
    }
    let gp = gp();
    let g = gp.map(|gp| gfx(gp, dc)).unwrap_or(null_mut());
    let Some(gp) = gp.filter(|_| !g.is_null()) else {
        // plain GDI
        let rgb = |c: u32| ((c >> 16) & 0xff) | (c & 0xff00) | ((c & 0xff) << 16);
        let br = fillc.map(|c| CreateSolidBrush(rgb(c))).unwrap_or(null_mut());
        let pen = line.map(|(c, lw)| CreatePen(if dash { PS_DASH } else { PS_SOLID }, lw.round().max(1.0) as i32, rgb(c))).unwrap_or(null_mut());
        let ob = SelectObject(dc, if br.is_null() { GetStockObject(NULL_BRUSH) } else { br as HGDIOBJ });
        let op = SelectObject(dc, if pen.is_null() { GetStockObject(NULL_PEN) } else { pen as HGDIOBJ });
        RoundRect(dc, r.left, r.top, r.right, r.bottom, rad * 2, rad * 2);
        SelectObject(dc, ob);
        SelectObject(dc, op);
        if !br.is_null() {
            DeleteObject(br as HGDIOBJ);
        }
        if !pen.is_null() {
            DeleteObject(pen as HGDIOBJ);
        }
        return;
    };
    if let Some(c) = fillc {
        let mut b: Obj = null_mut();
        (gp.create_solid)(c, &mut b);
        let p = rpath(gp, x, y, w, hh, rad as f32);
        (gp.fill_path)(g, b, p);
        (gp.delete_path)(p);
        (gp.delete_brush)(b);
    }
    if let Some((c, lw)) = line {
        let mut pen: Obj = null_mut();
        (gp.create_pen)(c, lw, 2, &mut pen); // UnitPixel
        if dash {
            (gp.set_dash)(pen, 1); // DashStyleDash
        }
        let p = rpath(gp, x + lw / 2.0, y + lw / 2.0, w - lw, hh - lw, rad as f32 - lw / 2.0);
        (gp.draw_path)(g, pen, p);
        (gp.delete_path)(p);
        (gp.delete_pen)(pen);
    }
    (gp.delete_graphics)(g);
}

unsafe fn dot(dc: HDC, r: RECT, c: C) {
    let d = r.right - r.left;
    rrect(dc, r, d / 2 + 1, Some(c.argb(255)), None, false);
}

/// An off-screen bitmap to draw into, then copy to the screen in one go.
struct Buf {
    dc: HDC,
    bmp: HBITMAP,
    old: HGDIOBJ,
    w: i32,
    h: i32,
}

impl Buf {
    unsafe fn new(dc: HDC, w: i32, hh: i32) -> Buf {
        let m = CreateCompatibleDC(dc);
        let bmp = CreateCompatibleBitmap(dc, w.max(1), hh.max(1));
        let old = SelectObject(m, bmp as HGDIOBJ);
        SetBkMode(m, TRANSPARENT as _);
        Buf { dc: m, bmp, old, w, h: hh }
    }
    unsafe fn blit(&self, dc: HDC, x: i32, y: i32) {
        BitBlt(dc, x, y, self.w, self.h, self.dc, 0, 0, SRCCOPY);
    }
}

impl Drop for Buf {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.dc, self.old);
            DeleteObject(self.bmp as HGDIOBJ);
            DeleteDC(self.dc);
        }
    }
}

// ---------------------------------------------------------------- controls

unsafe fn child(parent: HWND, class: &str, text: &str, style: u32, id: i32, font: isize) -> isize {
    let hw = CreateWindowExW(
        0,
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
    SendMessageW(hw, WM_SETFONT, font as usize, 1);
    hw as isize
}

unsafe fn subclass(hw: isize, f: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT) {
    let prev = SetWindowLongPtrW(h(hw), GWLP_WNDPROC, f as usize as isize);
    SetWindowLongPtrW(h(hw), GWLP_USERDATA, prev);
}

unsafe fn call_prev(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let prev: WNDPROC = std::mem::transmute(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    CallWindowProcW(prev, hwnd, msg, wp, lp)
}

unsafe fn button(parent: HWND, label: &str, id: i32, kind: Kind, g: u16, surface: C) -> isize {
    let hw = child(parent, "BUTTON", label, WS_TABSTOP | BS_OWNERDRAW as u32, id, fonts().body);
    BTNS.with(|b| b.borrow_mut().insert(hw, Btn { kind, glyph: g, surface }));
    subclass(hw, btn_proc);
    hw
}

/// Buttons: hover highlight, hand cursor, and quick second clicks count as clicks.
unsafe extern "system" fn btn_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_MOUSEMOVE => {
            if HOVER.with(|x| x.get()) != hwnd as isize {
                let old = HOVER.with(|x| x.replace(hwnd as isize));
                if old != 0 {
                    InvalidateRect(h(old), std::ptr::null(), 0);
                }
                let mut t = TRACKMOUSEEVENT { cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE, hwndTrack: hwnd, dwHoverTime: 0 };
                TrackMouseEvent(&mut t);
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
        }
        WM_MOUSELEAVE_ => {
            if HOVER.with(|x| x.get()) == hwnd as isize {
                HOVER.with(|x| x.set(0));
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
        }
        WM_SETCURSOR => {
            SetCursor(LoadCursorW(null_mut(), IDC_HAND));
            return 1;
        }
        WM_ERASEBKGND => return 1,
        WM_LBUTTONDBLCLK => return call_prev(hwnd, WM_LBUTTONDOWN, wp, lp),
        _ => {}
    }
    call_prev(hwnd, msg, wp, lp)
}

unsafe fn draw_button(d: &DRAWITEMSTRUCT) {
    let hw = d.hwndItem as isize;
    let Some(b) = BTNS.with(|m| m.borrow().get(&hw).copied()) else { return };
    let f = fonts();
    let (w, hh) = (d.rcItem.right - d.rcItem.left, d.rcItem.bottom - d.rcItem.top);
    let buf = Buf::new(d.hDC, w, hh);
    let dc = buf.dc;
    fill(dc, rect(0, 0, w, hh), b.surface);
    let st = d.itemState as u32;
    let dis = st & ODS_DISABLED_ != 0;
    let down = st & ODS_SELECTED_ != 0;
    let focus = st & ODS_FOCUS_ != 0 && st & ODS_NOFOCUSRECT_ == 0;
    let hover = !dis && HOVER.with(|x| x.get()) == hw;
    let (bg, line, fg) = match b.kind {
        Kind::Primary => (
            Some(if dis {
                ACCENT.mix(b.surface, 0.6)
            } else if down {
                ACCENT_LO
            } else if hover {
                ACCENT_HI
            } else {
                ACCENT
            }),
            None,
            if dis { WHITE.mix(b.surface, 0.5) } else { WHITE },
        ),
        Kind::Secondary => (
            Some(if down {
                RAISED.mix(BG, 0.35)
            } else if hover {
                RAISED.mix(WHITE, 0.07)
            } else {
                RAISED
            }),
            Some(if dis { CARD_LINE } else { FIELD_LINE }),
            if dis { FAINT } else { TEXT },
        ),
        Kind::Ghost | Kind::Danger => (
            if down {
                Some(RAISED.mix(BG, 0.3))
            } else if hover {
                Some(RAISED)
            } else {
                None
            },
            None,
            if dis {
                FAINT
            } else if hover && b.kind == Kind::Danger {
                C(248, 113, 113)
            } else if hover {
                TEXT
            } else {
                DIM
            },
        ),
    };
    let r = rect(0, 0, w, hh);
    rrect(dc, r, sc(8), bg.map(|c| c.argb(255)), line.map(|c| (c.argb(255), 1.0)), false);
    if focus {
        rrect(dc, r, sc(8), None, Some((ACCENT_HI.argb(230), 2.0)), false);
    }
    let mut label = vec![0u16; 128];
    let n = GetWindowTextW(d.hwndItem, label.as_mut_ptr(), label.len() as i32).max(0) as usize;
    let label = String::from_utf16_lossy(&label[..n]);
    let lf = if b.kind == Kind::Primary { f.body_b } else { f.body };
    let gs = if b.glyph != 0 && f.icon != 0 { glyph(b.glyph) } else { String::new() };
    let gw = if gs.is_empty() { 0 } else { text_w(dc, &gs, f.icon) };
    let lw = text_w(dc, &label, lf);
    let gap = if gw > 0 && lw > 0 { sc(8) } else { 0 };
    let x0 = ((w - gw - gap - lw) / 2).max(sc(6));
    if gw > 0 {
        text(dc, &gs, rect(x0, 0, x0 + gw, hh), f.icon, fg, LINE);
    }
    text(dc, &label, rect(x0 + gw + gap, 0, w - sc(6), hh), lf, fg, LINE | DT_END_ELLIPSIS);
    buf.blit(d.hDC, d.rcItem.left, d.rcItem.top);
}

// ---------------------------------------------------------------- evidence list

fn human(b: u64) -> String {
    let f = b as f64;
    if f >= 1e9 {
        format!("{:.1} GB", f / 1e9)
    } else if f >= 1e6 {
        format!("{:.1} MB", f / 1e6)
    } else if f >= 1e3 {
        format!("{:.0} KB", f / 1e3)
    } else {
        format!("{} B", b)
    }
}

/// For `...\HOST\C\Windows\System32\winevt\Logs`, the HOST folder name.
fn host_of_logs(p: &Path) -> Option<String> {
    let skip = ["logs", "winevt", "system32", "sysnative", "windows", "c", "c$", "d", "[root]", "root", "files", "%systemroot%"];
    for a in p.ancestors() {
        let n = a.file_name()?.to_string_lossy().to_string();
        let l = n.to_ascii_lowercase();
        if skip.contains(&l.as_str()) || l.ends_with(':') {
            continue;
        }
        return Some(n);
    }
    None
}

fn describe(p: &str) -> Item {
    let pb = Path::new(p);
    let name = pb.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| p.to_string());
    let parent = pb.parent().map(|d| d.display().to_string()).unwrap_or_default();
    if pb.is_dir() {
        let (mut n, mut bytes) = (0u64, 0u64);
        if let Ok(rd) = std::fs::read_dir(pb) {
            for e in rd.flatten().take(50_000) {
                if e.path().extension().map(|x| x.eq_ignore_ascii_case("evtx")).unwrap_or(false) {
                    n += 1;
                    bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
                }
            }
        }
        if n > 0 {
            let host = if name.eq_ignore_ascii_case("logs") { host_of_logs(pb) } else { None };
            return Item {
                badge: "EVTX",
                color: AMBER,
                name: match host {
                    Some(hn) => format!("{}  \u{00b7}  event logs", hn),
                    None => name,
                },
                sub: p.to_string(),
                info: format!("{} logs  \u{00b7}  {}", n, human(bytes)),
                bytes,
            };
        }
        if crate::input::is_system_root(pb) {
            let host = host_of_logs(pb).unwrap_or(name);
            return Item { badge: "SYSTEM", color: ROSE, name: format!("{}  \u{00b7}  collected system files", host), sub: p.to_string(), info: "one computer".into(), bytes: 0 };
        }
        return Item { badge: "FOLDER", color: SLATE, name, sub: parent, info: "everything inside".into(), bytes: 0 };
    }
    // images by their content; later segments of a set count as part of it
    match crate::disk::sniff(pb) {
        Some(Ok(k)) => {
            let bytes = crate::disk::stored_size(pb, k);
            return Item { badge: "IMAGE", color: ROSE, name, sub: parent, info: format!("{}  \u{00b7}  {}", k.short(), human(bytes)), bytes };
        }
        Some(Err(_)) => return Item { badge: "IMAGE", color: SLATE, name, sub: parent, info: "not supported, see the log".into(), bytes: 0 },
        None => {}
    }
    let ext = pb.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let (badge, color) = match ext.as_str() {
        "plaso" => ("PLASO", TEAL),
        "csv" | "txt" | "tsv" => ("CSV", BLUE),
        "jsonl" | "json" => ("JSONL", VIOLET),
        "evtx" => ("EVTX", AMBER),
        _ => ("FILE", SLATE),
    };
    let bytes = std::fs::metadata(pb).map(|m| m.len()).unwrap_or(0);
    Item { badge, color, name, sub: parent, info: human(bytes), bytes }
}

fn item_of(p: &str) -> Item {
    let k = p.to_ascii_lowercase();
    if let Some(i) = ITEMS.with(|m| m.borrow().get(&k).cloned()) {
        return i;
    }
    let i = describe(p);
    ITEMS.with(|m| m.borrow_mut().insert(k, i.clone()));
    i
}

unsafe fn list_text(list: HWND, i: usize) -> String {
    let l = SendMessageW(list, LB_GETTEXTLEN, i, 0);
    if l <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; l as usize + 1];
    let got = SendMessageW(list, LB_GETTEXT, i, buf.as_mut_ptr() as isize);
    String::from_utf16_lossy(&buf[..got.max(0) as usize])
}

unsafe fn draw_item(d: &DRAWITEMSTRUCT) {
    if d.itemID == u32::MAX {
        return;
    }
    let f = fonts();
    let (w, hh) = (d.rcItem.right - d.rcItem.left, d.rcItem.bottom - d.rcItem.top);
    let buf = Buf::new(d.hDC, w, hh);
    let dc = buf.dc;
    fill(dc, rect(0, 0, w, hh), FIELD);
    let sel = d.itemState as u32 & ODS_SELECTED_ != 0;
    let bg = if sel { ACCENT.mix(FIELD, 0.8) } else { FIELD };
    if sel {
        rrect(dc, rect(sc(2), sc(2), w - sc(2), hh - sc(2)), sc(8), Some(bg.argb(255)), Some((ACCENT.argb(150), 1.0)), false);
    }
    let it = item_of(&list_text(d.hwndItem, d.itemID as usize));
    let (bw, bh) = (sc(60), sc(22));
    let br = rect(sc(12), (hh - bh) / 2, sc(12) + bw, (hh - bh) / 2 + bh);
    rrect(dc, br, sc(6), Some(it.color.mix(bg, 0.78).argb(255)), Some((it.color.mix(bg, 0.45).argb(255), 1.0)), false);
    text(dc, it.badge, br, f.badge, it.color.mix(WHITE, 0.3), LINE | DT_CENTER);
    let x = br.right + sc(14);
    let info_w = sc(170);
    let right = w - info_w - sc(10);
    text(dc, &it.name, rect(x, sc(3), right, hh / 2 + sc(1)), f.body_b, TEXT, DT_SINGLELINE | DT_BOTTOM | DT_END_ELLIPSIS);
    text(dc, &it.sub, rect(x, hh / 2 + sc(3), right, hh - sc(2)), f.small, DIM, DT_SINGLELINE | DT_TOP | DT_PATH_ELLIPSIS);
    text(dc, &it.info, rect(w - info_w, 0, w - sc(16), hh), f.small, DIM, LINE | DT_RIGHT | DT_END_ELLIPSIS);
    buf.blit(d.hDC, d.rcItem.left, d.rcItem.top);
}

/// The evidence list: an empty state that invites a drop or a click, and Delete removes.
unsafe extern "system" fn list_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let watched = matches!(msg, WM_PAINT | WM_ERASEBKGND | WM_SETCURSOR | WM_LBUTTONUP);
    // ask the list itself (not through this procedure) how many items it has
    let empty = watched && call_prev(hwnd, LB_GETCOUNT, 0, 0) <= 0;
    match msg {
        WM_PAINT if empty => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let dc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut rc);
            let buf = Buf::new(dc, rc.right, rc.bottom);
            paint_empty(buf.dc, rc, IsWindowEnabled(hwnd) != 0);
            buf.blit(dc, 0, 0);
            drop(buf);
            EndPaint(hwnd, &ps);
            return 0;
        }
        WM_ERASEBKGND if empty => return 1,
        WM_SIZE => {
            InvalidateRect(hwnd, std::ptr::null(), 1);
        }
        WM_SETCURSOR if empty => {
            SetCursor(LoadCursorW(null_mut(), IDC_HAND));
            return 1;
        }
        WM_LBUTTONUP if empty => {
            PostMessageW(GetParent(hwnd), WM_COMMAND, ID_ADDF as usize, 0);
            return 0;
        }
        WM_KEYDOWN if wp == VK_DELETE as usize => {
            PostMessageW(GetParent(hwnd), WM_COMMAND, ID_REM as usize, 0);
            return 0;
        }
        _ => {}
    }
    call_prev(hwnd, msg, wp, lp)
}

unsafe fn paint_empty(dc: HDC, rc: RECT, enabled: bool) {
    let f = fonts();
    fill(dc, rc, FIELD);
    rrect(dc, inset(rc, sc(6), sc(6)), sc(10), None, Some((FIELD_LINE.mix(DIM, 0.25).argb(255), 1.3)), true);
    let mid = (rc.top + rc.bottom) / 2;
    let (w, hh) = (rc.right, rc.bottom);
    let tall = hh > sc(150);
    let y0 = if tall { mid - sc(16) } else { mid - sc(36) };
    if tall && f.icon_big != 0 {
        text(dc, &glyph(G_UPLOAD), rect(0, y0 - sc(44), w, y0), f.icon_big, if enabled { ACCENT_HI } else { FAINT }, LINE | DT_CENTER);
    }
    text(dc, "Drop a disk image, files or folders here, or click to choose", rect(sc(10), y0, w - sc(10), y0 + sc(26)), f.h2, TEXT, LINE | DT_CENTER | DT_END_ELLIPSIS);
    text(
        dc,
        "Disk images (E01, Ex01, raw, VHD(X), VMDK, VDI, QCOW2), plaso timelines, Windows event logs, or collected folders",
        rect(sc(10), y0 + sc(28), w - sc(10), y0 + sc(50)),
        f.small,
        DIM,
        LINE | DT_CENTER | DT_END_ELLIPSIS,
    );
    text(
        dc,
        "An image needs no mounting: event logs, registry, prefetch, SRUM, jump lists and RDP traces are read from it",
        rect(sc(10), y0 + sc(50), w - sc(10), y0 + sc(72)),
        f.small,
        FAINT,
        LINE | DT_CENTER | DT_END_ELLIPSIS,
    );
}

// ---------------------------------------------------------------- state helpers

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
            let s = list_text(h(c.list), i as usize);
            if !s.is_empty() {
                v.push(s);
            }
        }
    }
    v
}

fn invalidate(r: RECT) {
    unsafe {
        InvalidateRect(h(ctl().main), &r, 0);
    }
}

fn status_changed() {
    let l = lay();
    invalidate(rect(l.stage.left, l.stage.top, l.stage.right, l.prog.bottom + 2));
    invalidate(l.pill);
}

fn list_changed() {
    let c = ctl();
    unsafe {
        InvalidateRect(h(c.list), std::ptr::null(), 1);
    }
    invalidate(lay().sum);
    invalidate(lay().stage);
    update_buttons();
}

fn add_paths(paths: Vec<String>) {
    let c = ctl();
    let mut existing: std::collections::HashSet<String> = list_items().into_iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut first: Option<String> = None;
    for p in paths {
        let mut p = p.trim().trim_matches('"').to_string();
        // all segments of an image were picked: the first one stands for the set
        if let Some(f) = crate::disk::first_segment(Path::new(&p)) {
            p = f.display().to_string();
        }
        if p.is_empty() || !existing.insert(p.to_ascii_lowercase()) {
            continue;
        }
        if first.is_none() {
            first = Some(p.clone());
        }
        item_of(&p);
        unsafe {
            SendMessageW(h(c.list), LB_ADDSTRING, 0, wz(&p).as_ptr() as isize);
        }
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
    list_changed();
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
        EnableWindow(h(c.rem), (!running && has) as i32);
        EnableWindow(h(c.clr), (!running && has) as i32);
        for x in [c.addi, c.addf, c.addd, c.adde, c.case, c.out, c.browse, c.list] {
            EnableWindow(h(x), (!running) as i32);
        }
    }
}

// ---------------------------------------------------------------- pickers

unsafe fn pick_files(owner: HWND, images: bool) -> Vec<String> {
    let mut buf = vec![0u16; 65536];
    const IMAGES: &str = "*.e01;*.ex01;*.dd;*.raw;*.img;*.001;*.vhd;*.vhdx;*.vmdk;*.vdi;*.qcow2";
    const LINES: &str = "*.csv;*.jsonl;*.json;*.plaso;*.txt;*.tsv";
    let filter: Vec<u16> = format!(
        "All supported evidence\0{i};{l};*.evtx;*.dat;*.hve;*.pf\0Disk images (E01, Ex01, raw, VHD, VHDX, VMDK, VDI, QCOW2)\0{i}\0Plaso timelines (.plaso, CSV, JSON lines)\0{l}\0Windows event logs (*.evtx)\0*.evtx\0All files (*.*)\0*.*\0\0",
        i = IMAGES,
        l = LINES
    )
    .encode_utf16()
    .collect();
    let title = wz(if images { "Add disk images: choose the first file of each image (for example DISK.E01)" } else { "Add evidence: disk images, plaso timelines, Windows event logs or single artifact files" });
    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.nFilterIndex = if images { 2 } else { 1 };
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

/// Folders, chosen in the same Explorer dialog as files (IFileOpenDialog with
/// FOS_PICKFOLDERS; several at once). Falls back to the folder tree dialog.
unsafe fn pick_folders(owner: HWND, title: &str, ok_label: &str) -> Vec<String> {
    type Unk = unsafe extern "system" fn(*mut c_void) -> u32;
    const CLSID_FILE_OPEN_DIALOG: GUID = GUID::from_u128(0xDC1C5A9C_E88A_4dde_A5A1_60F82A20AEF7);
    const IID_IFILE_OPEN_DIALOG: GUID = GUID::from_u128(0xd57c7288_d4ad_4768_be02_9d969532d960);
    const FOS_NOCHANGEDIR: u32 = 0x8;
    const FOS_PICKFOLDERS: u32 = 0x20;
    const FOS_FORCEFILESYSTEM: u32 = 0x40;
    const FOS_ALLOWMULTISELECT: u32 = 0x200;
    const FOS_PATHMUSTEXIST: u32 = 0x800;
    const SIGDN_FILESYSPATH: u32 = 0x8005_8000;
    // the i-th entry of a COM object's vtable
    let vfn = |obj: *mut c_void, i: usize| -> usize { *(*(obj as *const *const usize)).add(i) };
    let mut dlg: *mut c_void = null_mut();
    if CoCreateInstance(&CLSID_FILE_OPEN_DIALOG, null_mut(), CLSCTX_INPROC_SERVER, &IID_IFILE_OPEN_DIALOG, &mut dlg) < 0 || dlg.is_null() {
        return pick_folder_tree(owner, title).into_iter().collect();
    }
    let release: Unk = std::mem::transmute(vfn(dlg, 2));
    let show: unsafe extern "system" fn(*mut c_void, HWND) -> i32 = std::mem::transmute(vfn(dlg, 3));
    let set_options: unsafe extern "system" fn(*mut c_void, u32) -> i32 = std::mem::transmute(vfn(dlg, 9));
    let get_options: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 = std::mem::transmute(vfn(dlg, 10));
    let set_title: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 = std::mem::transmute(vfn(dlg, 17));
    let set_ok: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 = std::mem::transmute(vfn(dlg, 18));
    let get_results: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 = std::mem::transmute(vfn(dlg, 27));
    let mut opts = 0u32;
    get_options(dlg, &mut opts);
    set_options(dlg, opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_ALLOWMULTISELECT | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR);
    let t = wz(title);
    set_title(dlg, t.as_ptr());
    let okl = wz(ok_label);
    set_ok(dlg, okl.as_ptr());
    let mut out = Vec::new();
    if show(dlg, owner) >= 0 {
        let mut arr: *mut c_void = null_mut();
        if get_results(dlg, &mut arr) >= 0 && !arr.is_null() {
            let arr_release: Unk = std::mem::transmute(vfn(arr, 2));
            let get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 = std::mem::transmute(vfn(arr, 7));
            let get_item: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 = std::mem::transmute(vfn(arr, 8));
            let mut n = 0u32;
            get_count(arr, &mut n);
            for i in 0..n {
                let mut item: *mut c_void = null_mut();
                if get_item(arr, i, &mut item) < 0 || item.is_null() {
                    continue;
                }
                let item_release: Unk = std::mem::transmute(vfn(item, 2));
                let get_name: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u16) -> i32 = std::mem::transmute(vfn(item, 5));
                let mut name: *mut u16 = null_mut();
                if get_name(item, SIGDN_FILESYSPATH, &mut name) >= 0 && !name.is_null() {
                    let mut len = 0;
                    while *name.add(len) != 0 {
                        len += 1;
                    }
                    out.push(String::from_utf16_lossy(std::slice::from_raw_parts(name, len)));
                    CoTaskMemFree(name as *const c_void);
                }
                item_release(item);
            }
            arr_release(arr);
        }
    }
    release(dlg);
    out
}

unsafe fn pick_folder_tree(owner: HWND, title: &str) -> Option<String> {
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

// ---------------------------------------------------------------- layout & paint

const HEAD_H: i32 = 80;
const CARD_HEAD: i32 = 48;

fn layout() {
    let c = ctl();
    unsafe {
        let mut rc: RECT = std::mem::zeroed();
        GetClientRect(h(c.main), &mut rc);
        let (w, hh) = (rc.right, rc.bottom);
        let m = sc(20);
        let g = sc(12);
        let pad = sc(16);
        let hr = sc(CARD_HEAD);
        let foot = sc(46);
        let top = sc(HEAD_H);
        let f2 = hr + sc(20) + sc(38) + sc(14) + sc(40) + pad;
        let f3 = hr + pad;
        let flex = (hh - top - (hr + foot) - g - f2 - g - f3 - sc(16)).max(0);
        let list_h = ((flex as f32 * 0.52) as i32).max(sc(130));
        let mv = |x: isize, r: RECT| {
            MoveWindow(h(x), r.left, r.top, (r.right - r.left).max(1), (r.bottom - r.top).max(1), 1);
        };
        let mut l = Lay::default();
        // 1 Evidence
        l.c1 = rect(m, top, w - m, top + hr + list_h + foot);
        let bh = sc(34);
        let by = l.c1.top + (hr - bh) / 2 + sc(2);
        let mut x = l.c1.right - pad;
        for (b, bw) in [(c.adde, 124), (c.addd, 118), (c.addf, 112), (c.addi, 124)] {
            let bw = sc(bw);
            mv(b, rect(x - bw, by, x, by + bh));
            x -= bw + sc(8);
        }
        l.hint1 = x - sc(6);
        l.list_f = rect(l.c1.left + pad, l.c1.top + hr, l.c1.right - pad, l.c1.top + hr + list_h);
        mv(c.list, inset(l.list_f, sc(5), sc(5)));
        let fy = l.list_f.bottom + (foot - sc(32)) / 2;
        let mut x = l.c1.right - pad;
        for (b, bw) in [(c.clr, 92), (c.rem, 104)] {
            let bw = sc(bw);
            mv(b, rect(x - bw, fy, x, fy + sc(32)));
            x -= bw + sc(6);
        }
        l.sum = rect(l.c1.left + pad + sc(4), l.list_f.bottom, x - sc(10), l.c1.bottom);
        // 2 Case & run
        let t2 = l.c1.bottom + g;
        l.c2 = rect(m, t2, w - m, t2 + f2);
        let ly = l.c2.top + hr;
        let inner = l.c2.right - l.c2.left - 2 * pad;
        let cw = ((inner - sc(16)) as f32 * 0.36) as i32;
        l.case_l = rect(l.c2.left + pad + sc(2), ly, l.c2.left + pad + cw, ly + sc(20));
        l.out_l = rect(l.c2.left + pad + cw + sc(18), ly, l.c2.right - pad, ly + sc(20));
        let fy = ly + sc(21);
        l.case_f = rect(l.c2.left + pad, fy, l.c2.left + pad + cw, fy + sc(38));
        l.out_f = rect(l.case_f.right + sc(16), fy, l.c2.right - pad, fy + sc(38));
        let eh = sc(22);
        let ey = fy + (sc(38) - eh) / 2;
        mv(c.case, rect(l.case_f.left + sc(12), ey, l.case_f.right - sc(12), ey + eh));
        let bw = sc(96);
        let brw = rect(l.out_f.right - sc(5) - bw, l.out_f.top + sc(5), l.out_f.right - sc(5), l.out_f.bottom - sc(5));
        mv(c.browse, brw);
        mv(c.out, rect(l.out_f.left + sc(12), ey, brw.left - sc(8), ey + eh));
        let ay = l.out_f.bottom + sc(14);
        let mut x = l.c2.left + pad;
        for (b, bw) in [(c.run, 152), (c.cancel, 112), (c.open, 150)] {
            let bw = sc(bw);
            mv(b, rect(x, ay, x + bw, ay + sc(40)));
            x += bw + sc(10);
        }
        let px = x + sc(14);
        l.stage = rect(px, ay + sc(1), l.c2.right - pad, ay + sc(21));
        l.prog = rect(px, ay + sc(28), l.c2.right - pad, ay + sc(36));
        // 3 Activity
        let t3 = l.c2.bottom + g;
        l.c3 = rect(m, t3, w - m, (hh - sc(16)).max(t3 + f3 + sc(60)));
        l.log_f = rect(l.c3.left + pad, l.c3.top + hr, l.c3.right - pad, l.c3.bottom - pad);
        mv(c.log, rect(l.log_f.left + sc(10), l.log_f.top + sc(8), l.log_f.right - sc(4), l.log_f.bottom - sc(8)));
        l.pill = rect(w - m - sc(300), sc(22), w - m, sc(56));
        LAY.with(|x| x.set(l));
    }
}

/// `hint`: variants of the grey remark separated by `|`, longest first; the first that fits is drawn.
unsafe fn card(dc: HDC, r: RECT, n: u32, title: &str, hint: &str, hint_right: i32) {
    let f = fonts();
    rrect(dc, r, sc(14), Some(CARD.argb(255)), Some((CARD_LINE.argb(255), 1.0)), false);
    let hr = sc(CARD_HEAD);
    let d = sc(26);
    let cx = r.left + sc(18);
    let cy = r.top + (hr - d) / 2 + sc(2);
    let cr = rect(cx, cy, cx + d, cy + d);
    rrect(dc, cr, d / 2, Some(ACCENT.mix(CARD, 0.72).argb(255)), Some((ACCENT.mix(CARD, 0.35).argb(255), 1.0)), false);
    text(dc, &n.to_string(), cr, f.body_b, ACCENT_HI.mix(WHITE, 0.3), LINE | DT_CENTER);
    let tx = cr.right + sc(12);
    let tw = text_w(dc, title, f.h2);
    text(dc, title, rect(tx, r.top, tx + tw + sc(2), r.top + hr + sc(4)), f.h2, TEXT, LINE);
    let hint = fitting(dc, &hint.split('|').collect::<Vec<_>>(), f.small, hint_right - tx - tw - sc(14));
    if !hint.is_empty() && hint_right > tx + tw + sc(40) {
        text(dc, hint, rect(tx + tw + sc(14), r.top, hint_right, r.top + hr + sc(4)), f.small, FAINT, LINE | DT_END_ELLIPSIS);
    }
}

unsafe fn field(dc: HDC, r: RECT, focused: bool, enabled: bool) {
    let line = if focused { (ACCENT.argb(255), 1.6) } else { (FIELD_LINE.argb(if enabled { 255 } else { 120 }), 1.0) };
    rrect(dc, r, sc(9), Some(FIELD.argb(255)), Some(line), false);
}

fn status_text(u: &Ui) -> (String, C) {
    match u.st {
        St::Ready => ("Ready".into(), FAINT.mix(DIM, 0.5)),
        St::Running => (format!("Analyzing  \u{00b7}  {} %", u.pos / 10), ACCENT_HI),
        St::Done => ("Report ready".into(), GREEN),
        St::Failed => ("Analysis failed".into(), RED),
        St::Cancelled => ("Cancelled".into(), AMBER),
    }
}

fn clock(secs: f64) -> String {
    let s = secs.max(0.0) as u64;
    if secs < 60.0 {
        format!("{:.1} s", secs.max(0.0))
    } else if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

unsafe fn paint(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let sdc = BeginPaint(hwnd, &mut ps);
    let mut rc: RECT = std::mem::zeroed();
    GetClientRect(hwnd, &mut rc);
    if rc.right > 0 && rc.bottom > 0 {
        let buf = Buf::new(sdc, rc.right, rc.bottom);
        let dc = buf.dc;
        let f = fonts();
        let l = lay();
        let m = sc(20);
        fill(dc, rc, BG);
        // header: logo, name, version, what it does, status
        let icon = APP_ICON.with(|x| x.get());
        let isz = sc(46);
        if icon != 0 {
            DrawIconEx(dc, m, sc(17), icon as HICON, isz, isz, 0, null_mut(), DI_NORMAL);
        }
        let tx = m + isz + sc(14);
        let title = "LateralTrace";
        let tw = text_w(dc, title, f.title);
        text(dc, title, rect(tx, sc(11), tx + tw + sc(4), sc(45)), f.title, TEXT, LINE);
        let ver = format!("v{}", crate::VERSION);
        let vw = text_w(dc, &ver, f.small) + sc(18);
        let vr = rect(tx + tw + sc(12), sc(18), tx + tw + sc(12) + vw, sc(39));
        rrect(dc, vr, sc(10), Some(RAISED.argb(255)), Some((CARD_LINE.argb(255), 1.0)), false);
        text(dc, &ver, vr, f.small, DIM, LINE | DT_CENTER);
        let (st, stc) = UI.with(|u| status_text(&u.borrow()));
        let pw = text_w(dc, &st, f.body_b) + sc(44);
        let pr = rect(l.pill.right - pw, l.pill.top, l.pill.right, l.pill.bottom);
        let sub = fitting(
            dc,
            &[
                "Remote access and lateral movement analysis of disk images, plaso timelines and event logs  \u{00b7}  runs offline",
                "Remote access and lateral movement analysis of disk images, plaso timelines and event logs",
                "Remote access and lateral movement analysis",
            ],
            f.small,
            pr.left - sc(16) - tx,
        );
        text(
            dc,
            sub,
            rect(tx, sc(45), pr.left - sc(16), sc(66)),
            f.small,
            DIM,
            LINE | DT_END_ELLIPSIS,
        );
        rrect(dc, pr, (pr.bottom - pr.top) / 2, Some(stc.mix(BG, 0.86).argb(255)), Some((stc.mix(BG, 0.55).argb(255), 1.0)), false);
        let dd = sc(8);
        let dy = (pr.top + pr.bottom) / 2 - dd / 2;
        dot(dc, rect(pr.left + sc(14), dy, pr.left + sc(14) + dd, dy + dd), stc);
        text(dc, &st, rect(pr.left + sc(28), pr.top, pr.right - sc(12), pr.bottom), f.body_b, stc.mix(WHITE, 0.25), LINE);

        // 1 Evidence
        card(dc, l.c1, 1, "Evidence", "Drag and drop images, files or folders anywhere on this window|Drop images, files or folders anywhere|or drag and drop|", l.hint1);
        rrect(dc, l.list_f, sc(10), Some(FIELD.argb(255)), Some((FIELD_LINE.argb(255), 1.0)), false);
        let items = list_items();
        let total: u64 = items.iter().map(|p| item_of(p).bytes).sum();
        let summary = match items.len() {
            0 => "No evidence added yet".to_string(),
            1 => format!("1 input  \u{00b7}  {}", human(total)),
            n => format!("{} inputs  \u{00b7}  {}", n, human(total)),
        };
        text(dc, &summary, l.sum, f.small, if items.is_empty() { FAINT } else { DIM }, LINE | DT_END_ELLIPSIS);

        // 2 Case & run
        card(dc, l.c2, 2, "Case & run", "The report is a single HTML file that opens offline in any browser", l.c2.right - sc(18));
        text(dc, "Case name", l.case_l, f.small, DIM, LINE);
        text(dc, "Report file", l.out_l, f.small, DIM, LINE);
        let focus = FOCUSED.with(|x| x.get());
        let running = RUNNING.with(|r| r.get());
        field(dc, l.case_f, focus == ID_CASE, !running);
        field(dc, l.out_f, focus == ID_OUT, !running);
        UI.with(|u| {
            let u = u.borrow();
            let (msg, col) = match u.st {
                St::Ready if items.is_empty() => ("Add evidence, then press Analyze.".to_string(), FAINT),
                St::Ready => ("Ready to analyze.".to_string(), DIM),
                _ => (u.stage.clone(), if u.st == St::Failed { C(248, 113, 113) } else { DIM }),
            };
            let right = match (u.st, u.started) {
                (St::Running, Some(t)) => format!("{} %   {}", u.pos / 10, clock(t.elapsed().as_secs_f64())),
                (St::Done, _) => format!("done in {}", clock(u.took)),
                _ => String::new(),
            };
            let rw = if right.is_empty() { 0 } else { text_w(dc, &right, f.small) + sc(12) };
            text(dc, &msg, rect(l.stage.left, l.stage.top, l.stage.right - rw, l.stage.bottom), f.small, col, LINE | DT_END_ELLIPSIS);
            if rw > 0 {
                text(dc, &right, l.stage, f.small, if u.st == St::Done { GREEN } else { ACCENT_HI }, LINE | DT_RIGHT);
            }
            let ph = l.prog.bottom - l.prog.top;
            rrect(dc, l.prog, ph / 2, Some(RAISED.argb(255)), None, false);
            let (pos, pc) = match u.st {
                St::Done => (1000, GREEN),
                St::Failed => (u.pos.max(30), RED),
                St::Cancelled => (u.pos, AMBER),
                _ => (u.pos, ACCENT),
            };
            if pos > 0 {
                let pw = ((l.prog.right - l.prog.left) as f64 * pos.min(1000) as f64 / 1000.0) as i32;
                rrect(dc, rect(l.prog.left, l.prog.top, l.prog.left + pw.max(ph), l.prog.bottom), ph / 2, Some(pc.argb(255)), None, false);
            }
        });

        // 3 Activity
        card(dc, l.c3, 3, "Activity", "What the analysis is doing, file by file", l.c3.right - sc(18));
        rrect(dc, l.log_f, sc(10), Some(FIELD.argb(255)), Some((FIELD_LINE.argb(255), 1.0)), false);
        buf.blit(sdc, 0, 0);
    }
    EndPaint(hwnd, &ps);
}

unsafe fn create_controls(hwnd: HWND) {
    let dpi = system_dpi();
    let mut c = Ctl { main: hwnd as isize, dpi, ..Default::default() };
    CTL.with(|x| x.set(c));
    FONTS.with(|x| x.set(make_fonts()));
    FIELD_BRUSH.with(|x| x.set(CreateSolidBrush(FIELD.cr()) as isize));
    let hinst = GetModuleHandleW(std::ptr::null());
    let icon = LoadImageW(hinst, 1usize as *const u16, IMAGE_ICON, sc(46), sc(46), 0);
    APP_ICON.with(|x| x.set(icon as isize));
    let f = fonts();
    c.addi = button(hwnd, "Disk image", ID_ADDI, Kind::Secondary, G_DISK, CARD);
    c.addf = button(hwnd, "Add files", ID_ADDF, Kind::Secondary, G_ADD, CARD);
    c.addd = button(hwnd, "Add folder", ID_ADDD, Kind::Secondary, G_FOLDER, CARD);
    c.adde = button(hwnd, "Event logs", ID_ADDE, Kind::Secondary, G_LIST, CARD);
    c.list = child(
        hwnd,
        "LISTBOX",
        "",
        WS_TABSTOP | WS_VSCROLL | (LBS_EXTENDEDSEL | LBS_NOINTEGRALHEIGHT | LBS_NOTIFY | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS) as u32,
        ID_LIST,
        f.body,
    );
    CTL.with(|x| x.set(c));
    subclass(c.list, list_proc);
    dark_scrollbars(c.list);
    c.rem = button(hwnd, "Remove", ID_REM, Kind::Ghost, G_DELETE, CARD);
    c.clr = button(hwnd, "Clear", ID_CLR, Kind::Danger, G_CLEAR, CARD);
    c.case = child(hwnd, "EDIT", "", WS_TABSTOP | ES_AUTOHSCROLL as u32, ID_CASE, f.body);
    c.out = child(hwnd, "EDIT", "", WS_TABSTOP | ES_AUTOHSCROLL as u32, ID_OUT, f.body);
    c.browse = button(hwnd, "Browse", ID_BROWSE, Kind::Secondary, G_MORE, FIELD);
    c.run = button(hwnd, "Analyze", ID_RUN, Kind::Primary, G_PLAY, CARD);
    c.cancel = button(hwnd, "Cancel", ID_CANCEL, Kind::Secondary, G_STOP, CARD);
    c.open = button(hwnd, "Open report", ID_OPEN, Kind::Secondary, G_OPEN, CARD);
    c.log = child(hwnd, "EDIT", "", WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32, ID_LOG, f.mono);
    dark_scrollbars(c.log);
    CTL.with(|x| x.set(c));
    SendMessageW(h(c.case), EM_SETLIMITTEXT, 200, 0);
    SendMessageW(h(c.case), EM_SETCUEBANNER, 0, wz("e.g. IR-2026-031 or the customer name").as_ptr() as isize);
    SendMessageW(h(c.out), EM_SETCUEBANNER, 0, wz("Chosen automatically next to the first input").as_ptr() as isize);
    SendMessageW(h(c.log), EM_SETMARGINS, 3, 0);
    DragAcceptFiles(hwnd, 1);
    layout();
    append_log(&format!(
        "LateralTrace {} - remote access and lateral movement analysis of disk images, timelines and event logs.",
        crate::VERSION
    ));
    append_log("Everything runs locally; the report is a single offline HTML file.");
    update_buttons();
    let initial = INITIAL.with(|i| std::mem::take(&mut *i.borrow_mut()));
    if !initial.is_empty() {
        add_paths(initial);
    }
}

// ---------------------------------------------------------------- running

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
    // evidence is often on read-only media: the suggested place then moves to Documents
    if !OUT_USER_SET.with(|x| x.get()) && crate::util::can_write(&outp).is_err() {
        if let Some(home) = std::env::var_os("USERPROFILE") {
            let alt = PathBuf::from(home).join("Documents").join(outp.file_name().unwrap_or_default());
            append_log(&format!("The folder of the evidence is not writable; the report goes to {}", alt.display()));
            set_text(c.out, &alt.display().to_string());
            OUT_USER_SET.with(|x| x.set(false));
            outp = alt;
        }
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
    UI.with(|u| {
        let mut u = u.borrow_mut();
        u.st = St::Running;
        u.pos = 0;
        u.stage = "Starting\u{2026}".into();
        u.started = Some(Instant::now());
    });
    update_buttons();
    invalidate(lay().c2);
    invalidate(lay().pill);
    append_log("");
    append_log(&format!("=== Analysis started: {} input(s) -> {}", items.len(), cfg.output.display()));
    unsafe {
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
    let prog = PROG.with(|p| p.borrow().clone());
    if let Some(p) = prog {
        let tot = p.bytes_total.load(Ordering::Relaxed).max(1);
        let done = p.bytes_done.load(Ordering::Relaxed);
        let pos = ((done as f64 / tot as f64) * 950.0).min(950.0) as u32;
        let stage = p.stage.lock().unwrap().clone();
        let pos = if stage.starts_with("Correlating") {
            965
        } else if stage.starts_with("Writing") {
            985
        } else {
            pos
        };
        let rows = p.rows.load(Ordering::Relaxed);
        let finds = p.findings.load(Ordering::Relaxed);
        UI.with(|u| {
            let mut u = u.borrow_mut();
            if u.st == St::Running {
                u.pos = pos;
                u.stage = if rows > 0 { format!("{}  \u{00b7}  {} rows  \u{00b7}  {} candidate findings", stage, group(rows), group(finds)) } else { stage };
            }
        });
        status_changed();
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
    let took = UI.with(|u| u.borrow().started.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0));
    let res = RESULT.lock().unwrap().take();
    match res {
        Some(Ok(r)) => {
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
            if r.incomplete > 0 {
                append_log(&format!("Note: evidence is missing in {} input(s); see the lines \"evidence is missing\" above and Sources & method in the report.", r.incomplete));
            }
            append_log(&format!("Report: {}", r.output.display()));
            UI.with(|u| {
                let mut u = u.borrow_mut();
                u.st = St::Done;
                u.pos = 1000;
                u.took = took;
                let gap = match r.incomplete {
                    0 => String::new(),
                    1 => "1 input is incomplete, see Activity  \u{00b7}  ".into(),
                    n => format!("{} inputs are incomplete, see Activity  \u{00b7}  ", n),
                };
                u.stage = format!("{}{} findings ({} high/critical)  \u{00b7}  {}", gap, group(r.findings as u64), group(r.high as u64), r.output.display());
            });
            LAST_REPORT.with(|l| *l.borrow_mut() = Some(r.output.clone()));
            update_buttons();
            unsafe {
                InvalidateRect(h(c.main), std::ptr::null(), 0);
            }
            let msg = format!(
                "Analysis complete.\n\n{} findings ({} high/critical), {} lateral-movement edges, {} pivot chains.{}\n\nOpen the report now?",
                r.findings,
                r.high,
                r.edges,
                r.chains,
                if r.incomplete > 0 { format!("\n\nEvidence is missing in {} input(s); the report and the activity list say what.", r.incomplete) } else { String::new() }
            );
            unsafe {
                if MessageBoxW(h(c.main), wz(&msg).as_ptr(), wz("LateralTrace").as_ptr(), MB_YESNO | MB_ICONINFORMATION) == IDYES {
                    open_report();
                }
            }
        }
        Some(Err(e)) => {
            append_log(&format!("=== {}", e));
            let cancelled = e == "Cancelled.";
            UI.with(|u| {
                let mut u = u.borrow_mut();
                u.st = if cancelled { St::Cancelled } else { St::Failed };
                u.stage = e.clone();
            });
            update_buttons();
            unsafe {
                InvalidateRect(h(c.main), std::ptr::null(), 0);
            }
            if !cancelled {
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
    let running = RUNNING.with(|r| r.get());
    match id {
        ID_ADDF | ID_ADDI if !running => {
            let f = pick_files(hwnd, id == ID_ADDI);
            add_paths(f);
        }
        ID_ADDD if !running => {
            let d = pick_folders(hwnd, "Add folders: every timeline and event-log folder inside them is analysed", "Add folders");
            add_paths(d);
        }
        ID_ADDE if !running => {
            let title = "Add event logs: choose winevt\\Logs folders or a triage collection (each folder of .evtx files is one host)";
            let picked = pick_folders(hwnd, title, "Add event logs");
            if picked.is_empty() {
                return;
            }
            let found: Vec<String> = crate::input::expand_inputs(&picked.iter().map(PathBuf::from).collect::<Vec<_>>())
                .into_iter()
                .filter(|p| p.is_dir())
                .map(|p| p.display().to_string())
                .collect();
            if found.is_empty() {
                MessageBoxW(hwnd, wz(&format!("No .evtx event logs were found in\n{}", picked.join("\n"))).as_ptr(), wz("LateralTrace").as_ptr(), MB_OK | MB_ICONINFORMATION);
            } else {
                add_paths(found);
            }
        }
        ID_REM if !running => {
            let n = SendMessageW(h(c.list), LB_GETSELCOUNT, 0, 0);
            if n > 0 {
                let mut sel = vec![0i32; n as usize];
                SendMessageW(h(c.list), LB_GETSELITEMS, n as usize, sel.as_mut_ptr() as isize);
                sel.sort_unstable_by(|a, b| b.cmp(a));
                for i in sel {
                    SendMessageW(h(c.list), LB_DELETESTRING, i as usize, 0);
                }
            }
            list_changed();
        }
        ID_CLR if !running => {
            SendMessageW(h(c.list), LB_RESETCONTENT, 0, 0);
            list_changed();
        }
        ID_BROWSE if !running => {
            if let Some(p) = pick_output(hwnd, get_text(c.out).trim()) {
                set_text(c.out, &p);
                OUT_USER_SET.with(|x| x.set(true));
            }
        }
        ID_CASE | ID_OUT => {
            if code == EN_SETFOCUS || code == EN_KILLFOCUS {
                FOCUSED.with(|x| x.set(if code == EN_SETFOCUS { id } else { 0 }));
                let l = lay();
                invalidate(inset(if id == ID_CASE { l.case_f } else { l.out_f }, -sc(2), -sc(2)));
            }
            if id == ID_OUT && code == EN_CHANGE && GetFocus() as isize == c.out {
                OUT_USER_SET.with(|x| x.set(true));
            }
        }
        // Analyze, or Enter in a text field
        ID_RUN | 1 => {
            if !running && SendMessageW(h(c.list), LB_GETCOUNT, 0, 0) > 0 {
                start_run();
            }
        }
        ID_CANCEL => {
            if let Some(p) = PROG.with(|p| p.borrow().clone()) {
                p.cancel.store(true, Ordering::Relaxed);
                UI.with(|u| u.borrow_mut().stage = "Cancelling\u{2026}".into());
                status_changed();
            }
        }
        ID_OPEN => open_report(),
        _ => {}
    }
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
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd);
            0
        }
        WM_GETMINMAXINFO => {
            let mmi = lp as *mut MINMAXINFO;
            if !mmi.is_null() {
                (*mmi).ptMinTrackSize.x = sc(820);
                (*mmi).ptMinTrackSize.y = sc(660);
            }
            0
        }
        WM_MEASUREITEM => {
            let mi = lp as *mut MEASUREITEMSTRUCT;
            if !mi.is_null() && (*mi).CtlType == ODT_LISTBOX {
                (*mi).itemHeight = sc(50) as u32;
            }
            1
        }
        WM_DRAWITEM => {
            let d = &*(lp as *const DRAWITEMSTRUCT);
            if d.CtlType == ODT_BUTTON {
                draw_button(d);
            } else if d.CtlType == ODT_LISTBOX {
                draw_item(d);
            }
            1
        }
        WM_COMMAND => {
            let id = (wp & 0xffff) as i32;
            let code = ((wp >> 16) & 0xffff) as u32;
            on_command(hwnd, id, code);
            0
        }
        WM_DROPFILES => {
            let hdrop = wp as HDROP;
            let n = DragQueryFileW(hdrop, 0xFFFF_FFFF, null_mut(), 0);
            let mut v = Vec::new();
            for i in 0..n {
                let len = DragQueryFileW(hdrop, i, null_mut(), 0);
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
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC | WM_CTLCOLORLISTBOX => {
            let c = ctl();
            let dc = wp as HDC;
            let col = if lp == c.log {
                LOGTEXT
            } else if msg == WM_CTLCOLORSTATIC {
                DIM
            } else {
                TEXT
            };
            SetTextColor(dc, col.cr());
            SetBkColor(dc, FIELD.cr());
            FIELD_BRUSH.with(|b| b.get()) as LRESULT
        }
        WM_CLOSE => {
            if RUNNING.with(|r| r.get()) {
                let r = MessageBoxW(hwnd, wz("An analysis is still running. Stop it and exit?").as_ptr(), wz("LateralTrace").as_ptr(), MB_YESNO | MB_ICONQUESTION);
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

/// Dark title bar (Windows 10 2004+), and on Windows 11 a caption in the window's colour.
unsafe fn dark_frame(hwnd: HWND) {
    let lib = system_lib("dwmapi.dll");
    if lib.is_null() {
        return;
    }
    let Some(p) = GetProcAddress(lib, b"DwmSetWindowAttribute\0".as_ptr()) else { return };
    let set: unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32 = std::mem::transmute(p);
    let on: i32 = 1;
    let sz = std::mem::size_of::<i32>() as u32;
    if set(hwnd, 20, &on as *const i32 as *const c_void, sz) < 0 {
        set(hwnd, 19, &on as *const i32 as *const c_void, sz);
    }
    for (attr, col) in [(35u32, BG.cr()), (36, TEXT.cr()), (34, CARD_LINE.cr())] {
        set(hwnd, attr, &col as *const u32 as *const c_void, sz);
    }
}

/// Opens the window; `initial` inputs are listed straight away.
pub fn run(initial: Vec<String>) {
    unsafe {
        set_dpi_awareness();
        CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as _);
        enable_visual_styles();
        gp();
        INITIAL.with(|i| *i.borrow_mut() = initial);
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
            wc.hIcon = LoadIconW(null_mut(), IDI_APPLICATION);
        }
        if wc.hIconSm.is_null() {
            wc.hIconSm = wc.hIcon;
        }
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        wc.hbrBackground = null_mut();
        wc.lpszClassName = class.as_ptr();
        RegisterClassExW(&wc);
        let dpi = system_dpi();
        let s = |v: i32| (v * dpi + 48) / 96;
        // as large as wanted, but within the work area, centred
        let mut wa: RECT = std::mem::zeroed();
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut wa as *mut RECT as *mut c_void, 0);
        let (aw, ah) = (wa.right - wa.left, wa.bottom - wa.top);
        let (ww, wh) = if aw > 0 && ah > 0 { (s(1080).min(aw), s(880).min(ah)) } else { (s(1080), s(880)) };
        let (x, y) = if aw > 0 && ah > 0 { (wa.left + (aw - ww) / 2, wa.top + (ah - wh) / 2) } else { (CW_USEDEFAULT, CW_USEDEFAULT) };
        let hwnd = CreateWindowExW(
            WS_EX_ACCEPTFILES,
            class.as_ptr(),
            wz(&format!("LateralTrace {}", crate::VERSION)).as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            x,
            y,
            ww,
            wh,
            null_mut(),
            null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }
        dark_frame(hwnd);
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        SetFocus(h(ctl().addf));
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &msg) != 0 {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
