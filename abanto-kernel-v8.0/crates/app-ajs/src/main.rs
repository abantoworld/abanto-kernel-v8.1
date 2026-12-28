//! Embedded JavaScript Desktop App Runtime: `ajs.aep` (`AEP8`, `app_id = 206`)
//!
//! 100% `#![no_std]`, Zero-Heap, Zero `.unwrap()`, and Zero-HW Ring-3 `.aep` runtime
//! (NO MMIO, NO DMA, NO IRQ). Maps script and object storage via `SYS_MMAP` (33) /
//! `SYS_MUNMAP` (34) and exposes native `Abanto` global bindings backed directly by
//! `AsutraCommandRing`, `abantofs.adm`, and `netstack.adm`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod mem_arena;

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::module_lifecycle::{AepAppFn, AppContext, VfsOpKind, VfsOpRequest};
use abanto_abi::net_socket::{NetProto, NetSocketOp, NetSocketRequest};
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_gpu_submit, sys_vfs_dispatch};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

use crate::mem_arena::JsMemArena;

pub const AEP_ID_AJS: u16 = 206;
pub const MAX_JS_VARS: usize = 24;
pub const MAX_JS_FUNCS: usize = 12;
pub const MAX_UI_BUTTONS: usize = 16;
pub const NAME_LEN: usize = 32;
pub const VAL_LEN: usize = 96;
pub const BODY_LEN: usize = 192;
pub const MAX_SCRIPT_BYTES: usize = 4096;

pub const DEFAULT_MAIN_JS_URI: &[u8] = b"abanto://apps/main.js";

/// Embedded fallback desktop JS app executed when `abanto://apps/main.js` is absent.
pub const DEFAULT_JS_APP: &[u8] = b"\
Abanto.ui.panel(20, 20, 420, 220, 0xFF0F172A, 0xFF38BDF8);\
Abanto.ui.text(40, 42, 0xFFF8FAFC, 1, \"Abanto JS Runtime (ajs.aep)\");\
Abanto.ui.text(40, 68, 0xFF94A3B8, 1, \"Zero-Heap #![no_std] + SYS_MMAP\");\
Abanto.ui.button(40, 112, 160, 34, \"Save Note\", \"onSave\");\
Abanto.sys.log(\"[AJS] Default desktop script booted.\");\
function onSave() { Abanto.fs.write(\"abanto://users/appdata/ajs/note.txt\", \"hello from ajs\"); Abanto.sys.log(\"[AJS] Save callback ran.\"); }";

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum VarKind {
    Var = 0,
    Let = 1,
    Const = 2,
}

#[derive(Copy, Clone)]
pub struct JsVar {
    pub active: bool,
    pub kind: VarKind,
    pub name: [u8; NAME_LEN],
    pub name_len: u8,
    pub val: [u8; VAL_LEN],
    pub val_len: u8,
}

impl JsVar {
    pub const EMPTY: Self = Self {
        active: false,
        kind: VarKind::Var,
        name: [0; NAME_LEN],
        name_len: 0,
        val: [0; VAL_LEN],
        val_len: 0,
    };

    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..(self.name_len as usize).min(NAME_LEN)]
    }
}

#[derive(Copy, Clone)]
pub struct JsFunc {
    pub active: bool,
    pub name: [u8; NAME_LEN],
    pub name_len: u8,
    pub body: [u8; BODY_LEN],
    pub body_len: u8,
}

impl JsFunc {
    pub const EMPTY: Self = Self {
        active: false,
        name: [0; NAME_LEN],
        name_len: 0,
        body: [0; BODY_LEN],
        body_len: 0,
    };
}

#[derive(Copy, Clone)]
pub struct UiButton {
    pub active: bool,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub label: [u8; 32],
    pub label_len: u8,
    pub callback: [u8; NAME_LEN],
    pub callback_len: u8,
}

impl UiButton {
    pub const EMPTY: Self = Self {
        active: false,
        x: 0,
        y: 0,
        w: 0,
        h: 0,
        label: [0; 32],
        label_len: 0,
        callback: [0; NAME_LEN],
        callback_len: 0,
    };

    #[inline]
    pub fn contains(&self, px: i32, py: i32) -> bool {
        self.active
            && px >= self.x
            && py >= self.y
            && px < self.x.saturating_add(self.w as i32)
            && py < self.y.saturating_add(self.h as i32)
    }
}

pub struct JsAppRuntime {
    pub vars: [JsVar; MAX_JS_VARS],
    pub funcs: [JsFunc; MAX_JS_FUNCS],
    pub buttons: [UiButton; MAX_UI_BUTTONS],
    pub button_count: usize,
    pub panels_drawn: u32,
    pub texts_drawn: u32,
    pub fs_ops: u32,
    pub net_fetches: u32,
    pub logs_emitted: u32,
    pub events_fired: u32,
    pub last_fetch_req: Option<NetSocketRequest>,
}

impl JsAppRuntime {
    pub const fn new() -> Self {
        Self {
            vars: [JsVar::EMPTY; MAX_JS_VARS],
            funcs: [JsFunc::EMPTY; MAX_JS_FUNCS],
            buttons: [UiButton::EMPTY; MAX_UI_BUTTONS],
            button_count: 0,
            panels_drawn: 0,
            texts_drawn: 0,
            fs_ops: 0,
            net_fetches: 0,
            logs_emitted: 0,
            events_fired: 0,
            last_fetch_req: None,
        }
    }

    pub fn reset(&mut self) {
        self.vars = [JsVar::EMPTY; MAX_JS_VARS];
        self.funcs = [JsFunc::EMPTY; MAX_JS_FUNCS];
        self.buttons = [UiButton::EMPTY; MAX_UI_BUTTONS];
        self.button_count = 0;
        self.panels_drawn = 0;
        self.texts_drawn = 0;
        self.fs_ops = 0;
        self.net_fetches = 0;
        self.logs_emitted = 0;
        self.events_fired = 0;
        self.last_fetch_req = None;
    }

    fn set_var(&mut self, arena: &mut JsMemArena, kind: VarKind, name: &[u8], val: &[u8]) {
        let tn = trim_ascii(name);
        if tn.is_empty() {
            return;
        }
        let mut slot_opt = None;
        let mut i = 0usize;
        while i < MAX_JS_VARS {
            if self.vars[i].active && self.vars[i].name_bytes() == tn {
                if self.vars[i].kind == VarKind::Const {
                    return;
                }
                slot_opt = Some(i);
                break;
            }
            if !self.vars[i].active && slot_opt.is_none() {
                slot_opt = Some(i);
            }
            i += 1;
        }
        let Some(slot) = slot_opt else {
            return;
        };
        let mut v = JsVar::EMPTY;
        v.active = true;
        v.kind = kind;
        let nl = tn.len().min(NAME_LEN);
        v.name[..nl].copy_from_slice(&tn[..nl]);
        v.name_len = nl as u8;
        let vl = val.len().min(VAL_LEN);
        v.val[..vl].copy_from_slice(&val[..vl]);
        v.val_len = vl as u8;
        self.vars[slot] = v;

        // Mirror compact variable slot into the mmap-backed object store page.
        let mut rec = [0u8; 32];
        let cn = nl.min(16);
        rec[..cn].copy_from_slice(&v.name[..cn]);
        let cv = vl.min(15);
        rec[16..16 + cv].copy_from_slice(&v.val[..cv]);
        rec[31] = kind as u8;
        let _ = arena.object_page.write_bytes(slot.saturating_mul(32), &rec);
    }

    fn define_func(&mut self, name: &[u8], body: &[u8]) {
        let tn = trim_ascii(name);
        if tn.is_empty() {
            return;
        }
        let mut i = 0usize;
        while i < MAX_JS_FUNCS {
            if !self.funcs[i].active {
                let mut f = JsFunc::EMPTY;
                f.active = true;
                let nl = tn.len().min(NAME_LEN);
                f.name[..nl].copy_from_slice(&tn[..nl]);
                f.name_len = nl as u8;
                let bl = body.len().min(BODY_LEN);
                f.body[..bl].copy_from_slice(&body[..bl]);
                f.body_len = bl as u8;
                self.funcs[i] = f;
                return;
            }
            i += 1;
        }
    }

    /// Evaluates semicolon-separated JS statements against native `Abanto.*` bindings.
    pub fn eval_script(
        &mut self,
        ctx: &AppContext,
        arena: &mut JsMemArena,
        ring: Option<&AsutraCommandRing>,
        script: &[u8],
    ) {
        let mut start = 0usize;
        let mut steps = 0u32;
        while start < script.len() && steps < 256 {
            let (stmt_end, next_start) = find_statement_end(script, start);
            let stmt = trim_ascii(&script[start..stmt_end]);
            if !stmt.is_empty() {
                self.eval_statement(ctx, arena, ring, stmt);
                steps = steps.saturating_add(1);
            }
            if next_start <= start {
                break;
            }
            start = next_start;
        }
    }

    fn eval_statement(
        &mut self,
        ctx: &AppContext,
        arena: &mut JsMemArena,
        ring: Option<&AsutraCommandRing>,
        stmt: &[u8],
    ) {
        if let Some(rest) = strip_prefix_bytes(stmt, b"function ") {
            if let Some(p1) = rest.iter().position(|&b| b == b'(') {
                let name = &rest[..p1];
                if let Some(b1) = rest.iter().position(|&b| b == b'{') {
                    if let Some(b2) = rest[b1..].iter().rposition(|&b| b == b'}') {
                        let body = &rest[b1.saturating_add(1)..b1.saturating_add(b2)];
                        self.define_func(name, body);
                    }
                }
            }
            return;
        }
        if let Some(rest) = strip_prefix_bytes(stmt, b"var ") {
            self.eval_var(arena, VarKind::Var, rest);
            return;
        }
        if let Some(rest) = strip_prefix_bytes(stmt, b"let ") {
            self.eval_var(arena, VarKind::Let, rest);
            return;
        }
        if let Some(rest) = strip_prefix_bytes(stmt, b"const ") {
            self.eval_var(arena, VarKind::Const, rest);
            return;
        }

        // Native API: Abanto.ui.panel(x, y, w, h, bg, border)
        if let Some(args_raw) = extract_call_args(stmt, b"Abanto.ui.panel(") {
            let mut a = [[0u8; 48]; 6];
            let mut lens = [0usize; 6];
            if split_args(args_raw, &mut a, &mut lens) >= 6 {
                let x = ctx.window_x.saturating_add(parse_i32_any(&a[0][..lens[0]]));
                let y = ctx.window_y.saturating_add(parse_i32_any(&a[1][..lens[1]]));
                let w = parse_u32_any(&a[2][..lens[2]]);
                let h = parse_u32_any(&a[3][..lens[3]]);
                let bg = parse_u32_any(&a[4][..lens[4]]);
                let border = parse_u32_any(&a[5][..lens[5]]);
                if let Some(r) = ring {
                    let _ = r.try_push(&AsutraGpuCommand::draw_spatial_panel(
                        x, y, w, h, bg, border, 0, 6, 240,
                    ));
                }
                self.panels_drawn = self.panels_drawn.saturating_add(1);
            }
            return;
        }

        // Native API: Abanto.ui.text(x, y, color, scale, text)
        if let Some(args_raw) = extract_call_args(stmt, b"Abanto.ui.text(") {
            let mut a = [[0u8; 64]; 5];
            let mut lens = [0usize; 5];
            if split_args(args_raw, &mut a, &mut lens) >= 5 {
                let x = ctx.window_x.saturating_add(parse_i32_any(&a[0][..lens[0]]));
                let y = ctx.window_y.saturating_add(parse_i32_any(&a[1][..lens[1]]));
                let col = parse_u32_any(&a[2][..lens[2]]);
                let scale = parse_u32_any(&a[3][..lens[3]]).max(1);
                let txt = strip_quotes(&a[4][..lens[4]]);
                if let Some(r) = ring {
                    let _ = r.try_push(&AsutraGpuCommand::draw_text(x, y, col, scale, txt));
                }
                self.texts_drawn = self.texts_drawn.saturating_add(1);
            }
            return;
        }

        // Native API: Abanto.ui.button(x, y, w, h, label, callback_name)
        if let Some(args_raw) = extract_call_args(stmt, b"Abanto.ui.button(") {
            let mut a = [[0u8; 48]; 6];
            let mut lens = [0usize; 6];
            if split_args(args_raw, &mut a, &mut lens) >= 6 {
                let x = ctx.window_x.saturating_add(parse_i32_any(&a[0][..lens[0]]));
                let y = ctx.window_y.saturating_add(parse_i32_any(&a[1][..lens[1]]));
                let w = parse_u32_any(&a[2][..lens[2]]);
                let h = parse_u32_any(&a[3][..lens[3]]);
                let label = strip_quotes(&a[4][..lens[4]]);
                let cb = strip_quotes(&a[5][..lens[5]]);
                if self.button_count < MAX_UI_BUTTONS {
                    let mut btn = UiButton::EMPTY;
                    btn.active = true;
                    btn.x = x;
                    btn.y = y;
                    btn.w = w;
                    btn.h = h;
                    let ll = label.len().min(32);
                    btn.label[..ll].copy_from_slice(&label[..ll]);
                    btn.label_len = ll as u8;
                    let cl = cb.len().min(NAME_LEN);
                    btn.callback[..cl].copy_from_slice(&cb[..cl]);
                    btn.callback_len = cl as u8;
                    self.buttons[self.button_count] = btn;
                    self.button_count += 1;
                }
                if let Some(r) = ring {
                    let _ = r.try_push(&AsutraGpuCommand::draw_spatial_panel(
                        x, y, w, h, 0xFF1D_4ED8, 0xFF93_C5FD, 0, 5, 245,
                    ));
                    let _ = r.try_push(&AsutraGpuCommand::draw_text(
                        x.saturating_add(12),
                        y.saturating_add(10),
                        0xFFF8_FAFC,
                        1,
                        label,
                    ));
                }
                self.panels_drawn = self.panels_drawn.saturating_add(1);
                self.texts_drawn = self.texts_drawn.saturating_add(1);
            }
            return;
        }

        // Native API: Abanto.fs.read(uri)
        if let Some(args_raw) = extract_call_args(stmt, b"Abanto.fs.read(") {
            let uri = strip_quotes(args_raw);
            let mut buf = [0u8; 128];
            let _ = self.abanto_fs_read(ctx, uri, &mut buf);
            return;
        }

        // Native API: Abanto.fs.write(uri, data)
        if let Some(args_raw) = extract_call_args(stmt, b"Abanto.fs.write(") {
            let mut a = [[0u8; 96]; 2];
            let mut lens = [0usize; 2];
            if split_args(args_raw, &mut a, &mut lens) >= 2 {
                let uri = strip_quotes(&a[0][..lens[0]]);
                let data = strip_quotes(&a[1][..lens[1]]);
                let _ = self.abanto_fs_write(ctx, uri, data);
            }
            return;
        }

        // Native API: Abanto.net.fetch(url)
        if let Some(args_raw) = extract_call_args(stmt, b"Abanto.net.fetch(") {
            let url = strip_quotes(args_raw);
            let _ = self.abanto_net_fetch(url);
            return;
        }

        // Native API: Abanto.sys.log(msg)
        if let Some(args_raw) = extract_call_args(stmt, b"Abanto.sys.log(") {
            let msg = strip_quotes(args_raw);
            self.abanto_sys_log(ctx, msg);
        }
    }

    fn eval_var(&mut self, arena: &mut JsMemArena, kind: VarKind, rest: &[u8]) {
        if let Some(eq) = rest.iter().position(|&b| b == b'=') {
            let name = trim_ascii(&rest[..eq]);
            let val = strip_quotes(trim_ascii(&rest[eq.saturating_add(1)..]));
            self.set_var(arena, kind, name, val);
        }
    }

    /// Dispatches `Abanto.fs.read(uri)` into `abantofs.adm` (`VfsOpKind::Cat`).
    pub fn abanto_fs_read(&mut self, ctx: &AppContext, uri: &[u8], out: &mut [u8]) -> Result<usize, isize> {
        self.fs_ops = self.fs_ops.saturating_add(1);
        if !ctx.afs_file_cap.is_valid() || uri.is_empty() {
            return Err(-1);
        }
        let mut req = match VfsOpRequest::try_new(VfsOpKind::Cat, uri, b"") {
            Ok(r) => r,
            Err(_) => return Err(-2),
        };
        req.data_ptr = out.as_mut_ptr() as u64;
        req.data_cap = out.len().min(u32::MAX as usize) as u32;
        let ret = sys_vfs_dispatch(ctx.afs_file_cap.handle, &mut req);
        if ret < 0 || req.status_code < 0 {
            return Err(-3);
        }
        Ok((req.bytes_transferred as usize).min(out.len()))
    }

    /// Dispatches `Abanto.fs.write(uri, data)` into `abantofs.adm` (`VfsOpKind::Write`).
    pub fn abanto_fs_write(&mut self, ctx: &AppContext, uri: &[u8], data: &[u8]) -> Result<u32, isize> {
        self.fs_ops = self.fs_ops.saturating_add(1);
        if !ctx.afs_file_cap.is_valid() || uri.is_empty() {
            return Err(-1);
        }
        let mut req = match VfsOpRequest::try_new(VfsOpKind::Write, uri, b"") {
            Ok(r) => r,
            Err(_) => return Err(-2),
        };
        req.data_ptr = data.as_ptr() as u64;
        req.data_len = data.len().min(u32::MAX as usize) as u32;
        req.epoch = 0;
        let ret = sys_vfs_dispatch(ctx.afs_file_cap.handle, &mut req);
        if ret < 0 || req.status_code < 0 {
            return Err(-3);
        }
        Ok(req.bytes_transferred)
    }

    /// Prepares a `netstack.adm` TLS 1.3 + HTTP/2 `NetSocketRequest` for `Abanto.net.fetch(url)`.
    pub fn abanto_net_fetch(&mut self, url: &[u8]) -> NetSocketRequest {
        self.net_fetches = self.net_fetches.saturating_add(1);
        let mut req = NetSocketRequest::new(NetSocketOp::HttpFetch);
        req.proto = NetProto::Tls13 as u8;
        req.tls_version = 13;
        req.alpn_proto = 2;
        req.port = 443;
        req.dns_ipv4 = [1, 1, 1, 1];
        let after_scheme = if let Some(pos) = find_bytes(url, b"://") {
            &url[pos.saturating_add(3)..]
        } else {
            url
        };
        let (host, path) = if let Some(slash) = after_scheme.iter().position(|&b| b == b'/') {
            (&after_scheme[..slash], &after_scheme[slash..])
        } else {
            (after_scheme, b"/".as_slice())
        };
        req.set_host(host);
        req.set_path(path);
        self.last_fetch_req = Some(req);
        req
    }

    /// Writes a log line via `sys_console_write`.
    pub fn abanto_sys_log(&mut self, ctx: &AppContext, msg: &[u8]) {
        self.logs_emitted = self.logs_emitted.saturating_add(1);
        if ctx.console_cap.is_valid() && !msg.is_empty() {
            let _ = sys_console_write(ctx.console_cap.handle, msg);
            let _ = sys_console_write(ctx.console_cap.handle, b"\n");
        }
    }

    /// Hit-tests rendered `Abanto.ui.button` controls and invokes the matched callback.
    pub fn dispatch_pointer_click(
        &mut self,
        ctx: &AppContext,
        arena: &mut JsMemArena,
        ring: Option<&AsutraCommandRing>,
        px: i32,
        py: i32,
    ) -> bool {
        let mut i = 0usize;
        while i < self.button_count {
            if self.buttons[i].contains(px, py) {
                let cb_copy = self.buttons[i].callback;
                let cb_len = (self.buttons[i].callback_len as usize).min(NAME_LEN);
                let cb_name = &cb_copy[..cb_len];
                let mut f = 0usize;
                while f < MAX_JS_FUNCS {
                    let func = self.funcs[f];
                    if func.active && &func.name[..(func.name_len as usize).min(NAME_LEN)] == cb_name {
                        let body = &func.body[..(func.body_len as usize).min(BODY_LEN)];
                        self.eval_script(ctx, arena, ring, body);
                        self.events_fired = self.events_fired.saturating_add(1);
                        return true;
                    }
                    f += 1;
                }
                return false;
            }
            i += 1;
        }
        false
    }
}

static mut JS_ARENA: JsMemArena = JsMemArena::new();
static mut JS_RUNTIME: JsAppRuntime = JsAppRuntime::new();

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

#[used]
#[link_section = ".aep_exports"]
static AEP_EXPORTS: [AepAppFn; 2] = [app_main, app_close];

#[no_mangle]
#[link_section = ".text.app_main"]
pub extern "C" fn app_main(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    if a.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }

    let arena = unsafe { &mut *core::ptr::addr_of_mut!(JS_ARENA) };
    let rt = unsafe { &mut *core::ptr::addr_of_mut!(JS_RUNTIME) };
    rt.reset();
    let _ = arena.init(MAX_SCRIPT_BYTES, 4096);

    // Load user script from `abanto://apps/main.js`, otherwise fall back to embedded default app.
    let mut script_buf = [0u8; MAX_SCRIPT_BYTES];
    let script_slice = match rt.abanto_fs_read(a, DEFAULT_MAIN_JS_URI, &mut script_buf) {
        Ok(n) if n > 0 => &script_buf[..n],
        _ => DEFAULT_JS_APP,
    };
    let _ = arena.store_script(script_slice);

    let ring_opt = if a.gpu_ring_cap.is_valid() && a.gpu_ring_cap.base_vaddr != 0 {
        let r = unsafe { &*(a.gpu_ring_cap.base_vaddr as *const AsutraCommandRing) };
        if r.magic == AsutraCommandRing::RING_MAGIC {
            Some(r)
        } else {
            None
        }
    } else {
        None
    };

    rt.eval_script(a, arena, ring_opt, script_slice);

    if ring_opt.is_some() {
        let _ = sys_gpu_submit(a.gpu_ring_cap.handle);
        a.status_flags |= 0x2;
    }
    a.status_flags |= 0x1;
    a.frame_counter = a.frame_counter.wrapping_add(1);

    rt.abanto_sys_log(a, b"[AEP:ajs] Embedded JS runtime initialized (app_id=206).");
    0
}

#[no_mangle]
#[link_section = ".text.app_close"]
pub extern "C" fn app_close(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    let rt = unsafe { &mut *core::ptr::addr_of_mut!(JS_RUNTIME) };
    let arena = unsafe { &mut *core::ptr::addr_of_mut!(JS_ARENA) };
    rt.reset();
    arena.release_all();
    a.status_flags = 0;
    if a.console_cap.is_valid() {
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:ajs] app_close() released SYS_MMAP pages cleanly.\n",
        );
    }
    0
}

fn find_statement_end(script: &[u8], start: usize) -> (usize, usize) {
    let mut i = start;
    let mut in_quote: u8 = 0;
    let mut brace_depth: u32 = 0;
    while i < script.len() {
        let b = script[i];
        if in_quote != 0 {
            if b == b'\\' && i + 1 < script.len() {
                i += 2;
                continue;
            }
            if b == in_quote {
                in_quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = b;
        } else if b == b'{' {
            brace_depth = brace_depth.saturating_add(1);
        } else if b == b'}' {
            if brace_depth > 0 {
                brace_depth -= 1;
                if brace_depth == 0 {
                    return (i + 1, i + 1);
                }
            }
        } else if b == b';' && brace_depth == 0 {
            return (i, i + 1);
        }
        i += 1;
    }
    (script.len(), script.len())
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let mut s = 0usize;
    let mut e = bytes.len();
    while s < e && bytes[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && bytes[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    &bytes[s..e]
}

fn strip_prefix_bytes<'a>(hay: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if hay.len() >= prefix.len() && &hay[..prefix.len()] == prefix {
        Some(&hay[prefix.len()..])
    } else {
        None
    }
}

fn strip_quotes(bytes: &[u8]) -> &[u8] {
    let b = trim_ascii(bytes);
    if b.len() >= 2
        && ((b[0] == b'"' && b[b.len() - 1] == b'"')
            || (b[0] == b'\'' && b[b.len() - 1] == b'\''))
    {
        &b[1..b.len() - 1]
    } else {
        b
    }
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    let mut i = 0usize;
    while i <= hay.len() - needle.len() {
        if &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn extract_call_args<'a>(stmt: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let rest = strip_prefix_bytes(stmt, prefix)?;
    let end = rest.iter().rposition(|&b| b == b')')?;
    Some(trim_ascii(&rest[..end]))
}

fn split_args<const N: usize, const M: usize>(
    raw: &[u8],
    out: &mut [[u8; M]; N],
    lens: &mut [usize; N],
) -> usize {
    let mut idx = 0usize;
    let mut start = 0usize;
    let mut in_quote: u8 = 0;
    let mut i = 0usize;
    while i <= raw.len() && idx < N {
        let at_end = i == raw.len();
        let b = if at_end { b',' } else { raw[i] };
        if !at_end && in_quote != 0 {
            if b == b'\\' && i + 1 < raw.len() {
                i += 2;
                continue;
            }
            if b == in_quote {
                in_quote = 0;
            }
            i += 1;
            continue;
        }
        if !at_end && (b == b'"' || b == b'\'') {
            in_quote = b;
            i += 1;
            continue;
        }
        if b == b',' {
            let seg = trim_ascii(&raw[start..i]);
            let copy_len = seg.len().min(M);
            out[idx][..copy_len].copy_from_slice(&seg[..copy_len]);
            lens[idx] = copy_len;
            idx += 1;
            start = i + 1;
        }
        i += 1;
    }
    idx
}

fn parse_u32_any(bytes: &[u8]) -> u32 {
    let s = trim_ascii(bytes);
    if s.len() >= 2 && s[0] == b'0' && (s[1] == b'x' || s[1] == b'X') {
        let mut acc: u32 = 0;
        let mut i = 2usize;
        while i < s.len() {
            let d = match s[i] {
                b'0'..=b'9' => (s[i] - b'0') as u32,
                b'a'..=b'f' => (s[i] - b'a' + 10) as u32,
                b'A'..=b'F' => (s[i] - b'A' + 10) as u32,
                _ => break,
            };
            acc = acc.wrapping_shl(4).wrapping_add(d);
            i += 1;
        }
        return acc;
    }
    let mut acc: u32 = 0;
    let mut i = 0usize;
    while i < s.len() && s[i].is_ascii_digit() {
        acc = acc.saturating_mul(10).saturating_add((s[i] - b'0') as u32);
        i += 1;
    }
    acc
}

fn parse_i32_any(bytes: &[u8]) -> i32 {
    let s = trim_ascii(bytes);
    if !s.is_empty() && s[0] == b'-' {
        (parse_u32_any(&s[1..]) as i32).saturating_neg()
    } else {
        parse_u32_any(s) as i32
    }
}
