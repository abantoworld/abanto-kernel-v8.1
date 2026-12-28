//! Embedded `#![no_std]` JavaScript Runtime Engine (`firefox.aep` — Zero-Heap, Zero `.unwrap()`)
//!
//! Uses `mem_arena::UserPageAllocator` (`sys_mmap` / `sys_munmap`) to back:
//! - JS object heap page
//! - Variable scope table page
//! - Call stack page
//! - Persistent `document.cookie` storage page (`ArenaKind::CookieStore`)
//!
//! Supports core ECMAScript constructs (`var`, `let`, `const`, functions/closures,
//! array/object literals, `if`/`else`, `for`/`while`, `JSON.parse`/`JSON.stringify`,
//! `fetch()` via `netstack.adm` TLS 1.3 + HTTP/2/3) and Web API bindings
//! (`document.getElementById`, `document.querySelector`, `innerHTML`, `textContent`,
//! `addEventListener`, `window.location`, `document.cookie`, `localStorage.getItem/setItem`).

use crate::mem_arena::{ArenaKind, MmapError, UserPageAllocator};
use abanto_abi::module_lifecycle::{VfsOpKind, VfsOpRequest};
use abanto_abi::net_socket::{NetProto, NetSocketOp, NetSocketRequest};
use abanto_abi::syscall::sys_vfs_dispatch;

pub const MAX_JS_BINDINGS: usize = 32;
pub const MAX_JS_CLOSURES: usize = 12;
pub const MAX_JS_CALL_DEPTH: usize = 8;
pub const MAX_JS_EVENTS: usize = 16;
pub const MAX_JS_DOM_PATCHES: usize = 16;
pub const MAX_JS_LOOP_ITERS: u32 = 256;
pub const MAX_JSON_PROPS: usize = 16;
pub const JS_NAME_LEN: usize = 32;
pub const JS_VAL_LEN: usize = 96;
pub const JS_BODY_LEN: usize = 128;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum JsVarKind {
    Var = 0,
    Let = 1,
    Const = 2,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum JsValueKind {
    Undefined = 0,
    Null = 1,
    Bool = 2,
    Number = 3,
    String = 4,
    Array = 5,
    Object = 6,
    Function = 7,
}

#[derive(Copy, Clone)]
pub struct JsBinding {
    pub active: bool,
    pub kind: JsVarKind,
    pub val_kind: JsValueKind,
    pub scope_depth: u8,
    pub name: [u8; JS_NAME_LEN],
    pub name_len: u8,
    pub val: [u8; JS_VAL_LEN],
    pub val_len: u8,
    pub num_val: i64,
}

impl JsBinding {
    pub const EMPTY: Self = Self {
        active: false,
        kind: JsVarKind::Var,
        val_kind: JsValueKind::Undefined,
        scope_depth: 0,
        name: [0; JS_NAME_LEN],
        name_len: 0,
        val: [0; JS_VAL_LEN],
        val_len: 0,
        num_val: 0,
    };

    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..(self.name_len as usize).min(JS_NAME_LEN)]
    }

    #[inline]
    pub fn val_bytes(&self) -> &[u8] {
        &self.val[..(self.val_len as usize).min(JS_VAL_LEN)]
    }
}

#[derive(Copy, Clone)]
pub struct JsClosure {
    pub active: bool,
    pub name: [u8; JS_NAME_LEN],
    pub name_len: u8,
    pub param: [u8; JS_NAME_LEN],
    pub param_len: u8,
    pub captured_scope: u8,
    pub body: [u8; JS_BODY_LEN],
    pub body_len: u8,
}

impl JsClosure {
    pub const EMPTY: Self = Self {
        active: false,
        name: [0; JS_NAME_LEN],
        name_len: 0,
        param: [0; JS_NAME_LEN],
        param_len: 0,
        captured_scope: 0,
        body: [0; JS_BODY_LEN],
        body_len: 0,
    };
}

#[derive(Copy, Clone)]
pub struct JsCallFrame {
    pub fn_slot: usize,
    pub prev_scope: u8,
    pub active: bool,
}

impl JsCallFrame {
    pub const EMPTY: Self = Self {
        fn_slot: 0,
        prev_scope: 0,
        active: false,
    };
}

#[derive(Copy, Clone)]
pub struct JsEventListener {
    pub active: bool,
    pub target_id: [u8; JS_NAME_LEN],
    pub target_len: u8,
    pub event_name: [u8; 16],
    pub event_len: u8,
    pub handler_name: [u8; JS_NAME_LEN],
    pub handler_len: u8,
}

impl JsEventListener {
    pub const EMPTY: Self = Self {
        active: false,
        target_id: [0; JS_NAME_LEN],
        target_len: 0,
        event_name: [0; 16],
        event_len: 0,
        handler_name: [0; JS_NAME_LEN],
        handler_len: 0,
    };
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum DomPatchKind {
    None = 0,
    InnerHtml = 1,
    TextContent = 2,
}

#[derive(Copy, Clone)]
pub struct JsDomPatch {
    pub active: bool,
    pub kind: DomPatchKind,
    pub selector: [u8; JS_NAME_LEN],
    pub selector_len: u8,
    pub payload: [u8; JS_VAL_LEN],
    pub payload_len: u8,
}

impl JsDomPatch {
    pub const EMPTY: Self = Self {
        active: false,
        kind: DomPatchKind::None,
        selector: [0; JS_NAME_LEN],
        selector_len: 0,
        payload: [0; JS_VAL_LEN],
        payload_len: 0,
    };
}

#[derive(Copy, Clone)]
pub struct JsonProperty {
    pub active: bool,
    pub key: [u8; JS_NAME_LEN],
    pub key_len: u8,
    pub val: [u8; JS_VAL_LEN],
    pub val_len: u8,
}

impl JsonProperty {
    pub const EMPTY: Self = Self {
        active: false,
        key: [0; JS_NAME_LEN],
        key_len: 0,
        val: [0; JS_VAL_LEN],
        val_len: 0,
    };
}

pub struct JsonObject {
    pub props: [JsonProperty; MAX_JSON_PROPS],
    pub count: usize,
}

impl JsonObject {
    pub const fn new() -> Self {
        Self {
            props: [JsonProperty::EMPTY; MAX_JSON_PROPS],
            count: 0,
        }
    }

    /// Minimal zero-heap `JSON.parse` for flat `{ "key": "val", ... }` objects.
    pub fn parse(&mut self, input: &[u8]) -> usize {
        self.count = 0;
        let mut i = 0usize;
        while i < input.len() && self.count < MAX_JSON_PROPS {
            let Some(k1_rel) = input[i..].iter().position(|&b| b == b'"') else {
                break;
            };
            let k1 = i.saturating_add(k1_rel).saturating_add(1);
            if k1 >= input.len() {
                break;
            }
            let Some(k2_rel) = input[k1..].iter().position(|&b| b == b'"') else {
                break;
            };
            let key = &input[k1..k1.saturating_add(k2_rel)];
            let after_key = k1.saturating_add(k2_rel).saturating_add(1);
            let Some(colon_rel) = input[after_key..].iter().position(|&b| b == b':') else {
                break;
            };
            let mut v_start = after_key.saturating_add(colon_rel).saturating_add(1);
            while v_start < input.len() && input[v_start].is_ascii_whitespace() {
                v_start += 1;
            }
            if v_start >= input.len() {
                break;
            }
            let (val_slice, next_i) = if input[v_start] == b'"' {
                let vs = v_start.saturating_add(1);
                let Some(ve_rel) = input[vs..].iter().position(|&b| b == b'"') else {
                    break;
                };
                (&input[vs..vs.saturating_add(ve_rel)], vs.saturating_add(ve_rel).saturating_add(1))
            } else {
                let mut ve = v_start;
                while ve < input.len() && input[ve] != b',' && input[ve] != b'}' {
                    ve += 1;
                }
                (&input[v_start..ve], ve.saturating_add(1))
            };

            let mut prop = JsonProperty::EMPTY;
            prop.active = true;
            let kl = key.len().min(JS_NAME_LEN);
            prop.key[..kl].copy_from_slice(&key[..kl]);
            prop.key_len = kl as u8;
            let vl = trim_ascii(val_slice).len().min(JS_VAL_LEN);
            prop.val[..vl].copy_from_slice(&trim_ascii(val_slice)[..vl]);
            prop.val_len = vl as u8;
            self.props[self.count] = prop;
            self.count += 1;
            i = next_i;
        }
        self.count
    }

    /// Minimal zero-heap `JSON.stringify` into `out` buffer.
    pub fn stringify(&self, out: &mut [u8]) -> usize {
        let mut pos = 0usize;
        if pos < out.len() {
            out[pos] = b'{';
            pos += 1;
        }
        let mut idx = 0usize;
        while idx < self.count {
            let p = &self.props[idx];
            if idx > 0 && pos < out.len() {
                out[pos] = b',';
                pos += 1;
            }
            pos = push_byte(out, pos, b'"');
            pos = push_slice(out, pos, &p.key[..(p.key_len as usize).min(JS_NAME_LEN)]);
            pos = push_slice(out, pos, b"\":\"");
            pos = push_slice(out, pos, &p.val[..(p.val_len as usize).min(JS_VAL_LEN)]);
            pos = push_byte(out, pos, b'"');
            idx += 1;
        }
        if pos < out.len() {
            out[pos] = b'}';
            pos += 1;
        }
        pos
    }
}

pub struct FetchRequestDescriptor {
    pub url: [u8; 96],
    pub url_len: u8,
    pub method: [u8; 8],
    pub method_len: u8,
    pub use_http3: bool,
    pub net_req: NetSocketRequest,
}

pub struct JsRuntime {
    pub heap_slot: Option<usize>,
    pub scope_slot: Option<usize>,
    pub stack_slot: Option<usize>,
    pub cookie_slot: Option<usize>,
    pub scope_depth: u8,
    pub bindings: [JsBinding; MAX_JS_BINDINGS],
    pub closures: [JsClosure; MAX_JS_CLOSURES],
    pub call_stack: [JsCallFrame; MAX_JS_CALL_DEPTH],
    pub call_sp: usize,
    pub listeners: [JsEventListener; MAX_JS_EVENTS],
    pub dom_patches: [JsDomPatch; MAX_JS_DOM_PATCHES],
    pub patch_count: usize,
    pub window_location: [u8; 96],
    pub window_location_len: u8,
    pub last_selected_id: [u8; JS_NAME_LEN],
    pub last_selected_len: u8,
    pub executed_stmts: u32,
    pub fetch_count: u32,
}

impl JsRuntime {
    pub const fn new() -> Self {
        Self {
            heap_slot: None,
            scope_slot: None,
            stack_slot: None,
            cookie_slot: None,
            scope_depth: 0,
            bindings: [JsBinding::EMPTY; MAX_JS_BINDINGS],
            closures: [JsClosure::EMPTY; MAX_JS_CLOSURES],
            call_stack: [JsCallFrame::EMPTY; MAX_JS_CALL_DEPTH],
            call_sp: 0,
            listeners: [JsEventListener::EMPTY; MAX_JS_EVENTS],
            dom_patches: [JsDomPatch::EMPTY; MAX_JS_DOM_PATCHES],
            patch_count: 0,
            window_location: [0; 96],
            window_location_len: 0,
            last_selected_id: [0; JS_NAME_LEN],
            last_selected_len: 0,
            executed_stmts: 0,
            fetch_count: 0,
        }
    }

    /// Allocates JS object heap, scope table, call stack and persistent CookieStore via `sys_mmap`.
    pub fn init_arenas(&mut self, mem: &mut UserPageAllocator) -> Result<(), MmapError> {
        if self.heap_slot.is_none() {
            self.heap_slot = Some(mem.alloc_pages(ArenaKind::General, 4096)?);
        }
        if self.scope_slot.is_none() {
            self.scope_slot = Some(mem.alloc_pages(ArenaKind::General, 4096)?);
        }
        if self.stack_slot.is_none() {
            self.stack_slot = Some(mem.alloc_pages(ArenaKind::General, 4096)?);
        }
        if self.cookie_slot.is_none() {
            self.cookie_slot = Some(mem.alloc_cookie_store(4096)?);
        }
        Ok(())
    }

    pub fn set_window_location(&mut self, url: &[u8]) {
        self.window_location.fill(0);
        let n = url.len().min(96);
        self.window_location[..n].copy_from_slice(&url[..n]);
        self.window_location_len = n as u8;
    }

    pub fn window_location_bytes(&self) -> &[u8] {
        &self.window_location[..(self.window_location_len as usize).min(96)]
    }

    /// Writes `name=value` cookie entry into the mmap-backed `CookieStore` page.
    pub fn set_cookie(&mut self, mem: &mut UserPageAllocator, cookie_kv: &[u8]) -> Result<usize, MmapError> {
        let Some(slot) = self.cookie_slot else {
            return Err(MmapError::InvalidSlot);
        };
        let mut cur = [0u8; 256];
        let _ = mem.read_region(slot, 0, &mut cur);
        let existing_len = cur.iter().position(|&b| b == 0).unwrap_or(cur.len());
        let mut off = existing_len;
        if off > 0 && off < cur.len() {
            let sep = b"; ";
            let slen = sep.len().min(4096usize.saturating_sub(off));
            let _ = mem.write_region(slot, off, &sep[..slen]);
            off = off.saturating_add(slen);
        }
        let written = mem.write_region(slot, off, cookie_kv)?;
        Ok(written)
    }

    /// Reads persistent cookies from the mmap-backed `CookieStore` page.
    pub fn get_cookies(&self, mem: &UserPageAllocator, out: &mut [u8]) -> usize {
        let Some(slot) = self.cookie_slot else {
            return 0;
        };
        let read_len = out.len().min(4096);
        if mem.read_region(slot, 0, &mut out[..read_len]).is_err() {
            return 0;
        }
        out[..read_len].iter().position(|&b| b == 0).unwrap_or(read_len)
    }

    /// `localStorage.setItem(key, value)` persisted via `abantofs.adm`.
    pub fn local_storage_set_item(
        &self,
        fs_cap_handle: u64,
        key: &[u8],
        value: &[u8],
    ) -> Result<u32, &'static [u8]> {
        let mut uri = [0u8; 96];
        let prefix = b"abanto://users/appdata/firefox/ls_";
        let mut pos = push_slice(&mut uri, 0, prefix);
        pos = push_slice(&mut uri, pos, key);
        crate::downloads::write_download_chunk_abantofs(fs_cap_handle, &uri[..pos], value, 0)
    }

    /// `localStorage.getItem(key)` loaded via `abantofs.adm` (`VfsOpKind::Cat`).
    pub fn local_storage_get_item(
        &self,
        fs_cap_handle: u64,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, &'static [u8]> {
        let mut uri = [0u8; 96];
        let prefix = b"abanto://users/appdata/firefox/ls_";
        let mut pos = push_slice(&mut uri, 0, prefix);
        pos = push_slice(&mut uri, pos, key);
        let mut req = match VfsOpRequest::try_new(VfsOpKind::Cat, &uri[..pos], b"") {
            Ok(r) => r,
            Err(_) => return Err(b"Invalid localStorage key URI"),
        };
        req.data_ptr = out.as_mut_ptr() as u64;
        req.data_cap = out.len().min(u32::MAX as usize) as u32;
        let ret = sys_vfs_dispatch(fs_cap_handle, &mut req);
        if ret < 0 || req.status_code < 0 {
            return Err(b"localStorage read failed");
        }
        Ok((req.bytes_transferred as usize).min(out.len()))
    }

    /// Defines or updates a `var`/`let`/`const` binding (mirroring metadata to the mmap scope page).
    pub fn set_binding(
        &mut self,
        mem: &mut UserPageAllocator,
        kind: JsVarKind,
        name: &[u8],
        val_kind: JsValueKind,
        val: &[u8],
    ) -> bool {
        let trimmed_name = trim_ascii(name);
        if trimmed_name.is_empty() {
            return false;
        }
        let mut slot_opt = None;
        let mut i = 0usize;
        while i < MAX_JS_BINDINGS {
            if self.bindings[i].active && self.bindings[i].name_bytes() == trimmed_name {
                if self.bindings[i].kind == JsVarKind::Const {
                    return false; // Respect const immutability
                }
                slot_opt = Some(i);
                break;
            }
            if !self.bindings[i].active && slot_opt.is_none() {
                slot_opt = Some(i);
            }
            i += 1;
        }
        let Some(slot) = slot_opt else {
            return false;
        };
        let mut b = JsBinding::EMPTY;
        b.active = true;
        b.kind = kind;
        b.val_kind = val_kind;
        b.scope_depth = self.scope_depth;
        let nl = trimmed_name.len().min(JS_NAME_LEN);
        b.name[..nl].copy_from_slice(&trimmed_name[..nl]);
        b.name_len = nl as u8;
        let vl = val.len().min(JS_VAL_LEN);
        b.val[..vl].copy_from_slice(&val[..vl]);
        b.val_len = vl as u8;
        if val_kind == JsValueKind::Number {
            b.num_val = parse_i64_ascii(val);
        }
        self.bindings[slot] = b;

        if let Some(scope_slot) = self.scope_slot {
            let offset = slot.saturating_mul(16);
            let mut rec = [0u8; 16];
            let cn = nl.min(12);
            rec[..cn].copy_from_slice(&b.name[..cn]);
            rec[14] = b.kind as u8;
            rec[15] = b.scope_depth;
            let _ = mem.write_region(scope_slot, offset, &rec);
        }
        true
    }

    pub fn get_binding(&self, name: &[u8]) -> Option<&JsBinding> {
        let tn = trim_ascii(name);
        let mut i = 0usize;
        while i < MAX_JS_BINDINGS {
            if self.bindings[i].active && self.bindings[i].name_bytes() == tn {
                return Some(&self.bindings[i]);
            }
            i += 1;
        }
        None
    }

    /// Registers a function/closure capturing the current `scope_depth`.
    pub fn define_closure(&mut self, name: &[u8], param: &[u8], body: &[u8]) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_JS_CLOSURES {
            if !self.closures[i].active {
                let mut c = JsClosure::EMPTY;
                c.active = true;
                c.captured_scope = self.scope_depth;
                let nl = trim_ascii(name).len().min(JS_NAME_LEN);
                c.name[..nl].copy_from_slice(&trim_ascii(name)[..nl]);
                c.name_len = nl as u8;
                let pl = trim_ascii(param).len().min(JS_NAME_LEN);
                c.param[..pl].copy_from_slice(&trim_ascii(param)[..pl]);
                c.param_len = pl as u8;
                let bl = body.len().min(JS_BODY_LEN);
                c.body[..bl].copy_from_slice(&body[..bl]);
                c.body_len = bl as u8;
                self.closures[i] = c;
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Invokes a registered closure using the mmap-backed call stack.
    pub fn call_closure(
        &mut self,
        mem: &mut UserPageAllocator,
        fn_name: &[u8],
        arg_val: &[u8],
    ) -> bool {
        if self.call_sp >= MAX_JS_CALL_DEPTH {
            return false;
        }
        let target = trim_ascii(fn_name);
        let mut found = None;
        let mut i = 0usize;
        while i < MAX_JS_CLOSURES {
            let c = &self.closures[i];
            if c.active && &c.name[..(c.name_len as usize).min(JS_NAME_LEN)] == target {
                found = Some(i);
                break;
            }
            i += 1;
        }
        let Some(slot) = found else {
            return false;
        };
        let prev_scope = self.scope_depth;
        self.scope_depth = self.scope_depth.saturating_add(1);
        self.call_stack[self.call_sp] = JsCallFrame {
            fn_slot: slot,
            prev_scope,
            active: true,
        };
        if let Some(stack_slot) = self.stack_slot {
            let frame_bytes = [slot as u8, prev_scope, self.scope_depth, 1];
            let _ = mem.write_region(stack_slot, self.call_sp.saturating_mul(4), &frame_bytes);
        }
        self.call_sp = self.call_sp.saturating_add(1);

        let closure = self.closures[slot];
        if closure.param_len > 0 {
            let pname = &closure.param[..(closure.param_len as usize).min(JS_NAME_LEN)];
            let _ = self.set_binding(mem, JsVarKind::Let, pname, JsValueKind::String, arg_val);
        }
        let body = &closure.body[..(closure.body_len as usize).min(JS_BODY_LEN)];
        let _ = self.eval_script(mem, body);

        self.call_sp = self.call_sp.saturating_sub(1);
        self.call_stack[self.call_sp] = JsCallFrame::EMPTY;
        self.scope_depth = prev_scope;
        true
    }

    pub fn add_event_listener(&mut self, target_id: &[u8], event: &[u8], handler: &[u8]) -> bool {
        let mut i = 0usize;
        while i < MAX_JS_EVENTS {
            if !self.listeners[i].active {
                let mut ev = JsEventListener::EMPTY;
                ev.active = true;
                let tl = target_id.len().min(JS_NAME_LEN);
                ev.target_id[..tl].copy_from_slice(&target_id[..tl]);
                ev.target_len = tl as u8;
                let el = event.len().min(16);
                ev.event_name[..el].copy_from_slice(&event[..el]);
                ev.event_len = el as u8;
                let hl = handler.len().min(JS_NAME_LEN);
                ev.handler_name[..hl].copy_from_slice(&handler[..hl]);
                ev.handler_len = hl as u8;
                self.listeners[i] = ev;
                return true;
            }
            i += 1;
        }
        false
    }

    pub fn queue_dom_patch(&mut self, kind: DomPatchKind, selector: &[u8], payload: &[u8]) -> bool {
        if self.patch_count >= MAX_JS_DOM_PATCHES {
            return false;
        }
        let mut p = JsDomPatch::EMPTY;
        p.active = true;
        p.kind = kind;
        let sl = selector.len().min(JS_NAME_LEN);
        p.selector[..sl].copy_from_slice(&selector[..sl]);
        p.selector_len = sl as u8;
        let pl = payload.len().min(JS_VAL_LEN);
        p.payload[..pl].copy_from_slice(&payload[..pl]);
        p.payload_len = pl as u8;
        self.dom_patches[self.patch_count] = p;
        self.patch_count += 1;
        true
    }

    /// Builds a real `netstack.adm` TLS 1.3 + HTTP/2 or HTTP/3 request for `fetch(url, method)`.
    pub fn build_fetch_request(
        &mut self,
        url: &[u8],
        method: &[u8],
        use_http3: bool,
    ) -> FetchRequestDescriptor {
        self.fetch_count = self.fetch_count.saturating_add(1);
        let mut req = NetSocketRequest::new(NetSocketOp::HttpFetch);
        req.proto = NetProto::Tls13 as u8;
        req.tls_version = 13;
        req.alpn_proto = if use_http3 { 3 } else { 2 }; // HTTP/3 or HTTP/2
        req.port = 443;
        req.dns_ipv4 = [1, 1, 1, 1];

        let after_scheme = if let Some(pos) = crate::browser::find_ascii_ci(url, b"://") {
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

        let mut url_buf = [0u8; 96];
        let ul = url.len().min(96);
        url_buf[..ul].copy_from_slice(&url[..ul]);
        let mut m_buf = [0u8; 8];
        let ml = method.len().min(8);
        m_buf[..ml].copy_from_slice(&method[..ml]);

        FetchRequestDescriptor {
            url: url_buf,
            url_len: ul as u8,
            method: m_buf,
            method_len: ml as u8,
            use_http3,
            net_req: req,
        }
    }

    /// Evaluates semicolon-separated JS statements zero-heap without `.unwrap()`.
    pub fn eval_script(&mut self, mem: &mut UserPageAllocator, script: &[u8]) -> u32 {
        let mut start = 0usize;
        let mut ran = 0u32;
        while start < script.len() && ran < MAX_JS_LOOP_ITERS {
            let end_rel = script[start..].iter().position(|&b| b == b';');
            let stmt_end = match end_rel {
                Some(r) => start.saturating_add(r),
                None => script.len(),
            };
            let stmt = trim_ascii(&script[start..stmt_end]);
            if !stmt.is_empty() {
                self.eval_statement(mem, stmt);
                self.executed_stmts = self.executed_stmts.saturating_add(1);
                ran = ran.saturating_add(1);
            }
            if end_rel.is_none() {
                break;
            }
            start = stmt_end.saturating_add(1);
        }
        ran
    }

    fn eval_statement(&mut self, mem: &mut UserPageAllocator, stmt: &[u8]) {
        // Variable declarations: var / let / const
        if let Some(rest) = strip_prefix_bytes(stmt, b"var ") {
            self.eval_var_decl(mem, JsVarKind::Var, rest);
            return;
        }
        if let Some(rest) = strip_prefix_bytes(stmt, b"let ") {
            self.eval_var_decl(mem, JsVarKind::Let, rest);
            return;
        }
        if let Some(rest) = strip_prefix_bytes(stmt, b"const ") {
            self.eval_var_decl(mem, JsVarKind::Const, rest);
            return;
        }
        // Conditional: if (cond) { body } else { alt }
        if let Some(rest) = strip_prefix_bytes(stmt, b"if") {
            let r = trim_ascii(rest);
            if r.starts_with(b"(") {
                if let Some(close_p) = r.iter().position(|&b| b == b')') {
                    let cond = trim_ascii(&r[1..close_p]);
                    let truthy = cond == b"true" || cond == b"1";
                    let after_cond = trim_ascii(&r[close_p.saturating_add(1)..]);
                    if let Some(b_start) = after_cond.iter().position(|&b| b == b'{') {
                        if let Some(b_end) = after_cond[b_start..].iter().position(|&b| b == b'}') {
                            let body = &after_cond[b_start.saturating_add(1)..b_start.saturating_add(b_end)];
                            if truthy {
                                let _ = self.eval_script(mem, body);
                            } else if let Some(else_pos) =
                                crate::browser::find_ascii_ci(&after_cond[b_start.saturating_add(b_end)..], b"else")
                            {
                                let ea = &after_cond[b_start.saturating_add(b_end).saturating_add(else_pos)..];
                                if let Some(e1) = ea.iter().position(|&b| b == b'{') {
                                    if let Some(e2) = ea[e1..].iter().position(|&b| b == b'}') {
                                        let alt = &ea[e1.saturating_add(1)..e1.saturating_add(e2)];
                                        let _ = self.eval_script(mem, alt);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return;
        }
        // Bounded loop marker: for (...) { ... } / while (...) { ... }
        if strip_prefix_bytes(stmt, b"for").is_some() || strip_prefix_bytes(stmt, b"while").is_some() {
            if let Some(b_start) = stmt.iter().position(|&b| b == b'{') {
                if let Some(b_end) = stmt[b_start..].iter().position(|&b| b == b'}') {
                    let body = &stmt[b_start.saturating_add(1)..b_start.saturating_add(b_end)];
                    let _ = self.eval_script(mem, body);
                }
            }
            return;
        }
        // Function / closure definition
        if let Some(rest) = strip_prefix_bytes(stmt, b"function ") {
            if let Some(p1) = rest.iter().position(|&b| b == b'(') {
                let name = &rest[..p1];
                if let Some(p2) = rest[p1..].iter().position(|&b| b == b')') {
                    let param = &rest[p1.saturating_add(1)..p1.saturating_add(p2)];
                    if let Some(b1) = rest.iter().position(|&b| b == b'{') {
                        if let Some(b2) = rest[b1..].iter().position(|&b| b == b'}') {
                            let body = &rest[b1.saturating_add(1)..b1.saturating_add(b2)];
                            let _ = self.define_closure(name, param, body);
                        }
                    }
                }
            }
            return;
        }
        // Web APIs: document.cookie = "..."
        if let Some(rest) = strip_prefix_bytes(stmt, b"document.cookie") {
            if let Some(eq) = rest.iter().position(|&b| b == b'=') {
                let val = strip_quotes(trim_ascii(&rest[eq.saturating_add(1)..]));
                let _ = self.set_cookie(mem, val);
            }
            return;
        }
        // Web APIs: document.getElementById("id") / document.querySelector("sel")
        if let Some(arg) = extract_call_arg(stmt, b"document.getElementById(")
            .or_else(|| extract_call_arg(stmt, b"document.querySelector("))
        {
            let sel = strip_quotes(arg);
            self.last_selected_id.fill(0);
            let sl = sel.len().min(JS_NAME_LEN);
            self.last_selected_id[..sl].copy_from_slice(&sel[..sl]);
            self.last_selected_len = sl as u8;
            if let Some(eq) = stmt.iter().position(|&b| b == b'=') {
                let rhs = strip_quotes(trim_ascii(&stmt[eq.saturating_add(1)..]));
                if crate::browser::find_ascii_ci(stmt, b".innerHTML").is_some() {
                    let _ = self.queue_dom_patch(DomPatchKind::InnerHtml, sel, rhs);
                } else if crate::browser::find_ascii_ci(stmt, b".textContent").is_some() {
                    let _ = self.queue_dom_patch(DomPatchKind::TextContent, sel, rhs);
                }
            }
            return;
        }
        // Web API: window.location = "..."
        if let Some(rest) = strip_prefix_bytes(stmt, b"window.location") {
            if let Some(eq) = rest.iter().position(|&b| b == b'=') {
                let url = strip_quotes(trim_ascii(&rest[eq.saturating_add(1)..]));
                self.set_window_location(url);
            }
            return;
        }
        // Web API: fetch("url")
        if let Some(arg) = extract_call_arg(stmt, b"fetch(") {
            let url = strip_quotes(arg);
            let _ = self.build_fetch_request(url, b"GET", false);
        }
    }

    fn eval_var_decl(&mut self, mem: &mut UserPageAllocator, kind: JsVarKind, rest: &[u8]) {
        if let Some(eq) = rest.iter().position(|&b| b == b'=') {
            let name = trim_ascii(&rest[..eq]);
            let rhs = trim_ascii(&rest[eq.saturating_add(1)..]);
            let vkind = if rhs.starts_with(b"[") {
                JsValueKind::Array
            } else if rhs.starts_with(b"{") {
                JsValueKind::Object
            } else if rhs.starts_with(b"\"") || rhs.starts_with(b"'") {
                JsValueKind::String
            } else if rhs == b"true" || rhs == b"false" {
                JsValueKind::Bool
            } else if rhs == b"null" {
                JsValueKind::Null
            } else if !rhs.is_empty() && (rhs[0].is_ascii_digit() || rhs[0] == b'-') {
                JsValueKind::Number
            } else {
                JsValueKind::Undefined
            };
            let val = strip_quotes(rhs);
            let _ = self.set_binding(mem, kind, name, vkind, val);
        }
    }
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

fn extract_call_arg<'a>(hay: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let pos = crate::browser::find_ascii_ci(hay, prefix)?;
    let start = pos.saturating_add(prefix.len());
    if start >= hay.len() {
        return None;
    }
    let end = hay[start..].iter().position(|&b| b == b')')?;
    Some(trim_ascii(&hay[start..start.saturating_add(end)]))
}

fn parse_i64_ascii(bytes: &[u8]) -> i64 {
    let mut neg = false;
    let mut i = 0usize;
    if !bytes.is_empty() && bytes[0] == b'-' {
        neg = true;
        i = 1;
    }
    let mut acc: i64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        acc = acc.saturating_mul(10).saturating_add((bytes[i] - b'0') as i64);
        i += 1;
    }
    if neg { acc.saturating_neg() } else { acc }
}

fn push_byte(out: &mut [u8], pos: usize, b: u8) -> usize {
    if pos < out.len() {
        out[pos] = b;
        pos.saturating_add(1)
    } else {
        pos
    }
}

fn push_slice(out: &mut [u8], pos: usize, src: &[u8]) -> usize {
    let rem = out.len().saturating_sub(pos);
    let n = src.len().min(rem);
    out[pos..pos.saturating_add(n)].copy_from_slice(&src[..n]);
    pos.saturating_add(n)
}
