//! HTML5 DOM Parser & CSS Box/Flex Layout Engine (`firefox.aep` — `#![no_std]`, Zero-Heap, Zero `.unwrap()`)
//!
//! Uses `mem_arena::UserPageAllocator` (`ArenaKind::HtmlDom`) to store HTML payloads,
//! parses `<script>`, `<style>`, `<form>`, `<input>`, `<button>`, `<a>`, `<div>`, `<img>` tags,
//! supports interactive inputs (text/password), button clicks, `GET`/`POST` form submission
//! with persistent `Cookie:` headers from `js_engine::JsRuntime`, executes inline/external
//! `<script>` tags inside `js_engine.rs`, and renders layout boxes onto `AsutraCommandRing`.

use crate::js_engine::{DomPatchKind, JsRuntime};
use crate::mem_arena::UserPageAllocator;
use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::net_socket::{NetProto, NetSocketOp, NetSocketRequest};
use abanto_abi::syscall::sys_gpu_submit;

pub const MAX_DOM_NODES: usize = 64;
pub const MAX_INLINE_SCRIPTS: usize = 8;
pub const DOM_ID_LEN: usize = 32;
pub const DOM_ATTR_LEN: usize = 64;
pub const DOM_TEXT_LEN: usize = 64;
pub const SCRIPT_BUF_LEN: usize = 192;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum HtmlTag {
    Unknown = 0,
    Div = 1,
    Form = 2,
    Input = 3,
    Button = 4,
    Anchor = 5,
    Img = 6,
    Script = 7,
    Style = 8,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum DisplayMode {
    Block = 0,
    FlexRow = 1,
    FlexColumn = 2,
    Inline = 3,
    None = 4,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum InputKind {
    Text = 0,
    Password = 1,
    Submit = 2,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum FormMethod {
    Get = 0,
    Post = 1,
}

#[derive(Copy, Clone)]
pub struct LayoutBox {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl LayoutBox {
    pub const ZERO: Self = Self { x: 0, y: 0, w: 0, h: 0 };
}

#[derive(Copy, Clone)]
pub struct DomNode {
    pub active: bool,
    pub tag: HtmlTag,
    pub display: DisplayMode,
    pub input_kind: InputKind,
    pub form_method: FormMethod,
    pub parent_form_idx: i16,
    pub id: [u8; DOM_ID_LEN],
    pub id_len: u8,
    pub name: [u8; DOM_ID_LEN],
    pub name_len: u8,
    pub attr_uri: [u8; DOM_ATTR_LEN], // href / src / action
    pub attr_uri_len: u8,
    pub text: [u8; DOM_TEXT_LEN], // textContent / input value
    pub text_len: u8,
    pub bg_color: u32,
    pub fg_color: u32,
    pub layout: LayoutBox,
}

impl DomNode {
    pub const EMPTY: Self = Self {
        active: false,
        tag: HtmlTag::Unknown,
        display: DisplayMode::Block,
        input_kind: InputKind::Text,
        form_method: FormMethod::Get,
        parent_form_idx: -1,
        id: [0; DOM_ID_LEN],
        id_len: 0,
        name: [0; DOM_ID_LEN],
        name_len: 0,
        attr_uri: [0; DOM_ATTR_LEN],
        attr_uri_len: 0,
        text: [0; DOM_TEXT_LEN],
        text_len: 0,
        bg_color: 0xFF16_2033,
        fg_color: 0xFFF1_F5F9,
        layout: LayoutBox::ZERO,
    };

    #[inline]
    pub fn id_bytes(&self) -> &[u8] {
        &self.id[..(self.id_len as usize).min(DOM_ID_LEN)]
    }

    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..(self.name_len as usize).min(DOM_ID_LEN)]
    }

    #[inline]
    pub fn uri_bytes(&self) -> &[u8] {
        &self.attr_uri[..(self.attr_uri_len as usize).min(DOM_ATTR_LEN)]
    }

    #[inline]
    pub fn text_bytes(&self) -> &[u8] {
        &self.text[..(self.text_len as usize).min(DOM_TEXT_LEN)]
    }

    pub fn set_text(&mut self, data: &[u8]) {
        self.text.fill(0);
        let n = data.len().min(DOM_TEXT_LEN);
        self.text[..n].copy_from_slice(&data[..n]);
        self.text_len = n as u8;
    }

    pub fn push_input_char(&mut self, ch: u8) {
        if self.tag != HtmlTag::Input {
            return;
        }
        let len = self.text_len as usize;
        if len < DOM_TEXT_LEN {
            self.text[len] = ch;
            self.text_len = (len + 1) as u8;
        }
    }

    pub fn pop_input_char(&mut self) {
        if self.tag != HtmlTag::Input || self.text_len == 0 {
            return;
        }
        let len = (self.text_len as usize).saturating_sub(1);
        self.text[len] = 0;
        self.text_len = len as u8;
    }
}

#[derive(Copy, Clone)]
pub struct ScriptEntry {
    pub active: bool,
    pub is_external: bool,
    pub payload: [u8; SCRIPT_BUF_LEN],
    pub payload_len: u16,
}

impl ScriptEntry {
    pub const EMPTY: Self = Self {
        active: false,
        is_external: false,
        payload: [0; SCRIPT_BUF_LEN],
        payload_len: 0,
    };
}

pub struct FormHttpRequest {
    pub method: FormMethod,
    pub body: [u8; 256],
    pub body_len: usize,
    pub cookie_header: [u8; 128],
    pub cookie_len: usize,
    pub net_req: NetSocketRequest,
}

pub struct DomLayoutEngine {
    pub html_slot: Option<usize>,
    pub nodes: [DomNode; MAX_DOM_NODES],
    pub node_count: usize,
    pub scripts: [ScriptEntry; MAX_INLINE_SCRIPTS],
    pub script_count: usize,
    pub flex_gap: u32,
    pub dirty: bool,
    pub focused_input_idx: Option<usize>,
}

impl DomLayoutEngine {
    pub const fn new() -> Self {
        Self {
            html_slot: None,
            nodes: [DomNode::EMPTY; MAX_DOM_NODES],
            node_count: 0,
            scripts: [ScriptEntry::EMPTY; MAX_INLINE_SCRIPTS],
            script_count: 0,
            flex_gap: 8,
            dirty: false,
            focused_input_idx: None,
        }
    }

    /// Loads HTML into the `UserPageAllocator::HtmlDom` mmap page and parses DOM + `<script>`/`<style>`.
    pub fn load_html(&mut self, mem: &mut UserPageAllocator, html: &[u8]) -> usize {
        if self.html_slot.is_none() {
            if let Ok(slot) = mem.alloc_html_dom(html.len().max(4096)) {
                self.html_slot = Some(slot);
            }
        }
        if let Some(slot) = self.html_slot {
            let _ = mem.write_region(slot, 0, html);
        }
        self.node_count = 0;
        self.script_count = 0;
        self.parse_html(html);
        self.dirty = true;
        self.node_count
    }

    fn parse_html(&mut self, html: &[u8]) {
        let mut i = 0usize;
        let mut active_form: i16 = -1;
        while i < html.len() && self.node_count < MAX_DOM_NODES {
            let Some(lt_rel) = html[i..].iter().position(|&b| b == b'<') else {
                break;
            };
            let tag_start = i.saturating_add(lt_rel).saturating_add(1);
            if tag_start >= html.len() {
                break;
            }
            let Some(gt_rel) = html[tag_start..].iter().position(|&b| b == b'>') else {
                break;
            };
            let tag_end = tag_start.saturating_add(gt_rel);
            let inner = &html[tag_start..tag_end];
            i = tag_end.saturating_add(1);

            if inner.starts_with(b"/") {
                if starts_with_ci(&inner[1..], b"form") {
                    active_form = -1;
                }
                continue;
            }

            let tag = identify_tag(inner);
            if tag == HtmlTag::Unknown {
                continue;
            }

            if tag == HtmlTag::Script {
                let mut src_buf = [0u8; DOM_ATTR_LEN];
                let src_len = extract_attr(inner, b"src=", &mut src_buf);
                if src_len > 0 {
                    self.push_script(true, &src_buf[..src_len]);
                } else if let Some(close_rel) = crate::browser::find_ascii_ci(&html[i..], b"</script>") {
                    let body = &html[i..i.saturating_add(close_rel)];
                    self.push_script(false, body);
                    i = i.saturating_add(close_rel).saturating_add(9);
                }
                continue;
            }

            if tag == HtmlTag::Style {
                if let Some(close_rel) = crate::browser::find_ascii_ci(&html[i..], b"</style>") {
                    let css = &html[i..i.saturating_add(close_rel)];
                    if crate::browser::find_ascii_ci(css, b"display:flex").is_some()
                        || crate::browser::find_ascii_ci(css, b"display: flex").is_some()
                    {
                        self.flex_gap = 10;
                    }
                    i = i.saturating_add(close_rel).saturating_add(8);
                }
                continue;
            }

            let mut node = DomNode::EMPTY;
            node.active = true;
            node.tag = tag;
            node.parent_form_idx = active_form;
            node.id_len = extract_attr(inner, b"id=", &mut node.id) as u8;
            node.name_len = extract_attr(inner, b"name=", &mut node.name) as u8;

            if tag == HtmlTag::Form {
                node.attr_uri_len = extract_attr(inner, b"action=", &mut node.attr_uri) as u8;
                let mut m_buf = [0u8; 16];
                let m_len = extract_attr(inner, b"method=", &mut m_buf);
                if m_len > 0 && eq_ci(&m_buf[..m_len], b"post") {
                    node.form_method = FormMethod::Post;
                }
                active_form = self.node_count as i16;
            } else if tag == HtmlTag::Input {
                let mut t_buf = [0u8; 16];
                let t_len = extract_attr(inner, b"type=", &mut t_buf);
                if t_len > 0 && eq_ci(&t_buf[..t_len], b"password") {
                    node.input_kind = InputKind::Password;
                } else if t_len > 0 && eq_ci(&t_buf[..t_len], b"submit") {
                    node.input_kind = InputKind::Submit;
                }
                let mut val_buf = [0u8; DOM_TEXT_LEN];
                let vl = extract_attr(inner, b"value=", &mut val_buf);
                if vl > 0 {
                    node.set_text(&val_buf[..vl]);
                } else {
                    let pl = extract_attr(inner, b"placeholder=", &mut val_buf);
                    if pl > 0 {
                        node.set_text(&val_buf[..pl]);
                    }
                }
            } else if tag == HtmlTag::Anchor {
                node.attr_uri_len = extract_attr(inner, b"href=", &mut node.attr_uri) as u8;
            } else if tag == HtmlTag::Img {
                node.attr_uri_len = extract_attr(inner, b"src=", &mut node.attr_uri) as u8;
            } else if tag == HtmlTag::Div {
                let mut style_buf = [0u8; DOM_ATTR_LEN];
                let sl = extract_attr(inner, b"style=", &mut style_buf);
                if sl > 0 && crate::browser::find_ascii_ci(&style_buf[..sl], b"flex").is_some() {
                    node.display = DisplayMode::FlexRow;
                }
            }

            if !matches!(tag, HtmlTag::Input | HtmlTag::Img) {
                if let Some(next_lt) = html[i..].iter().position(|&b| b == b'<') {
                    let txt = &html[i..i.saturating_add(next_lt)];
                    let trimmed = trim_ws(txt);
                    if !trimmed.is_empty() {
                        node.set_text(trimmed);
                    }
                }
            }

            self.nodes[self.node_count] = node;
            self.node_count += 1;
        }
    }

    fn push_script(&mut self, is_external: bool, payload: &[u8]) {
        if self.script_count >= MAX_INLINE_SCRIPTS {
            return;
        }
        let mut s = ScriptEntry::EMPTY;
        s.active = true;
        s.is_external = is_external;
        let pl = payload.len().min(SCRIPT_BUF_LEN);
        s.payload[..pl].copy_from_slice(&payload[..pl]);
        s.payload_len = pl as u16;
        self.scripts[self.script_count] = s;
        self.script_count += 1;
    }

    /// Runs all parsed `<script>` blocks inside `js_engine::JsRuntime` and applies DOM patches.
    pub fn execute_dom_scripts(&mut self, js: &mut JsRuntime, mem: &mut UserPageAllocator) -> u32 {
        let mut ran = 0u32;
        let mut idx = 0usize;
        while idx < self.script_count {
            let s = &self.scripts[idx];
            if s.active {
                let data = &s.payload[..(s.payload_len as usize).min(SCRIPT_BUF_LEN)];
                if s.is_external {
                    let _ = js.build_fetch_request(data, b"GET", false);
                } else {
                    ran = ran.saturating_add(js.eval_script(mem, data));
                }
            }
            idx += 1;
        }

        // Apply queued DOM mutations (innerHTML / textContent) back onto matching nodes
        let mut p = 0usize;
        while p < js.patch_count {
            let patch = js.dom_patches[p];
            if patch.active && matches!(patch.kind, DomPatchKind::InnerHtml | DomPatchKind::TextContent) {
                let sel = &patch.selector[..(patch.selector_len as usize).min(DOM_ID_LEN)];
                let val = &patch.payload[..(patch.payload_len as usize).min(DOM_TEXT_LEN)];
                let mut n = 0usize;
                while n < self.node_count {
                    if self.nodes[n].id_bytes() == sel {
                        self.nodes[n].set_text(val);
                        self.dirty = true;
                    }
                    n += 1;
                }
            }
            p += 1;
        }
        js.patch_count = 0;
        ran
    }

    /// Computes simple CSS box & flex layout positions for all parsed DOM nodes.
    pub fn compute_layout(&mut self, viewport_w: u32, _viewport_h: u32) {
        let pad_x: u32 = 16;
        let max_w = viewport_w.saturating_sub(pad_x.saturating_mul(2)).max(64);
        let mut cursor_y: u32 = 8;
        let mut cursor_x: u32 = pad_x;
        let mut in_flex_row = false;

        let mut i = 0usize;
        while i < self.node_count {
            let node = &mut self.nodes[i];
            if !node.active || node.display == DisplayMode::None {
                i += 1;
                continue;
            }
            match node.tag {
                HtmlTag::Div => {
                    in_flex_row = node.display == DisplayMode::FlexRow;
                    cursor_x = pad_x;
                    let h = 28u32;
                    node.layout = LayoutBox { x: pad_x, y: cursor_y, w: max_w, h };
                    cursor_y = cursor_y.saturating_add(h).saturating_add(self.flex_gap);
                }
                HtmlTag::Form => {
                    in_flex_row = false;
                    cursor_x = pad_x;
                    let h = 24u32;
                    node.layout = LayoutBox { x: pad_x, y: cursor_y, w: max_w, h };
                    cursor_y = cursor_y.saturating_add(h).saturating_add(4);
                }
                HtmlTag::Input => {
                    let w = 220u32.min(max_w);
                    let h = 28u32;
                    node.layout = LayoutBox { x: cursor_x, y: cursor_y, w, h };
                    if in_flex_row {
                        cursor_x = cursor_x.saturating_add(w).saturating_add(self.flex_gap);
                    } else {
                        cursor_y = cursor_y.saturating_add(h).saturating_add(6);
                    }
                }
                HtmlTag::Button => {
                    let w = 120u32.min(max_w);
                    let h = 28u32;
                    node.layout = LayoutBox { x: cursor_x, y: cursor_y, w, h };
                    if in_flex_row {
                        cursor_x = cursor_x.saturating_add(w).saturating_add(self.flex_gap);
                    } else {
                        cursor_y = cursor_y.saturating_add(h).saturating_add(6);
                    }
                }
                HtmlTag::Anchor => {
                    let w = 180u32.min(max_w);
                    let h = 20u32;
                    node.layout = LayoutBox { x: pad_x, y: cursor_y, w, h };
                    cursor_y = cursor_y.saturating_add(h).saturating_add(4);
                }
                HtmlTag::Img => {
                    let w = 160u32.min(max_w);
                    let h = 80u32;
                    node.layout = LayoutBox { x: pad_x, y: cursor_y, w, h };
                    cursor_y = cursor_y.saturating_add(h).saturating_add(6);
                }
                _ => {}
            }
            i += 1;
        }
    }

    pub fn hit_test(&self, px: u32, py: u32) -> Option<usize> {
        let mut i = 0usize;
        while i < self.node_count {
            let l = &self.nodes[i].layout;
            if self.nodes[i].active
                && px >= l.x
                && px < l.x.saturating_add(l.w)
                && py >= l.y
                && py < l.y.saturating_add(l.h)
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Builds a `GET` or `POST` form submission request carrying persistent `Cookie:` headers.
    pub fn build_form_submit_request(
        &self,
        form_idx: usize,
        js: &JsRuntime,
        mem: &UserPageAllocator,
    ) -> Option<FormHttpRequest> {
        if form_idx >= self.node_count || self.nodes[form_idx].tag != HtmlTag::Form {
            return None;
        }
        let form = &self.nodes[form_idx];
        let mut body = [0u8; 256];
        let mut bpos = 0usize;
        let mut first = true;

        let mut i = 0usize;
        while i < self.node_count {
            let n = &self.nodes[i];
            if n.active && n.tag == HtmlTag::Input && n.parent_form_idx == (form_idx as i16) && n.name_len > 0 {
                if !first && bpos < body.len() {
                    body[bpos] = b'&';
                    bpos += 1;
                }
                bpos = append_bytes(&mut body, bpos, n.name_bytes());
                bpos = append_bytes(&mut body, bpos, b"=");
                bpos = append_bytes(&mut body, bpos, n.text_bytes());
                first = false;
            }
            i += 1;
        }

        let mut cookie_header = [0u8; 128];
        let cookie_len = js.get_cookies(mem, &mut cookie_header);

        let mut req = NetSocketRequest::new(NetSocketOp::HttpFetch);
        req.proto = NetProto::Tls13 as u8;
        req.tls_version = 13;
        req.alpn_proto = 2; // HTTP/2
        req.port = 443;
        req.dns_ipv4 = [1, 1, 1, 1];
        let uri = form.uri_bytes();
        let after_scheme = if let Some(p) = crate::browser::find_ascii_ci(uri, b"://") {
            &uri[p.saturating_add(3)..]
        } else {
            uri
        };
        let (host, path) = if let Some(sl) = after_scheme.iter().position(|&b| b == b'/') {
            (&after_scheme[..sl], &after_scheme[sl..])
        } else {
            (after_scheme, b"/".as_slice())
        };
        req.set_host(host);
        req.set_path(path);

        Some(FormHttpRequest {
            method: form.form_method,
            body,
            body_len: bpos,
            cookie_header,
            cookie_len,
            net_req: req,
        })
    }

    /// Renders laid-out DOM nodes onto `AsutraCommandRing` / `SurfaceGrant` canvas.
    pub fn render_dom_to_ring(
        &mut self,
        ring: &AsutraCommandRing,
        ring_cap_handle: u64,
        origin_x: i32,
        origin_y: i32,
        viewport_w: u32,
        viewport_h: u32,
    ) {
        self.compute_layout(viewport_w, viewport_h);
        let mut i = 0usize;
        while i < self.node_count {
            let n = &self.nodes[i];
            if !n.active {
                i += 1;
                continue;
            }
            let x = origin_x.saturating_add(n.layout.x as i32);
            let y = origin_y.saturating_add(n.layout.y as i32);
            let (bg, border) = match n.tag {
                HtmlTag::Button => (0xFF25_63EB, 0xFF60_A5FA),
                HtmlTag::Input => (0xFF0B_0F19, 0xFF47_5569),
                HtmlTag::Img => (0xFF1E_293B, 0xFF38_BDF8),
                HtmlTag::Anchor => (0xFF0F_172A, 0xFF38_BDF8),
                _ => (n.bg_color, 0xFF33_4155),
            };
            let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
                x, y, n.layout.w, n.layout.h, bg, border, 0, 4, 240,
            ));
            let label = if n.tag == HtmlTag::Input && n.input_kind == InputKind::Password && n.text_len > 0 {
                b"********".as_slice()
            } else if n.text_len > 0 {
                n.text_bytes()
            } else {
                match n.tag {
                    HtmlTag::Img => b"[IMG]".as_slice(),
                    HtmlTag::Button => b"Submit".as_slice(),
                    _ => b"".as_slice(),
                }
            };
            if !label.is_empty() {
                let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                    x.saturating_add(8),
                    y.saturating_add(8),
                    n.fg_color,
                    1,
                    label,
                ));
            }
            i += 1;
        }
        self.dirty = false;
        let _ = sys_gpu_submit(ring_cap_handle);
    }
}

fn identify_tag(inner: &[u8]) -> HtmlTag {
    let t = trim_ws(inner);
    if starts_with_ci(t, b"script") { HtmlTag::Script }
    else if starts_with_ci(t, b"style") { HtmlTag::Style }
    else if starts_with_ci(t, b"form") { HtmlTag::Form }
    else if starts_with_ci(t, b"input") { HtmlTag::Input }
    else if starts_with_ci(t, b"button") { HtmlTag::Button }
    else if starts_with_ci(t, b"a ") || eq_ci(t, b"a") { HtmlTag::Anchor }
    else if starts_with_ci(t, b"div") { HtmlTag::Div }
    else if starts_with_ci(t, b"img") { HtmlTag::Img }
    else { HtmlTag::Unknown }
}

fn extract_attr(tag_inner: &[u8], key_eq: &[u8], out: &mut [u8]) -> usize {
    let Some(pos) = crate::browser::find_ascii_ci(tag_inner, key_eq) else {
        return 0;
    };
    let mut s = pos.saturating_add(key_eq.len());
    if s >= tag_inner.len() {
        return 0;
    }
    let quote = if tag_inner[s] == b'"' || tag_inner[s] == b'\'' {
        let q = tag_inner[s];
        s = s.saturating_add(1);
        Some(q)
    } else {
        None
    };
    let mut e = s;
    while e < tag_inner.len() {
        let b = tag_inner[e];
        if let Some(q) = quote {
            if b == q {
                break;
            }
        } else if b.is_ascii_whitespace() || b == b'/' {
            break;
        }
        e += 1;
    }
    let n = e.saturating_sub(s).min(out.len());
    out[..n].copy_from_slice(&tag_inner[s..s.saturating_add(n)]);
    n
}

fn trim_ws(bytes: &[u8]) -> &[u8] {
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

fn starts_with_ci(hay: &[u8], prefix: &[u8]) -> bool {
    if hay.len() < prefix.len() {
        return false;
    }
    eq_ci(&hay[..prefix.len()], prefix)
}

fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

fn append_bytes(out: &mut [u8], pos: usize, src: &[u8]) -> usize {
    let rem = out.len().saturating_sub(pos);
    let n = src.len().min(rem);
    out[pos..pos.saturating_add(n)].copy_from_slice(&src[..n]);
    pos.saturating_add(n)
}
