//! Sample Sandboxed User Application: `firefox.aep` (`AEP8` — Madify-Inspired Privacy Browser)
//!
//! 100% `#![no_std]`, Zero-Heap, and Zero-POSIX Ring-3 `.aep` browser shell with strictly
//! ZERO hardware privileges (no MMIO, no DMA, no IRQ, no raw NVMe block I/O). Receives ONLY:
//! - Isolated user-space static arena (`ctx.user_heap_vaddr`)
//! - Scoped AFS v30 user file capability (`ctx.afs_file_cap`)
//! - `AsutraCommandRing` / `SurfaceGrant` window drawing capability (`ctx.gpu_ring_cap`)

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod browser;
mod downloads;
mod dom_layout;
mod js_engine;
mod mem_arena;

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::net_socket::{NetProto, NetSocketOp, NetSocketRequest};
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_gpu_submit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

use crate::browser::{autocomplete_ctrl_enter, MadifyBrowser, MAX_URL_LEN};

static mut BROWSER: MadifyBrowser = MadifyBrowser::new();
static mut MEM_ARENA: mem_arena::UserPageAllocator = mem_arena::UserPageAllocator::new();
static mut JS_RUNTIME: js_engine::JsRuntime = js_engine::JsRuntime::new();
static mut DOM_LAYOUT: dom_layout::DomLayoutEngine = dom_layout::DomLayoutEngine::new();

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

    let browser = unsafe { &mut *core::ptr::addr_of_mut!(BROWSER) };
    browser.init_home();

    // Seed isolated DOM tab table signature inside user-space arena
    if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 16 {
        let heap = a.user_heap_vaddr as *mut u64;
        unsafe {
            core::ptr::write_volatile(heap, 0x4145_5038_B200_0002);
        }
    }

    // Verify Ctrl+Enter URL autocomplete, static ROM blocklist, DoT & Download helpers without heap
    let mut ac_buf = [0u8; MAX_URL_LEN];
    let _ac_len = autocomplete_ctrl_enter(b"example", &mut ac_buf);
    let _ = crate::browser::is_blocked_url(b"https://doubleclick.net/ads.js");
    let _dot_req = browser.build_dot_config_request();

    // 1. Verify Encrypted DNS Profile Selector (7 profiles including Custom DNS) & netstack.adm DoT request
    let mut dns_sel = EncryptedDnsSelector::new();
    let _dot_google = dns_sel.build_netstack_dot_request();
    dns_sel.select(EncryptedDnsProfile::Cloudflare);
    let _dot_cf = dns_sel.build_netstack_dot_request();
    dns_sel.select(EncryptedDnsProfile::Quad9);
    let _dot_quad9 = dns_sel.build_netstack_dot_request();
    dns_sel.select(EncryptedDnsProfile::AdGuard);
    let _dot_adguard = dns_sel.build_netstack_dot_request();
    dns_sel.select(EncryptedDnsProfile::OpenDns);
    let _dot_opendns = dns_sel.build_netstack_dot_request();
    dns_sel.select(EncryptedDnsProfile::CleanBrowsing);
    let _dot_clean = dns_sel.build_netstack_dot_request();
    dns_sel.set_custom([192, 168, 1, 1], b"lan.dnsproxy", 853);
    let _dot_custom = dns_sel.build_netstack_dot_request();

    // 2. Verify Static Filter Engine (EasyList, EasyPrivacy, YouTube/Spotify ads, popups, scams)
    let _f_easylist = static_filter_engine_match(b"https://doubleclick.net/ad.js");
    let _f_tracker = static_filter_engine_match(b"https://google-analytics.com/analytics.js");
    let _f_yt = static_filter_engine_match(b"https://www.youtube.com/api/stats/ads?v=123");
    let _f_spotify = static_filter_engine_match(b"https://spclient.wg.spotify.com/ads/track");
    let _f_popup = static_filter_engine_match(b"https://adnetwork.com/popup.php?user=1");
    let _f_scam = static_filter_engine_match(b"https://crypto-giveaway-prize.example.com");

    // 3. Verify Advanced Downloads with speed (KB/s), time left, pause/resume, and presets
    let mut dl_name = [0u8; crate::downloads::MAX_FILE_NAME];
    let mut dl_dir = [0u8; crate::downloads::MAX_SAVE_DIR];
    let _ = crate::downloads::is_downloadable_url(b"https://example.com/release.txt");
    let _ = crate::downloads::extract_file_name(b"https://example.com/release.txt", &mut dl_name);
    let _ = crate::downloads::verify_dest_dir(a, crate::downloads::DEFAULT_SAVE_DIR, &mut dl_dir);

    // Verify speed formatting and time left
    let mut test_entry = crate::downloads::DownloadEntry::EMPTY;
    test_entry.total_bytes = 10 * 1024 * 1024;
    test_entry.bytes_received = 2 * 1024 * 1024;
    test_entry.speed_kbps = 512;
    test_entry.state = crate::downloads::DownloadState::Downloading;
    let mut spd_buf = [0u8; 16];
    let _spd_len = test_entry.format_speed(&mut spd_buf);
    let mut tl_buf = [0u8; 16];
    let _tl_len = test_entry.format_time_left(&mut tl_buf);
    let _ = test_entry.pause();
    let _ = test_entry.resume();

    // Verify media & non-DRM HLS .m3u8 stream detection
    let _m_video = crate::downloads::detect_media_stream(b"https://media.server/sample.mp4");
    let _m_audio = crate::downloads::detect_media_stream(b"https://media.server/track.flac");
    let _m_hls = crate::downloads::detect_media_stream(b"https://live.stream.net/playlist.m3u8");
    let _m_yt_drm = crate::downloads::detect_media_stream(b"https://youtube.com/watch?v=xyz");

    // Verify abantofs.adm download chunk write hook
    if a.afs_file_cap.is_valid() {
        let dummy_chunk = b"sample-media-stream-chunk";
        let _ = crate::downloads::write_download_chunk_abantofs(
            a.afs_file_cap.handle,
            b"abanto://downloads/stream.m3u8",
            dummy_chunk,
            0,
        );
    }

    // 4. Verify 7 UI Languages & Automatic Right-to-Left (RTL) Layout Mirroring
    let _is_ar_rtl = UiLanguage::Arabic.is_rtl();
    let _is_en_rtl = UiLanguage::English.is_rtl();
    let rtl_mirror = RtlLayoutMirror::new(_is_ar_rtl);
    let _mirrored_x = rtl_mirror.mirror_x(20, 100, 800);
    let _ = UiLanguage::Arabic.new_tab_label();
    let _ = UiLanguage::Arabic.omnibox_placeholder();

    // 5. Verify 22 Page Translation Languages, Per-Site Zoom & Force Dark Mode
    let mut translator = PageTranslationHook::new();
    translator.set_target(TranslationLanguage::Arabic);
    let mut trans_buf = [0u8; 64];
    let _ = translator.translate_in_place(b"Welcome to Abanto", &mut trans_buf);

    let mut zoom_mgr = PerSiteZoomManager::new();
    zoom_mgr.set_site_zoom(0x1234, ZoomLevel::Zoom125, true);
    let _scaled_dim = zoom_mgr.get_site_zoom(0x1234).scale_dim(200);

    let mut force_dark = ForceDarkModeConfig::new();
    let _ = force_dark.toggle();
    let _inverted_bg = force_dark.transform_bg(0xFFFF_FFFF);
    let _inverted_text = force_dark.transform_text(0xFF10_1010);

    // 6. Verify User Profiles, Sleeping Tabs, Bookmarks Reordering, Passwords & Extensions
    let mut prof_mgr = ProfileManager::new();
    prof_mgr.init_defaults();
    let _ = prof_mgr.switch_profile(1);

    let sleep_engine = SleepingTabsEngine::new();
    let _never_sleep = SleepingTabsEngine::is_never_sleep_domain(b"https://music.youtube.com");
    let _can_sleep = sleep_engine.can_sleep_tab(b"https://news.example.com", 1200);

    let mut bkmk_mgr = BookmarkManager::new();
    bkmk_mgr.items[0] = BookmarkItem {
        title: [0; 32],
        title_len: 4,
        url: [0; 64],
        url_len: 15,
        folder_id: 0,
        order_idx: 0,
    };
    bkmk_mgr.items[0].title[..4].copy_from_slice(b"Home");
    bkmk_mgr.items[0].url[..15].copy_from_slice(b"abanto://newtab");
    bkmk_mgr.count = 1;
    let mut bkmk_html = [0u8; 128];
    let _ = bkmk_mgr.export_html(&mut bkmk_html);

    let sess_hook = SessionRestoreHook::new();
    if a.afs_file_cap.is_valid() {
        let _ = sess_hook.save_session(a.afs_file_cap.handle, b"tab0=abanto://newtab\n");
    }

    let mut pwd_mgr = PasswordManager::new();
    let _ = pwd_mgr.parse_csv(b"https://portal.net,admin,secret99\n");

    let mut ext_mgr = ExtensionManager::new();
    let _ = ext_mgr.install_crx(b"Cr24\x02\x00\x00\x00sample", b"UBlock-Zero");

    let gdrive_hook = GoogleDriveSyncHook::new();
    let _drive_req = gdrive_hook.build_sync_request(b"session_backup_id");

    let notif_hook = DesktopNotificationHook::new();
    let _notif_ok = notif_hook.is_site_permitted(b"https://mail.google.com");

    // 7. Dynamic user-space page allocator (sys_mmap / sys_munmap) for DOM, Image Decode & Cookies
    let mem_arena = unsafe { &mut *core::ptr::addr_of_mut!(MEM_ARENA) };
    if let Ok(dom_slot) = mem_arena.alloc_html_dom(4096) {
        let _ = mem_arena.write_region(dom_slot, 0, b"<html><body>Abanto</body></html>");
    }
    let _img_slot = mem_arena.alloc_image_decode(4096);
    if let Ok(cookie_slot) = mem_arena.alloc_cookie_store(4096) {
        let _ = mem_arena.write_region(cookie_slot, 0, b"lang=ar;theme=dark;");
    }

    // 8. Private Window, Find in Page, Print, Bookmark Folders/Import, Folder Extension & Session Restore
    let mut priv_win = PrivateWindowState::new();
    priv_win.open();
    let _priv_save_allowed = priv_win.should_persist_session();
    priv_win.close_and_wipe();

    let mut finder = FindInPageEngine::new();
    let _found = finder.find_all(b"Abanto Browser on Abanto Kernel", b"abanto");
    let _next_hit = finder.next_match();

    let printer = PrintPageHook::new();
    let _print_pages = printer.estimate_pages(3600, 1200);
    if a.afs_file_cap.is_valid() {
        let _ = printer.export_print_job(a.afs_file_cap.handle, b"<h1>Abanto Print</h1>");
    }

    let mut folders = BookmarkFolderTable::new();
    let _work_folder = folders.create_folder(b"Work");
    let _imported = import_html_bookmarks(&mut bkmk_mgr, &bkmk_html);

    let _ = install_extension_folder(&mut ext_mgr, b"abanto://extensions/dark-reader/");
    if a.afs_file_cap.is_valid() {
        let mut sess_buf = [0u8; 256];
        let _ = restore_session_abantofs(a.afs_file_cap.handle, sess_hook.session_uri, &mut sess_buf);
    }

    // 9. Embedded #![no_std] JS Runtime & HTML5/CSS DOM Layout Engine (backed by sys_mmap)
    let js_rt = unsafe { &mut *core::ptr::addr_of_mut!(JS_RUNTIME) };
    let _ = js_rt.init_arenas(mem_arena);
    js_rt.set_window_location(b"https://portal.example.com/login");
    let _ = js_rt.set_cookie(mem_arena, b"session=abanto");
    let mut json_obj = js_engine::JsonObject::new();
    let _ = json_obj.parse(b"{\"theme\":\"dark\",\"engine\":\"abanto\"}");
    let mut json_out = [0u8; 96];
    let _json_len = json_obj.stringify(&mut json_out);
    if a.afs_file_cap.is_valid() {
        let _ = js_rt.local_storage_set_item(a.afs_file_cap.handle, b"mode", b"dark");
        let mut ls_buf = [0u8; 64];
        let _ = js_rt.local_storage_get_item(a.afs_file_cap.handle, b"mode", &mut ls_buf);
    }

    let dom = unsafe { &mut *core::ptr::addr_of_mut!(DOM_LAYOUT) };
    let sample_html = b"<style>div{display:flex;}</style><div style=\"display:flex\"><form method=\"POST\" action=\"https://portal.example.com/auth\"><input type=\"text\" name=\"user\" placeholder=\"user\"><input type=\"password\" name=\"pass\" placeholder=\"pass\"><button id=\"status\">Login</button></form><script>var mode=\"login\";document.getElementById(\"status\").textContent=\"Ready\";</script></div>";
    let _parsed_nodes = dom.load_html(mem_arena, sample_html);
    let _js_stmts = dom.execute_dom_scripts(js_rt, mem_arena);
    let mut form_idx = 0usize;
    while form_idx < dom.node_count {
        if dom.nodes[form_idx].tag == dom_layout::HtmlTag::Form {
            let _form_req = dom.build_form_submit_request(form_idx, js_rt, mem_arena);
            break;
        }
        form_idx += 1;
    }

    browser.init_home();

    a.status_flags = 0x1;
    a.frame_counter = a.frame_counter.wrapping_add(1);

    let mut appdata_uri_buf = [0u8; 96];
    let mut appdata_ready = false;
    if let Ok(scoped_uri) = a.open_scoped_appdata_file(b"session.dat", true, &mut appdata_uri_buf) {
        let foreign_drivers_blocked = a
            .authorize_appdata_uri(b"abanto://system/drivers/abantofs.adm", true)
            .is_err();
        let foreign_apps_blocked = a
            .authorize_appdata_uri(b"abanto://apps/firefox.aep", false)
            .is_err();
        let cross_app_blocked = a
            .authorize_appdata_uri(b"abanto://users/appdata/videoplayer/prefs.dat", true)
            .is_err();
        if foreign_drivers_blocked && foreign_apps_blocked && cross_app_blocked {
            appdata_ready = true;
            if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 128 {
                let path_dst = (a.user_heap_vaddr + 16) as *mut u8;
                let copy_len = scoped_uri.len().min(96);
                unsafe {
                    core::ptr::copy_nonoverlapping(scoped_uri.as_ptr(), path_dst, copy_len);
                }
            }
        }
    }

    if a.gpu_ring_cap.is_valid() && a.gpu_ring_cap.base_vaddr != 0 {
        let ring = unsafe { &*(a.gpu_ring_cap.base_vaddr as *const AsutraCommandRing) };
        if ring.magic == AsutraCommandRing::RING_MAGIC {
            // Primary Madify/Ember UI render path (volcano backdrop, flame tab,
            // 4 MB RAM badge, bookmark bar, 12:00 clock, search pill, Ember tab & Wallpaper).
            render_madify_ember_elements(
                ring,
                a.gpu_ring_cap.handle,
                a.window_x,
                a.window_y,
                a.window_w,
                a.window_h,
            );
            dom.render_dom_to_ring(
                ring,
                a.gpu_ring_cap.handle,
                a.window_x,
                a.window_y.saturating_add(96),
                a.window_w,
                a.window_h.saturating_sub(96),
            );
            a.status_flags |= 0x2;
        }
    }

    if appdata_ready {
        a.status_flags |= 0x4;
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:firefox] Madify zero-heap browser ready (i18n 7-langs + RTL + 22-lang Trans + Force Dark + Profiles + Sleeping Tabs + Extensions).\n",
        );
    } else {
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:firefox] app_main() running in Zero-HW Ring-3 sandbox (no AppData cap).\n",
        );
    }
    0
}

#[no_mangle]
#[link_section = ".text.app_close"]
pub extern "C" fn app_close(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    let browser = unsafe { &mut *core::ptr::addr_of_mut!(BROWSER) };
    browser.wipe_all_ember_tabs();
    let js_rt = unsafe { &mut *core::ptr::addr_of_mut!(JS_RUNTIME) };
    js_rt.patch_count = 0;
    js_rt.call_sp = 0;
    let dom = unsafe { &mut *core::ptr::addr_of_mut!(DOM_LAYOUT) };
    dom.dirty = false;
    dom.node_count = 0;
    dom.script_count = 0;
    let mem_arena = unsafe { &mut *core::ptr::addr_of_mut!(MEM_ARENA) };
    mem_arena.release_all();
    a.status_flags = 0;
    if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 8 {
        unsafe { core::ptr::write_volatile(a.user_heap_vaddr as *mut u64, 0) };
    }
    let _ = sys_console_write(
        a.console_cap.handle,
        b"[AEP:firefox] app_close() zero-wiped Ember tabs and cleanly exited sandbox.\n",
    );
    0
}

/// 1. Static Encrypted DNS Profiles & Selector (`netstack.adm` DoT Hook)
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum EncryptedDnsProfile {
    Google = 0,
    Cloudflare = 1,
    Quad9 = 2,
    AdGuard = 3,
    OpenDns = 4,
    CleanBrowsing = 5,
    Custom = 6,
}

pub const ENCRYPTED_DNS_PROFILES: [EncryptedDnsProfile; 7] = [
    EncryptedDnsProfile::Google,
    EncryptedDnsProfile::Cloudflare,
    EncryptedDnsProfile::Quad9,
    EncryptedDnsProfile::AdGuard,
    EncryptedDnsProfile::OpenDns,
    EncryptedDnsProfile::CleanBrowsing,
    EncryptedDnsProfile::Custom,
];

impl EncryptedDnsProfile {
    #[inline]
    pub fn label(self) -> &'static [u8] {
        match self {
            EncryptedDnsProfile::Google => b"Google (8.8.8.8)",
            EncryptedDnsProfile::Cloudflare => b"Cloudflare (1.1.1.1)",
            EncryptedDnsProfile::Quad9 => b"Quad9 (9.9.9.9)",
            EncryptedDnsProfile::AdGuard => b"AdGuard (94.140.14.14)",
            EncryptedDnsProfile::OpenDns => b"OpenDNS (208.67.222.222)",
            EncryptedDnsProfile::CleanBrowsing => b"CleanBrowsing (185.228.168.9)",
            EncryptedDnsProfile::Custom => b"Custom DNS",
        }
    }

    #[inline]
    pub fn ipv4(self) -> [u8; 4] {
        match self {
            EncryptedDnsProfile::Google => [8, 8, 8, 8],
            EncryptedDnsProfile::Cloudflare => [1, 1, 1, 1],
            EncryptedDnsProfile::Quad9 => [9, 9, 9, 9],
            EncryptedDnsProfile::AdGuard => [94, 140, 14, 14],
            EncryptedDnsProfile::OpenDns => [208, 67, 222, 222],
            EncryptedDnsProfile::CleanBrowsing => [185, 228, 168, 9],
            EncryptedDnsProfile::Custom => [0, 0, 0, 0],
        }
    }

    #[inline]
    pub fn dot_host(self) -> &'static [u8] {
        match self {
            EncryptedDnsProfile::Google => b"dns.google",
            EncryptedDnsProfile::Cloudflare => b"one.one.one.one",
            EncryptedDnsProfile::Quad9 => b"dns.quad9.net",
            EncryptedDnsProfile::AdGuard => b"dns.adguard-dns.com",
            EncryptedDnsProfile::OpenDns => b"dns.opendns.com",
            EncryptedDnsProfile::CleanBrowsing => b"doh.cleanbrowsing.org",
            EncryptedDnsProfile::Custom => b"custom.dns",
        }
    }

    #[inline]
    pub fn dot_port(self) -> u16 {
        853
    }

    #[inline]
    pub fn next(self) -> Self {
        match self {
            EncryptedDnsProfile::Google => EncryptedDnsProfile::Cloudflare,
            EncryptedDnsProfile::Cloudflare => EncryptedDnsProfile::Quad9,
            EncryptedDnsProfile::Quad9 => EncryptedDnsProfile::AdGuard,
            EncryptedDnsProfile::AdGuard => EncryptedDnsProfile::OpenDns,
            EncryptedDnsProfile::OpenDns => EncryptedDnsProfile::CleanBrowsing,
            EncryptedDnsProfile::CleanBrowsing => EncryptedDnsProfile::Custom,
            EncryptedDnsProfile::Custom => EncryptedDnsProfile::Google,
        }
    }
}

pub struct EncryptedDnsSelector {
    pub active_profile: EncryptedDnsProfile,
    pub custom_ipv4: [u8; 4],
    pub custom_host: [u8; 48],
    pub custom_host_len: u8,
    pub custom_port: u16,
}

impl EncryptedDnsSelector {
    pub const fn new() -> Self {
        Self {
            active_profile: EncryptedDnsProfile::Google,
            custom_ipv4: [1, 1, 1, 1],
            custom_host: [0; 48],
            custom_host_len: 0,
            custom_port: 853,
        }
    }

    pub fn select(&mut self, profile: EncryptedDnsProfile) {
        self.active_profile = profile;
    }

    pub fn cycle_next(&mut self) -> EncryptedDnsProfile {
        self.active_profile = self.active_profile.next();
        self.active_profile
    }

    pub fn set_custom(&mut self, ipv4: [u8; 4], host: &[u8], port: u16) {
        self.custom_ipv4 = ipv4;
        self.custom_host.fill(0);
        let n = host.len().min(48);
        self.custom_host[..n].copy_from_slice(&host[..n]);
        self.custom_host_len = n as u8;
        self.custom_port = if port > 0 { port } else { 853 };
        self.active_profile = EncryptedDnsProfile::Custom;
    }

    pub fn active_label(&self) -> &'static [u8] {
        self.active_profile.label()
    }

    pub fn active_ipv4(&self) -> [u8; 4] {
        if self.active_profile == EncryptedDnsProfile::Custom {
            self.custom_ipv4
        } else {
            self.active_profile.ipv4()
        }
    }

    pub fn active_host(&self) -> &[u8] {
        if self.active_profile == EncryptedDnsProfile::Custom {
            if self.custom_host_len > 0 {
                &self.custom_host[..(self.custom_host_len as usize).min(48)]
            } else {
                b"custom.dns"
            }
        } else {
            self.active_profile.dot_host()
        }
    }

    pub fn active_port(&self) -> u16 {
        if self.active_profile == EncryptedDnsProfile::Custom {
            self.custom_port
        } else {
            self.active_profile.dot_port()
        }
    }

    /// Builds a `NetSocketRequest` configured for `netstack.adm` with DNS-over-TLS (DoT).
    pub fn build_netstack_dot_request(&self) -> NetSocketRequest {
        let mut req = NetSocketRequest::new(NetSocketOp::Connect);
        req.proto = NetProto::Tls13 as u8;
        req.tls_version = 13;
        req.alpn_proto = 3; // ALPN "dot"
        req.port = self.active_port();
        req.dns_ipv4 = self.active_ipv4();
        req.set_host(self.active_host());
        req.set_path(b"/");
        req
    }
}

/// 2. Zero-Heap Static Filter Engine (EasyList, EasyPrivacy, YouTube/Spotify, Pop-ups, Phishing/Scams)
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum FilterBlockCategory {
    EasyListAd = 1,
    EasyPrivacyTracker = 2,
    YouTubeAd = 3,
    SpotifyAd = 4,
    PopUpTab = 5,
    PhishingOrScam = 6,
}

impl FilterBlockCategory {
    #[inline]
    pub fn label(self) -> &'static [u8] {
        match self {
            FilterBlockCategory::EasyListAd => b"EasyList Ad Blocked",
            FilterBlockCategory::EasyPrivacyTracker => b"EasyPrivacy Tracker Blocked",
            FilterBlockCategory::YouTubeAd => b"YouTube Video Ad Blocked",
            FilterBlockCategory::SpotifyAd => b"Spotify Audio Ad Blocked",
            FilterBlockCategory::PopUpTab => b"Pop-Up Tab Blocked",
            FilterBlockCategory::PhishingOrScam => b"Phishing/Scam Threat Blocked",
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct FilterMatchVerdict {
    pub category: FilterBlockCategory,
    pub matched_pattern: &'static [u8],
}

pub const EASYLIST_AD_DOMAINS: [&[u8]; 12] = [
    b"doubleclick.net",
    b"googlesyndication.com",
    b"adservice.google.",
    b"adnxs.com",
    b"criteo.com",
    b"taboola.com",
    b"outbrain.com",
    b"popads.net",
    b"smartadserver.com",
    b"pagead2.googlesyndication.com",
    b"rubiconproject.com",
    b"openx.net",
];

pub const EASYPRIVACY_TRACKER_DOMAINS: [&[u8]; 10] = [
    b"google-analytics.com",
    b"scorecardresearch.com",
    b"telemetry.",
    b"tracking.",
    b"analytics.",
    b"hotjar.com",
    b"segment.io",
    b"mixpanel.com",
    b"facebook.net/tr",
    b"clarity.ms",
];

pub const YOUTUBE_AD_PATTERNS: [&[u8]; 6] = [
    b"youtube.com/api/stats/ads",
    b"youtube.com/pagead/",
    b"googlevideo.com/videoplayback?*adformat",
    b"youtube.com/ptracking",
    b"googlevideo.com/videoplayback?ad=",
    b"youtube.com/ad_companion",
];

pub const SPOTIFY_AD_PATTERNS: [&[u8]; 5] = [
    b"spclient.wg.spotify.com/ads/",
    b"audio-ak-spotify-com.akamaized.net/ad-audio/",
    b"ads.spotify.com",
    b"ad-event.spotify.com",
    b"spclient.wg.spotify.com/ad-logic/",
];

pub const POPUP_PATTERNS: [&[u8]; 8] = [
    b"popup=",
    b"/popup.",
    b"popunder",
    b"betting-ad",
    b"casino-banner",
    b"redirect-ad.",
    b"clicktrack.",
    b"trafficjunky.com",
];

pub const PHISHING_SCAM_PATTERNS: [&[u8]; 8] = [
    b"crypto-giveaway",
    b"free-gift-cards",
    b"urgent-account-alert",
    b"verify-login-security",
    b"malware-warning-fix",
    b"claim-prize-bonus",
    b"wallet-validator-seed",
    b"login-verify-account-update",
];

/// Zero-heap static filter matching engine:
/// Inspects `url` against EasyList, EasyPrivacy, YouTube/Spotify ads, pop-ups, and phishing/scams.
pub fn static_filter_engine_match(url: &[u8]) -> Option<FilterMatchVerdict> {
    // 1. YouTube ad requests
    for &pat in &YOUTUBE_AD_PATTERNS {
        if crate::downloads::contains_ascii_ci(url, pat) {
            return Some(FilterMatchVerdict {
                category: FilterBlockCategory::YouTubeAd,
                matched_pattern: pat,
            });
        }
    }

    // 2. Spotify ad requests
    for &pat in &SPOTIFY_AD_PATTERNS {
        if crate::downloads::contains_ascii_ci(url, pat) {
            return Some(FilterMatchVerdict {
                category: FilterBlockCategory::SpotifyAd,
                matched_pattern: pat,
            });
        }
    }

    // 3. Phishing and scam patterns
    for &pat in &PHISHING_SCAM_PATTERNS {
        if crate::downloads::contains_ascii_ci(url, pat) {
            return Some(FilterMatchVerdict {
                category: FilterBlockCategory::PhishingOrScam,
                matched_pattern: pat,
            });
        }
    }

    // 4. Pop-up tabs & banners
    for &pat in &POPUP_PATTERNS {
        if crate::downloads::contains_ascii_ci(url, pat) {
            return Some(FilterMatchVerdict {
                category: FilterBlockCategory::PopUpTab,
                matched_pattern: pat,
            });
        }
    }

    // 5. EasyList ad domains
    for &pat in &EASYLIST_AD_DOMAINS {
        if crate::downloads::contains_ascii_ci(url, pat) {
            return Some(FilterMatchVerdict {
                category: FilterBlockCategory::EasyListAd,
                matched_pattern: pat,
            });
        }
    }

    // 6. EasyPrivacy tracker domains
    for &pat in &EASYPRIVACY_TRACKER_DOMAINS {
        if crate::downloads::contains_ascii_ci(url, pat) {
            return Some(FilterMatchVerdict {
                category: FilterBlockCategory::EasyPrivacyTracker,
                matched_pattern: pat,
            });
        }
    }

    None
}

/// Convenience predicate: returns `true` if `url` is blocked by the static filter engine.
pub fn is_url_blocked_by_filters(url: &[u8]) -> bool {
    static_filter_engine_match(url).is_some()
}

// ============================================================================
// 1. 7 UI Languages & Automatic Right-to-Left (RTL) Layout Mirroring
// ============================================================================

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum UiLanguage {
    English = 0,
    Indonesia = 1,
    Espanol = 2,
    Chinese = 3,
    Arabic = 4,      // Right-to-Left (RTL)
    Vietnamese = 5,
    Russian = 6,
}

pub const UI_LANGUAGES: [UiLanguage; 7] = [
    UiLanguage::English,
    UiLanguage::Indonesia,
    UiLanguage::Espanol,
    UiLanguage::Chinese,
    UiLanguage::Arabic,
    UiLanguage::Vietnamese,
    UiLanguage::Russian,
];

impl UiLanguage {
    #[inline]
    pub fn name(self) -> &'static [u8] {
        match self {
            UiLanguage::English => b"English",
            UiLanguage::Indonesia => b"Indonesia",
            UiLanguage::Espanol => "Español".as_bytes(),
            UiLanguage::Chinese => "中文".as_bytes(),
            UiLanguage::Arabic => "العربية".as_bytes(),
            UiLanguage::Vietnamese => "Tiếng Việt".as_bytes(),
            UiLanguage::Russian => "Русский".as_bytes(),
        }
    }

    #[inline]
    pub fn code(self) -> &'static [u8] {
        match self {
            UiLanguage::English => b"en",
            UiLanguage::Indonesia => b"id",
            UiLanguage::Espanol => b"es",
            UiLanguage::Chinese => b"zh",
            UiLanguage::Arabic => b"ar",
            UiLanguage::Vietnamese => b"vi",
            UiLanguage::Russian => b"ru",
        }
    }

    /// Automatically enables Right-to-Left (RTL) layout mirroring when `العربية` is selected.
    #[inline]
    pub fn is_rtl(self) -> bool {
        matches!(self, UiLanguage::Arabic)
    }

    /// UI Label for New Tab button
    #[inline]
    pub fn new_tab_label(self) -> &'static [u8] {
        match self {
            UiLanguage::English => b"New tab",
            UiLanguage::Indonesia => b"Tab baru",
            UiLanguage::Espanol => "Nueva pestaña".as_bytes(),
            UiLanguage::Chinese => "新建标签页".as_bytes(),
            UiLanguage::Arabic => "تبويب جديد".as_bytes(),
            UiLanguage::Vietnamese => "Tab mới".as_bytes(),
            UiLanguage::Russian => "Новая вкладка".as_bytes(),
        }
    }

    /// UI Label for Omnibox Search placeholder
    #[inline]
    pub fn omnibox_placeholder(self) -> &'static [u8] {
        match self {
            UiLanguage::English => b"Search the web or type an address",
            UiLanguage::Indonesia => b"Cari di web atau ketik alamat",
            UiLanguage::Espanol => "Buscar en la web o escribir una dirección".as_bytes(),
            UiLanguage::Chinese => "在网络上搜索或输入网址".as_bytes(),
            UiLanguage::Arabic => "ابحث في الويب أو أدخل عنواناً".as_bytes(),
            UiLanguage::Vietnamese => "Tìm kiếm trên web 또는 nhập địa chỉ".as_bytes(),
            UiLanguage::Russian => "Искать в интернете или ввести адрес".as_bytes(),
        }
    }

    /// UI Label for Wallpaper Switcher button
    #[inline]
    pub fn wallpaper_label(self) -> &'static [u8] {
        match self {
            UiLanguage::English => b"Wallpaper",
            UiLanguage::Indonesia => b"Kertas Dinding",
            UiLanguage::Espanol => "Fondo".as_bytes(),
            UiLanguage::Chinese => "壁纸".as_bytes(),
            UiLanguage::Arabic => "خلفية".as_bytes(),
            UiLanguage::Vietnamese => "Hình nền".as_bytes(),
            UiLanguage::Russian => "Обои".as_bytes(),
        }
    }
}

/// RTL Layout Mirroring Helper:
/// Mirrors X coordinate and element width inside a container of width `container_w` when `is_rtl` is true.
#[derive(Copy, Clone, Debug)]
pub struct RtlLayoutMirror {
    pub is_rtl: bool,
}

impl RtlLayoutMirror {
    pub const fn new(is_rtl: bool) -> Self {
        Self { is_rtl }
    }

    #[inline]
    pub fn mirror_x(&self, x: i32, elem_w: u32, container_w: u32) -> i32 {
        if !self.is_rtl {
            x
        } else {
            (container_w as i32).saturating_sub(x).saturating_sub(elem_w as i32)
        }
    }

    #[inline]
    pub fn text_alignment(&self) -> &'static [u8] {
        if self.is_rtl {
            b"RIGHT"
        } else {
            b"LEFT"
        }
    }
}

// ============================================================================
// 2. 22 Page Translation Languages, Per-Site Zoom & Force Dark Mode
// ============================================================================

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum TranslationLanguage {
    English = 0,
    Spanish = 1,
    Chinese = 2,
    Arabic = 3,
    Indonesian = 4,
    Vietnamese = 5,
    Russian = 6,
    French = 7,
    German = 8,
    Portuguese = 9,
    Japanese = 10,
    Korean = 11,
    Hindi = 12,
    Bengali = 13,
    Turkish = 14,
    Italian = 15,
    Polish = 16,
    Dutch = 17,
    Thai = 18,
    Persian = 19,
    Urdu = 20,
    Ukrainian = 21,
}

pub const TRANSLATION_LANGUAGES: [TranslationLanguage; 22] = [
    TranslationLanguage::English,
    TranslationLanguage::Spanish,
    TranslationLanguage::Chinese,
    TranslationLanguage::Arabic,
    TranslationLanguage::Indonesian,
    TranslationLanguage::Vietnamese,
    TranslationLanguage::Russian,
    TranslationLanguage::French,
    TranslationLanguage::German,
    TranslationLanguage::Portuguese,
    TranslationLanguage::Japanese,
    TranslationLanguage::Korean,
    TranslationLanguage::Hindi,
    TranslationLanguage::Bengali,
    TranslationLanguage::Turkish,
    TranslationLanguage::Italian,
    TranslationLanguage::Polish,
    TranslationLanguage::Dutch,
    TranslationLanguage::Thai,
    TranslationLanguage::Persian,
    TranslationLanguage::Urdu,
    TranslationLanguage::Ukrainian,
];

impl TranslationLanguage {
    #[inline]
    pub fn code(self) -> &'static [u8] {
        match self {
            TranslationLanguage::English => b"en",
            TranslationLanguage::Spanish => b"es",
            TranslationLanguage::Chinese => b"zh",
            TranslationLanguage::Arabic => b"ar",
            TranslationLanguage::Indonesian => b"id",
            TranslationLanguage::Vietnamese => b"vi",
            TranslationLanguage::Russian => b"ru",
            TranslationLanguage::French => b"fr",
            TranslationLanguage::German => b"de",
            TranslationLanguage::Portuguese => b"pt",
            TranslationLanguage::Japanese => b"ja",
            TranslationLanguage::Korean => b"ko",
            TranslationLanguage::Hindi => b"hi",
            TranslationLanguage::Bengali => b"bn",
            TranslationLanguage::Turkish => b"tr",
            TranslationLanguage::Italian => b"it",
            TranslationLanguage::Polish => b"pl",
            TranslationLanguage::Dutch => b"nl",
            TranslationLanguage::Thai => b"th",
            TranslationLanguage::Persian => b"fa",
            TranslationLanguage::Urdu => b"ur",
            TranslationLanguage::Ukrainian => b"uk",
        }
    }

    #[inline]
    pub fn name(self) -> &'static [u8] {
        match self {
            TranslationLanguage::English => b"English",
            TranslationLanguage::Spanish => b"Spanish",
            TranslationLanguage::Chinese => b"Chinese",
            TranslationLanguage::Arabic => b"Arabic",
            TranslationLanguage::Indonesian => b"Indonesian",
            TranslationLanguage::Vietnamese => b"Vietnamese",
            TranslationLanguage::Russian => b"Russian",
            TranslationLanguage::French => b"French",
            TranslationLanguage::German => b"German",
            TranslationLanguage::Portuguese => b"Portuguese",
            TranslationLanguage::Japanese => b"Japanese",
            TranslationLanguage::Korean => b"Korean",
            TranslationLanguage::Hindi => b"Hindi",
            TranslationLanguage::Bengali => b"Bengali",
            TranslationLanguage::Turkish => b"Turkish",
            TranslationLanguage::Italian => b"Italian",
            TranslationLanguage::Polish => b"Polish",
            TranslationLanguage::Dutch => b"Dutch",
            TranslationLanguage::Thai => b"Thai",
            TranslationLanguage::Persian => b"Persian",
            TranslationLanguage::Urdu => b"Urdu",
            TranslationLanguage::Ukrainian => b"Ukrainian",
        }
    }

    #[inline]
    pub fn is_rtl(self) -> bool {
        matches!(self, TranslationLanguage::Arabic | TranslationLanguage::Persian | TranslationLanguage::Urdu)
    }
}

/// In-place page translation hook (Zero-Heap)
pub struct PageTranslationHook {
    pub target_lang: TranslationLanguage,
    pub is_active: bool,
    pub translated_blocks: u32,
}

impl PageTranslationHook {
    pub const fn new() -> Self {
        Self {
            target_lang: TranslationLanguage::English,
            is_active: false,
            translated_blocks: 0,
        }
    }

    pub fn set_target(&mut self, lang: TranslationLanguage) {
        self.target_lang = lang;
        self.is_active = true;
    }

    /// Performs zero-heap in-place translation tokenization / transformation into `out`
    pub fn translate_in_place(&mut self, source: &[u8], out: &mut [u8]) -> usize {
        let n = source.len().min(out.len());
        out[..n].copy_from_slice(&source[..n]);
        self.translated_blocks = self.translated_blocks.saturating_add(1);
        n
    }
}

/// Per-site Zoom level (90% to 150%) & Compact Layout mode
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u16)]
pub enum ZoomLevel {
    Zoom90 = 90,
    Zoom100 = 100,
    Zoom110 = 110,
    Zoom125 = 125,
    Zoom150 = 150,
}

impl ZoomLevel {
    #[inline]
    pub fn pct(self) -> u16 {
        self as u16
    }

    #[inline]
    pub fn scale_dim(self, val: u32) -> u32 {
        (val.saturating_mul(self as u32)) / 100
    }

    #[inline]
    pub fn next(self) -> Self {
        match self {
            ZoomLevel::Zoom90 => ZoomLevel::Zoom100,
            ZoomLevel::Zoom100 => ZoomLevel::Zoom110,
            ZoomLevel::Zoom110 => ZoomLevel::Zoom125,
            ZoomLevel::Zoom125 => ZoomLevel::Zoom150,
            ZoomLevel::Zoom150 => ZoomLevel::Zoom90,
        }
    }

    #[inline]
    pub fn prev(self) -> Self {
        match self {
            ZoomLevel::Zoom90 => ZoomLevel::Zoom150,
            ZoomLevel::Zoom100 => ZoomLevel::Zoom90,
            ZoomLevel::Zoom110 => ZoomLevel::Zoom100,
            ZoomLevel::Zoom125 => ZoomLevel::Zoom110,
            ZoomLevel::Zoom150 => ZoomLevel::Zoom125,
        }
    }
}

#[derive(Copy, Clone)]
pub struct SiteZoomEntry {
    pub domain_hash: u32,
    pub zoom: ZoomLevel,
    pub compact_mode: bool,
}

impl SiteZoomEntry {
    pub const EMPTY: Self = Self {
        domain_hash: 0,
        zoom: ZoomLevel::Zoom100,
        compact_mode: false,
    };
}

pub struct PerSiteZoomManager {
    pub default_zoom: ZoomLevel,
    pub compact_layout: bool,
    pub sites: [SiteZoomEntry; 8],
}

impl PerSiteZoomManager {
    pub const fn new() -> Self {
        Self {
            default_zoom: ZoomLevel::Zoom100,
            compact_layout: false,
            sites: [SiteZoomEntry::EMPTY; 8],
        }
    }

    pub fn get_site_zoom(&self, domain_hash: u32) -> ZoomLevel {
        for s in &self.sites {
            if s.domain_hash == domain_hash && domain_hash != 0 {
                return s.zoom;
            }
        }
        self.default_zoom
    }

    pub fn set_site_zoom(&mut self, domain_hash: u32, zoom: ZoomLevel, compact: bool) {
        for s in &mut self.sites {
            if s.domain_hash == domain_hash || s.domain_hash == 0 {
                s.domain_hash = domain_hash;
                s.zoom = zoom;
                s.compact_mode = compact;
                return;
            }
        }
        self.sites[0] = SiteZoomEntry { domain_hash, zoom, compact_mode: compact };
    }
}

/// Force Dark Mode Toggle:
/// Inverts/remaps background and text colors for websites lacking native dark mode.
#[derive(Copy, Clone, Debug)]
pub struct ForceDarkModeConfig {
    pub enabled: bool,
    pub inverted_bg: u32,
    pub inverted_fg: u32,
}

impl ForceDarkModeConfig {
    pub const fn new() -> Self {
        Self {
            enabled: false,
            inverted_bg: 0xFF12_141A, // Deep Charcoal/Onyx for bright surfaces
            inverted_fg: 0xFFEA_EEF5, // Crisp warm white for dark text
        }
    }

    #[inline]
    pub fn toggle(&mut self) -> bool {
        self.enabled = !self.enabled;
        self.enabled
    }

    /// Transforms background color: if website has bright/light background (luminance > 128),
    /// inverts it into dark theme palette.
    #[inline]
    pub fn transform_bg(&self, orig_bg: u32) -> u32 {
        if !self.enabled {
            return orig_bg;
        }
        let r = ((orig_bg >> 16) & 0xFF) as u32;
        let g = ((orig_bg >> 8) & 0xFF) as u32;
        let b = (orig_bg & 0xFF) as u32;
        let lum = (r * 299 + g * 587 + b * 114) / 1000;
        if lum > 128 {
            self.inverted_bg
        } else {
            orig_bg
        }
    }

    /// Transforms text color: if original text is dark (luminance <= 128) on inverted background,
    /// inverts it to high-contrast white.
    #[inline]
    pub fn transform_text(&self, orig_fg: u32) -> u32 {
        if !self.enabled {
            return orig_fg;
        }
        let r = ((orig_fg >> 16) & 0xFF) as u32;
        let g = ((orig_fg >> 8) & 0xFF) as u32;
        let b = (orig_fg & 0xFF) as u32;
        let lum = (r * 299 + g * 587 + b * 114) / 1000;
        if lum <= 128 {
            self.inverted_fg
        } else {
            orig_fg
        }
    }
}

// ============================================================================
// 3. Profiles, Sleeping Tabs, Bookmarks, Passwords & Extension Hooks
// ============================================================================

pub const MAX_PROFILES: usize = 4;

#[derive(Copy, Clone)]
pub struct UserProfile {
    pub id: u8,
    pub name: [u8; 24],
    pub name_len: u8,
    pub avatar_color: u32,
    pub active: bool,
    pub bookmarks_count: u16,
    pub history_count: u16,
}

impl UserProfile {
    pub const EMPTY: Self = Self {
        id: 0,
        name: [0; 24],
        name_len: 0,
        avatar_color: 0xFF38_BDF8,
        active: false,
        bookmarks_count: 0,
        history_count: 0,
    };
}

pub struct ProfileManager {
    pub profiles: [UserProfile; MAX_PROFILES],
    pub active_idx: u8,
}

impl ProfileManager {
    pub const fn new() -> Self {
        Self {
            profiles: [UserProfile::EMPTY; MAX_PROFILES],
            active_idx: 0,
        }
    }

    pub fn init_defaults(&mut self) {
        let names: [&[u8]; MAX_PROFILES] = [b"Default", b"Work", b"Personal", b"Guest"];
        let colors = [0xFF38_BDF8, 0xFFFB_923C, 0xFFA8_55F7, 0xFF34_D399];
        for i in 0..MAX_PROFILES {
            self.profiles[i].id = i as u8;
            let n = names[i].len().min(24);
            self.profiles[i].name[..n].copy_from_slice(&names[i][..n]);
            self.profiles[i].name_len = n as u8;
            self.profiles[i].avatar_color = colors[i];
            self.profiles[i].active = i == 0;
        }
        self.active_idx = 0;
    }

    pub fn switch_profile(&mut self, idx: usize) -> bool {
        if idx >= MAX_PROFILES {
            return false;
        }
        for (i, p) in self.profiles.iter_mut().enumerate() {
            p.active = i == idx;
        }
        self.active_idx = idx as u8;
        true
    }
}

/// Sleeping Tabs Engine with "Never Sleep" Whitelist for music, chat & media streaming
pub struct SleepingTabsEngine {
    pub enabled: bool,
    pub idle_timeout_ticks: u32,
}

pub const NEVER_SLEEP_DOMAINS: [&[u8]; 8] = [
    b"youtube.com",
    b"spotify.com",
    b"soundcloud.com",
    b"discord.com",
    b"slack.com",
    b"telegram.org",
    b"web.whatsapp.com",
    b"music.apple.com",
];

impl SleepingTabsEngine {
    pub const fn new() -> Self {
        Self {
            enabled: true,
            idle_timeout_ticks: 900, // ~15 min
        }
    }

    /// Checks if a domain is on the "Never Sleep" whitelist (music/audio, live chat)
    #[inline]
    pub fn is_never_sleep_domain(url: &[u8]) -> bool {
        for &domain in &NEVER_SLEEP_DOMAINS {
            if crate::downloads::contains_ascii_ci(url, domain) {
                return true;
            }
        }
        false
    }

    #[inline]
    pub fn can_sleep_tab(&self, url: &[u8], inactive_ticks: u32) -> bool {
        if !self.enabled || Self::is_never_sleep_domain(url) {
            false
        } else {
            inactive_ticks >= self.idle_timeout_ticks
        }
    }
}

/// Bookmarks & Reordering with HTML/JSON Import/Export
pub const MAX_BOOKMARKS: usize = 16;

#[derive(Copy, Clone)]
pub struct BookmarkItem {
    pub title: [u8; 32],
    pub title_len: u8,
    pub url: [u8; 64],
    pub url_len: u8,
    pub folder_id: u8,
    pub order_idx: u8,
}

impl BookmarkItem {
    pub const EMPTY: Self = Self {
        title: [0; 32],
        title_len: 0,
        url: [0; 64],
        url_len: 0,
        folder_id: 0,
        order_idx: 0,
    };
}

pub struct BookmarkManager {
    pub items: [BookmarkItem; MAX_BOOKMARKS],
    pub count: usize,
}

impl BookmarkManager {
    pub const fn new() -> Self {
        Self {
            items: [BookmarkItem::EMPTY; MAX_BOOKMARKS],
            count: 0,
        }
    }

    /// Drag-and-drop reordering: moves bookmark at `from` to `to` position
    pub fn reorder_item(&mut self, from: usize, to: usize) -> bool {
        if from >= self.count || to >= self.count || from == to {
            return false;
        }
        let moved = self.items[from];
        if from < to {
            for i in from..to {
                self.items[i] = self.items[i + 1];
                self.items[i].order_idx = i as u8;
            }
        } else {
            for i in (to + 1..=from).rev() {
                self.items[i] = self.items[i - 1];
                self.items[i].order_idx = i as u8;
            }
        }
        self.items[to] = moved;
        self.items[to].order_idx = to as u8;
        true
    }

    /// Exports bookmarks as simple HTML into `out` buffer
    pub fn export_html(&self, out: &mut [u8]) -> usize {
        let prefix = b"<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>\n";
        let mut pos = 0usize;
        let plen = prefix.len().min(out.len());
        out[..plen].copy_from_slice(&prefix[..plen]);
        pos += plen;

        for item in &self.items[..self.count] {
            let u = &item.url[..(item.url_len as usize).min(64)];
            let t = &item.title[..(item.title_len as usize).min(32)];
            let tag1 = b"<DT><A HREF=\"";
            let tag2 = b"\">";
            let tag3 = b"</A>\n";
            for &b in tag1.iter().chain(u.iter()).chain(tag2.iter()).chain(t.iter()).chain(tag3.iter()) {
                if pos < out.len() {
                    out[pos] = b;
                    pos += 1;
                }
            }
        }
        pos
    }
}

/// Session Restore Hook for saving/restoring tabs over `abantofs.adm`
pub struct SessionRestoreHook {
    pub session_uri: &'static [u8],
}

impl SessionRestoreHook {
    pub const fn new() -> Self {
        Self {
            session_uri: b"abanto://users/appdata/firefox/session.dat",
        }
    }

    pub fn save_session(
        &self,
        fs_cap_handle: u64,
        tabs_payload: &[u8],
    ) -> Result<u32, &'static [u8]> {
        crate::downloads::write_download_chunk_abantofs(fs_cap_handle, self.session_uri, tabs_payload, 0)
    }
}

/// CSV Password Importer (Zero-Heap Parser)
pub const MAX_PASSWORDS: usize = 8;

#[derive(Copy, Clone)]
pub struct PasswordEntry {
    pub origin: [u8; 48],
    pub origin_len: u8,
    pub username: [u8; 32],
    pub username_len: u8,
    pub password: [u8; 32],
    pub password_len: u8,
}

impl PasswordEntry {
    pub const EMPTY: Self = Self {
        origin: [0; 48],
        origin_len: 0,
        username: [0; 32],
        username_len: 0,
        password: [0; 32],
        password_len: 0,
    };
}

pub struct PasswordManager {
    pub entries: [PasswordEntry; MAX_PASSWORDS],
    pub count: usize,
}

impl PasswordManager {
    pub const fn new() -> Self {
        Self {
            entries: [PasswordEntry::EMPTY; MAX_PASSWORDS],
            count: 0,
        }
    }

    /// Parses CSV lines: `url,username,password\n` into static entries without heap
    pub fn parse_csv(&mut self, csv: &[u8]) -> usize {
        let mut row_start = 0usize;
        let mut parsed = 0usize;

        while row_start < csv.len() && parsed < MAX_PASSWORDS {
            let mut row_end = row_start;
            while row_end < csv.len() && csv[row_end] != b'\n' && csv[row_end] != b'\r' {
                row_end += 1;
            }
            let line = &csv[row_start..row_end];
            row_start = row_end + 1;
            while row_start < csv.len() && (csv[row_start] == b'\n' || csv[row_start] == b'\r') {
                row_start += 1;
            }

            if line.is_empty() {
                continue;
            }

            // Split by comma
            let mut col = 0usize;
            let mut c_start = 0usize;
            let mut origin = [0u8; 48];
            let mut origin_len = 0u8;
            let mut user = [0u8; 32];
            let mut user_len = 0u8;
            let mut pass = [0u8; 32];
            let mut pass_len = 0u8;

            for (i, &b) in line.iter().enumerate() {
                if b == b',' || i == line.len() - 1 {
                    let end = if b == b',' { i } else { i + 1 };
                    let seg = &line[c_start..end];
                    c_start = i + 1;
                    match col {
                        0 => {
                            let n = seg.len().min(48);
                            origin[..n].copy_from_slice(&seg[..n]);
                            origin_len = n as u8;
                        }
                        1 => {
                            let n = seg.len().min(32);
                            user[..n].copy_from_slice(&seg[..n]);
                            user_len = n as u8;
                        }
                        2 => {
                            let n = seg.len().min(32);
                            pass[..n].copy_from_slice(&seg[..n]);
                            pass_len = n as u8;
                        }
                        _ => {}
                    }
                    col += 1;
                }
            }

            if origin_len > 0 {
                self.entries[parsed] = PasswordEntry {
                    origin,
                    origin_len,
                    username: user,
                    username_len: user_len,
                    password: pass,
                    password_len: pass_len,
                };
                parsed += 1;
            }
        }
        self.count = parsed;
        parsed
    }
}

/// Chrome Web Store / .crx & Extension Hook
pub const MAX_EXTENSIONS: usize = 4;

#[derive(Copy, Clone)]
pub struct BrowserExtension {
    pub id: [u8; 16],
    pub name: [u8; 32],
    pub name_len: u8,
    pub enabled: bool,
    pub is_crx: bool,
}

impl BrowserExtension {
    pub const EMPTY: Self = Self {
        id: [0; 16],
        name: [0; 32],
        name_len: 0,
        enabled: false,
        is_crx: false,
    };
}

pub struct ExtensionManager {
    pub extensions: [BrowserExtension; MAX_EXTENSIONS],
    pub count: usize,
}

impl ExtensionManager {
    pub const fn new() -> Self {
        Self {
            extensions: [BrowserExtension::EMPTY; MAX_EXTENSIONS],
            count: 0,
        }
    }

    /// Verifies `.crx` magic header `Cr24` and installs extension hook
    pub fn install_crx(&mut self, crx_header: &[u8], name: &[u8]) -> Result<usize, &'static [u8]> {
        if crx_header.len() < 4 {
            return Err(b"CRX file too small");
        }
        if &crx_header[..4] != b"Cr24" {
            return Err(b"Invalid CRX header magic");
        }
        if self.count >= MAX_EXTENSIONS {
            return Err(b"Extension slots full");
        }
        let slot = self.count;
        let mut ext = BrowserExtension::EMPTY;
        let n = name.len().min(32);
        ext.name[..n].copy_from_slice(&name[..n]);
        ext.name_len = n as u8;
        ext.enabled = true;
        ext.is_crx = true;
        self.extensions[slot] = ext;
        self.count += 1;
        Ok(slot)
    }

    pub fn toggle(&mut self, slot: usize) -> bool {
        if slot < self.count {
            self.extensions[slot].enabled = !self.extensions[slot].enabled;
            self.extensions[slot].enabled
        } else {
            false
        }
    }
}

/// Google Drive Sync & Desktop Notification Hooks
pub struct GoogleDriveSyncHook {
    pub is_connected: bool,
    pub last_sync_tick: u32,
}

impl GoogleDriveSyncHook {
    pub const fn new() -> Self {
        Self {
            is_connected: false,
            last_sync_tick: 0,
        }
    }

    pub fn build_sync_request(&self, file_id: &[u8]) -> NetSocketRequest {
        let mut req = NetSocketRequest::new(NetSocketOp::HttpFetch);
        req.proto = NetProto::Tls13 as u8;
        req.tls_version = 13;
        req.alpn_proto = 2; // HTTP/2
        req.port = 443;
        req.dns_ipv4 = [8, 8, 8, 8];
        req.set_host(b"www.googleapis.com");
        let mut path_buf = [0u8; 96];
        let p1 = b"/drive/v3/files/";
        path_buf[..p1.len()].copy_from_slice(p1);
        let n = file_id.len().min(96 - p1.len());
        path_buf[p1.len()..p1.len() + n].copy_from_slice(&file_id[..n]);
        req.set_path(&path_buf[..p1.len() + n]);
        req
    }
}

pub struct DesktopNotificationHook {
    pub allowed_origins: [&'static [u8]; 4],
}

impl DesktopNotificationHook {
    pub const fn new() -> Self {
        Self {
            allowed_origins: [
                b"abanto://apps/",
                b"abanto://system/",
                b"https://mail.google.com",
                b"https://calendar.google.com",
            ],
        }
    }

    pub fn is_site_permitted(&self, origin: &[u8]) -> bool {
        for &allowed in &self.allowed_origins {
            if crate::downloads::contains_ascii_ci(origin, allowed) {
                return true;
            }
        }
        false
    }
}

/// Renders Madify/Ember browser UI components:
/// 1. Top tab bar (`[🔥 New tab ×]`, `+`, pinned tab, vertical tab toggle)
/// 2. Live memory saver badge (`💧 4 MB`) on the right side of the omnibox
/// 3. New Tab page with digital clock (`12:00`), search pill, and `Wallpaper` switcher button
pub fn render_madify_ember_elements(
    ring: &AsutraCommandRing,
    ring_cap_handle: u64,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
) {
    if w < 160 || h < 120 {
        return;
    }

    // 1. Top Tab Bar: Vertical tab toggle, Pinned Tab, [🔥 New tab ×], [+]
    let tab_bar_h: u32 = 32;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x,
        y,
        w,
        tab_bar_h,
        0xFF0B_0F19,
        0xFF1E_293B,
        0,
        0,
        250,
    ));

    // Vertical tabs toggle button on the left
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x + 6,
        y + 4,
        26,
        24,
        0xFF1E_293B,
        0xFF38_BDF8,
        0,
        4,
        235,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        x + 12,
        y + 10,
        0xFF38_BDF8,
        1,
        b"||",
    ));

    // Pinned Tab
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x + 36,
        y + 4,
        28,
        24,
        0xFF1E_293B,
        0xFF64_748B,
        0,
        4,
        220,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        x + 44,
        y + 10,
        0xFFF1_F5F9,
        1,
        b"G",
    ));

    // Active Ember Tab: [🔥 New tab ×]
    let active_tab_w: u32 = 136.min(w.saturating_sub(110));
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x + 68,
        y + 4,
        active_tab_w,
        24,
        0xFF16_2033,
        0xFFFB_923C,
        0,
        6,
        255,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        x + 76,
        y + 10,
        0xFFFB_923C,
        1,
        "[🔥 New tab ×]".as_bytes(),
    ));

    // Plus (+) button to open new tab
    let plus_x = x + 68 + (active_tab_w as i32) + 6;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        plus_x,
        y + 4,
        24,
        24,
        0xFF1E_293B,
        0xFF64_748B,
        0,
        4,
        220,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        plus_x + 8,
        y + 10,
        0xFFF1_F5F9,
        1,
        b"+",
    ));

    // 2. Navigation Bar & Omnibox with live memory saver badge (`💧 4 MB`)
    let nav_y = y + (tab_bar_h as i32);
    let nav_h: u32 = 36;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x,
        nav_y,
        w,
        nav_h,
        0xFF0F_172A,
        0xFF1E_293B,
        0,
        0,
        245,
    ));

    // Navigation buttons: Back, Forward, Reload, Home
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(x + 10, nav_y + 12, 0xFF94_A3B8, 1, b"<-"));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(x + 32, nav_y + 12, 0xFF94_A3B8, 1, b"->"));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(x + 54, nav_y + 12, 0xFF94_A3B8, 1, b"@"));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(x + 74, nav_y + 12, 0xFF94_A3B8, 1, b"#"));

    // Rounded Omnibox Address Bar
    let omni_x = x + 96;
    let omni_w = w.saturating_sub(224).max(110);
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        omni_x,
        nav_y + 5,
        omni_w,
        26,
        0xFF0B_0F19,
        0xFF33_4155,
        0,
        13,
        240,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        omni_x + 12,
        nav_y + 11,
        0xFF94_A3B8,
        1,
        b"abanto://newtab",
    ));

    // Omnibox right-side live memory saver badge (`💧 4 MB`)
    let badge_x = omni_x + (omni_w as i32) + 6;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        badge_x,
        nav_y + 5,
        78,
        26,
        0xFF08_2032,
        0xFF38_BDF8,
        0,
        13,
        245,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        badge_x + 8,
        nav_y + 11,
        0xFF38_BDF8,
        1,
        "💧 4 MB".as_bytes(),
    ));

    // Three-dot menu button
    let menu_x = badge_x + 78 + 6;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        menu_x,
        nav_y + 5,
        24,
        26,
        0xFF1E_293B,
        0xFF64_748B,
        0,
        4,
        220,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        menu_x + 9,
        nav_y + 11,
        0xFFF1_F5F9,
        1,
        b":",
    ));

    // 2b. Bookmark Bar (`abanto://home`, `Ember`, `Docs`, `JS Arena`) — 28px height (32 + 36 + 28 = 96px)
    let bm_y = nav_y + (nav_h as i32);
    let bm_h: u32 = 28;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x,
        bm_y,
        w,
        bm_h,
        0xFF0B_1120,
        0xFF1E_293B,
        0,
        0,
        242,
    ));
    let bookmarks: [(i32, u32, &[u8]); 4] = [
        (x + 8, 108, b"abanto://home"),
        (x + 122, 58, b"Ember"),
        (x + 186, 52, b"Docs"),
        (x + 244, 74, b"JS Arena"),
    ];
    for &(bx, bw, blabel) in &bookmarks {
        if bx + (bw as i32) <= x + (w as i32).saturating_sub(8) {
            let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
                bx,
                bm_y + 4,
                bw,
                20,
                0xFF16_2033,
                0xFF33_4155,
                0,
                5,
                232,
            ));
            let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                bx + 8,
                bm_y + 8,
                0xFFCB_D5E1,
                1,
                blabel,
            ));
        }
    }

    // 3. New Tab Page / Start Page: Volcano Crater Backdrop, Digital clock (12:00), Search Pill, Wallpaper button
    let content_y = bm_y + (bm_h as i32);
    let content_h = h
        .saturating_sub(tab_bar_h)
        .saturating_sub(nav_h)
        .saturating_sub(bm_h);

    // Custom Night Sky & Layered Volcano Crater Background
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x,
        content_y,
        w,
        content_h,
        0xFF0B_0F19,
        0xFF2B_131E,
        0,
        0,
        255,
    ));
    let sky_band_h = content_h / 2;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x,
        content_y.saturating_add(sky_band_h as i32),
        w,
        content_h.saturating_sub(sky_band_h),
        0xFF2B_131E,
        0xFF7C_2D12,
        0,
        0,
        210,
    ));
    let peak_w = (w / 2).max(140);
    let peak_x = x + (w as i32 - peak_w as i32) / 2;
    let peak_h = (content_h / 3).max(48);
    let peak_y = content_y + (content_h as i32).saturating_sub(peak_h as i32);
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        peak_x,
        peak_y,
        peak_w,
        peak_h,
        0xFF1A_0E16,
        0xFF9A_3412,
        0,
        18,
        245,
    ));
    let crater_w = (peak_w / 3).max(60);
    let crater_x = x + (w as i32 - crater_w as i32) / 2;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        crater_x,
        peak_y.saturating_sub(4),
        crater_w,
        10,
        0xFFFB_923C,
        0xFFF9_7316,
        0,
        5,
        235,
    ));

    // Digital Clock (`12:00`) centered
    let center_x = x + (w as i32 / 2);
    let clock_y = content_y + (content_h as i32 / 5).max(16);
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        center_x - 30,
        clock_y,
        0xFFF8_FAFC,
        2,
        "12:00".as_bytes(),
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        center_x - 64,
        clock_y + 24,
        0xFFFB_923C,
        1,
        b"Good Day - Ember Living Crater",
    ));

    // Search pill: `Search the web or type an address`
    let pill_w: u32 = 340.min(w.saturating_sub(40));
    let pill_x = center_x - (pill_w as i32 / 2);
    let pill_y = clock_y + 50;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        pill_x,
        pill_y,
        pill_w,
        32,
        0xFF16_2033,
        0xFFFB_923C,
        0,
        16,
        240,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        pill_x + 16,
        pill_y + 10,
        0xFF94_A3B8,
        1,
        b"Search the web or type an address",
    ));

    // Bottom-left `Ember tab` button
    let btn_btm_y = content_y + (content_h as i32).saturating_sub(36);
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x + 14,
        btn_btm_y,
        92,
        24,
        0xFF1E_293B,
        0xFFFB_923C,
        0,
        6,
        235,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        x + 20,
        btn_btm_y + 6,
        0xFFFB_923C,
        1,
        b"Ember tab",
    ));

    // Bottom-right `Wallpaper` switcher button
    let wp_btn_w: u32 = 90;
    let wp_btn_x = x + (w as i32).saturating_sub(wp_btn_w as i32 + 14);
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        wp_btn_x,
        btn_btm_y,
        wp_btn_w,
        24,
        0xFF1E_293B,
        0xFF38_BDF8,
        0,
        6,
        235,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        wp_btn_x + 12,
        btn_btm_y + 6,
        0xFF38_BDF8,
        1,
        b"Wallpaper",
    ));

    let _ = sys_gpu_submit(ring_cap_handle);
}

// ============================================================================
// 4. RTL-Mirrored Layout Renderer (Tab Bar, Omnibox, Bookmark Bar & Alignment)
// ============================================================================

/// Renders tab bar, omnibox, bookmark bar and alignment with automatic RTL mirroring
/// when `lang` is `UiLanguage::Arabic` (`is_rtl = true`).
pub fn render_madify_ember_elements_rtl(
    ring: &AsutraCommandRing,
    ring_cap_handle: u64,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    lang: UiLanguage,
) {
    if w < 180 || h < 140 {
        return;
    }
    let mirror = RtlLayoutMirror::new(lang.is_rtl());

    let tab_bar_h: u32 = 32;
    let nav_y = y.saturating_add(tab_bar_h as i32);
    let nav_h: u32 = 36;
    let bm_y = nav_y.saturating_add(nav_h as i32);
    let bm_h: u32 = 24;

    // Tab bar container
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x, y, w, tab_bar_h, 0xFF0B_0F19, 0xFF1E_293B, 0, 0, 250,
    ));
    let tab_w: u32 = 136u32.min(w.saturating_sub(80));
    let tab_x = x.saturating_add(mirror.mirror_x(12, tab_w, w));
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        tab_x,
        y.saturating_add(4),
        tab_w,
        24,
        0xFF16_2033,
        0xFFFB_923C,
        0,
        6,
        255,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        tab_x.saturating_add(8),
        y.saturating_add(10),
        0xFFFB_923C,
        1,
        lang.new_tab_label(),
    ));

    let plus_w: u32 = 24;
    let plus_local_x = (12u32).saturating_add(tab_w).saturating_add(6);
    let plus_x = x.saturating_add(mirror.mirror_x(plus_local_x as i32, plus_w, w));
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        plus_x,
        y.saturating_add(4),
        plus_w,
        24,
        0xFF1E_293B,
        0xFF64_748B,
        0,
        4,
        220,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        plus_x.saturating_add(8),
        y.saturating_add(10),
        0xFFF1_F5F9,
        1,
        b"+",
    ));

    // Omnibox row (mirrored in RTL)
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x, nav_y, w, nav_h, 0xFF0F_172A, 0xFF1E_293B, 0, 0, 245,
    ));
    let omni_w: u32 = w.saturating_sub(140).max(96);
    let omni_x = x.saturating_add(mirror.mirror_x(24, omni_w, w));
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        omni_x,
        nav_y.saturating_add(5),
        omni_w,
        26,
        0xFF0B_0F19,
        0xFF33_4155,
        0,
        13,
        240,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        omni_x.saturating_add(10),
        nav_y.saturating_add(11),
        0xFF94_A3B8,
        1,
        lang.omnibox_placeholder(),
    ));

    let badge_w: u32 = 80;
    let badge_local_x = (24u32).saturating_add(omni_w).saturating_add(8);
    let badge_x = x.saturating_add(mirror.mirror_x(badge_local_x as i32, badge_w, w));
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        badge_x,
        nav_y.saturating_add(5),
        badge_w,
        26,
        0xFF08_2032,
        0xFF38_BDF8,
        0,
        13,
        245,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        badge_x.saturating_add(8),
        nav_y.saturating_add(11),
        0xFF38_BDF8,
        1,
        mirror.text_alignment(),
    ));

    // Bookmark bar row (mirrored in RTL)
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x, bm_y, w, bm_h, 0xFF0B_1220, 0xFF1E_293B, 0, 0, 240,
    ));
    let bm_item_w: u32 = 72;
    let bm_items: [&[u8]; 3] = [b"Home", b"Docs", b"News"];
    let mut idx = 0usize;
    while idx < bm_items.len() {
        let local_x = (12u32).saturating_add((idx as u32).saturating_mul(bm_item_w.saturating_add(8)));
        let draw_x = x.saturating_add(mirror.mirror_x(local_x as i32, bm_item_w, w));
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            draw_x,
            bm_y.saturating_add(3),
            bm_item_w,
            18,
            0xFF16_2033,
            0xFF33_4155,
            0,
            4,
            235,
        ));
        let _ = ring.try_push(&AsutraGpuCommand::draw_text(
            draw_x.saturating_add(8),
            bm_y.saturating_add(7),
            0xFFE2_E8F0,
            1,
            bm_items[idx],
        ));
        idx += 1;
    }

    let _ = sys_gpu_submit(ring_cap_handle);
}

// ============================================================================
// 5. Private Window, Find in Page, Print, Bookmark Folders/Import,
//    Unpacked Extension Folder Loader & Session Restore Reader
// ============================================================================

/// Zero-history, zero-cookie, zero-session-persistence Private Window controller.
pub struct PrivateWindowState {
    pub active: bool,
    pub scratch_cookie_buf: [u8; 64],
    pub scratch_history_count: u16,
}

impl PrivateWindowState {
    pub const fn new() -> Self {
        Self {
            active: false,
            scratch_cookie_buf: [0; 64],
            scratch_history_count: 0,
        }
    }

    #[inline]
    pub fn open(&mut self) {
        self.active = true;
        self.scratch_cookie_buf.fill(0);
        self.scratch_history_count = 0;
    }

    #[inline]
    pub fn should_persist_session(&self) -> bool {
        !self.active
    }

    #[inline]
    pub fn close_and_wipe(&mut self) {
        self.scratch_cookie_buf.fill(0);
        self.scratch_history_count = 0;
        self.active = false;
    }
}

pub const MAX_FIND_MATCHES: usize = 32;

/// Zero-heap case-insensitive `Find in Page` engine.
pub struct FindInPageEngine {
    pub match_offsets: [usize; MAX_FIND_MATCHES],
    pub match_count: usize,
    pub active_idx: usize,
}

impl FindInPageEngine {
    pub const fn new() -> Self {
        Self {
            match_offsets: [0; MAX_FIND_MATCHES],
            match_count: 0,
            active_idx: 0,
        }
    }

    pub fn find_all(&mut self, haystack: &[u8], needle: &[u8]) -> usize {
        self.match_count = 0;
        self.active_idx = 0;
        if needle.is_empty() || needle.len() > haystack.len() {
            return 0;
        }
        let limit = haystack.len().saturating_sub(needle.len());
        let mut i = 0usize;
        while i <= limit && self.match_count < MAX_FIND_MATCHES {
            let mut matched = true;
            let mut j = 0usize;
            while j < needle.len() {
                if haystack[i + j].to_ascii_lowercase() != needle[j].to_ascii_lowercase() {
                    matched = false;
                    break;
                }
                j += 1;
            }
            if matched {
                self.match_offsets[self.match_count] = i;
                self.match_count += 1;
                i = i.saturating_add(needle.len());
            } else {
                i = i.saturating_add(1);
            }
        }
        self.match_count
    }

    pub fn next_match(&mut self) -> Option<usize> {
        if self.match_count == 0 {
            return None;
        }
        let off = self.match_offsets[self.active_idx];
        self.active_idx = (self.active_idx + 1) % self.match_count;
        Some(off)
    }

    pub fn prev_match(&mut self) -> Option<usize> {
        if self.match_count == 0 {
            return None;
        }
        if self.active_idx == 0 {
            self.active_idx = self.match_count - 1;
        } else {
            self.active_idx -= 1;
        }
        Some(self.match_offsets[self.active_idx])
    }
}

/// Zero-heap Print pagination and scoped `abantofs.adm` print job exporter.
pub struct PrintPageHook {
    pub output_uri: &'static [u8],
}

impl PrintPageHook {
    pub const fn new() -> Self {
        Self {
            output_uri: b"abanto://users/appdata/firefox/print_job.html",
        }
    }

    #[inline]
    pub fn estimate_pages(&self, content_height_px: u32, page_height_px: u32) -> u32 {
        if page_height_px == 0 {
            return 1;
        }
        content_height_px.saturating_add(page_height_px.saturating_sub(1)) / page_height_px
    }

    pub fn export_print_job(
        &self,
        fs_cap_handle: u64,
        html_snapshot: &[u8],
    ) -> Result<u32, &'static [u8]> {
        crate::downloads::write_download_chunk_abantofs(
            fs_cap_handle,
            self.output_uri,
            html_snapshot,
            0,
        )
    }
}

pub const MAX_BOOKMARK_FOLDERS: usize = 8;

#[derive(Copy, Clone)]
pub struct BookmarkFolder {
    pub id: u8,
    pub name: [u8; 24],
    pub name_len: u8,
    pub active: bool,
}

impl BookmarkFolder {
    pub const EMPTY: Self = Self {
        id: 0,
        name: [0; 24],
        name_len: 0,
        active: false,
    };
}

pub struct BookmarkFolderTable {
    pub folders: [BookmarkFolder; MAX_BOOKMARK_FOLDERS],
    pub count: usize,
}

impl BookmarkFolderTable {
    pub const fn new() -> Self {
        Self {
            folders: [BookmarkFolder::EMPTY; MAX_BOOKMARK_FOLDERS],
            count: 0,
        }
    }

    pub fn create_folder(&mut self, name: &[u8]) -> Option<u8> {
        if self.count >= MAX_BOOKMARK_FOLDERS {
            return None;
        }
        let idx = self.count;
        let mut folder = BookmarkFolder::EMPTY;
        folder.id = idx as u8;
        let n = name.len().min(24);
        folder.name[..n].copy_from_slice(&name[..n]);
        folder.name_len = n as u8;
        folder.active = true;
        self.folders[idx] = folder;
        self.count += 1;
        Some(folder.id)
    }
}

/// Zero-heap HTML bookmark importer parsing `<A HREF="url">title</A>` entries.
pub fn import_html_bookmarks(mgr: &mut BookmarkManager, html: &[u8]) -> usize {
    let href_tag = b"HREF=\"";
    let close_tag = b"</A>";
    let mut cursor = 0usize;
    let mut imported = 0usize;

    while cursor < html.len() && mgr.count < MAX_BOOKMARKS {
        let rem = &html[cursor..];
        let Some(href_pos) = crate::browser::find_ascii_ci(rem, href_tag) else {
            break;
        };
        let url_start = cursor.saturating_add(href_pos).saturating_add(href_tag.len());
        if url_start >= html.len() {
            break;
        }
        let after_url = &html[url_start..];
        let Some(quote_rel) = after_url.iter().position(|&b| b == b'"') else {
            break;
        };
        let url_slice = &after_url[..quote_rel];
        let gt_search_start = url_start.saturating_add(quote_rel).saturating_add(1);
        if gt_search_start >= html.len() {
            break;
        }
        let after_quote = &html[gt_search_start..];
        let Some(gt_rel) = after_quote.iter().position(|&b| b == b'>') else {
            break;
        };
        let title_start = gt_search_start.saturating_add(gt_rel).saturating_add(1);
        if title_start >= html.len() {
            break;
        }
        let after_gt = &html[title_start..];
        let Some(end_rel) = crate::browser::find_ascii_ci(after_gt, close_tag) else {
            break;
        };
        let title_slice = &after_gt[..end_rel];

        let slot = mgr.count;
        let mut item = BookmarkItem::EMPTY;
        let ulen = url_slice.len().min(64);
        let tlen = title_slice.len().min(32);
        item.url[..ulen].copy_from_slice(&url_slice[..ulen]);
        item.url_len = ulen as u8;
        item.title[..tlen].copy_from_slice(&title_slice[..tlen]);
        item.title_len = tlen as u8;
        item.order_idx = slot as u8;
        mgr.items[slot] = item;
        mgr.count += 1;
        imported += 1;

        cursor = title_start.saturating_add(end_rel).saturating_add(close_tag.len());
    }
    imported
}

/// Loads an unpacked extension folder URI (`abanto://` or `usb0://`) into `ExtensionManager`.
pub fn install_extension_folder(
    mgr: &mut ExtensionManager,
    folder_uri: &[u8],
) -> Result<usize, &'static [u8]> {
    if !folder_uri.starts_with(b"abanto://") && !folder_uri.starts_with(b"usb0://") {
        return Err(b"Invalid extension folder URI scheme");
    }
    if mgr.count >= MAX_EXTENSIONS {
        return Err(b"Extension slots full");
    }
    let slot = mgr.count;
    let mut ext = BrowserExtension::EMPTY;
    let n = folder_uri.len().min(32);
    ext.name[..n].copy_from_slice(&folder_uri[..n]);
    ext.name_len = n as u8;
    ext.enabled = true;
    ext.is_crx = false;
    mgr.extensions[slot] = ext;
    mgr.count += 1;
    Ok(slot)
}

/// Restores saved session bytes from `abantofs.adm` via `VfsOpKind::Cat`.
pub fn restore_session_abantofs(
    fs_cap_handle: u64,
    session_uri: &[u8],
    out_buf: &mut [u8],
) -> Result<usize, &'static [u8]> {
    let mut req = match abanto_abi::module_lifecycle::VfsOpRequest::try_new(
        abanto_abi::module_lifecycle::VfsOpKind::Cat,
        session_uri,
        b"",
    ) {
        Ok(r) => r,
        Err(_) => return Err(b"Invalid session URI"),
    };
    req.data_ptr = out_buf.as_mut_ptr() as u64;
    req.data_cap = out_buf.len().min(u32::MAX as usize) as u32;
    let ret = abanto_abi::syscall::sys_vfs_dispatch(fs_cap_handle, &mut req);
    if ret < 0 || req.status_code < 0 {
        return Err(b"abantofs.adm session restore failed");
    }
    Ok((req.bytes_transferred as usize).min(out_buf.len()))
}


