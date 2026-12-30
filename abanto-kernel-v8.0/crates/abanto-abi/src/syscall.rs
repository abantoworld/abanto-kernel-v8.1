//! Syscall Interaction Contract (`x86_64` `syscall`/`sysret` & `aarch64` `svc #0` ABI)

#[repr(u64)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SyscallNumber {
    ConsoleWrite = 1,
    Yield = 2,
    GpuSubmit = 3,
    NvmeReadBlocks = 4,
    IpcSend = 5,
    IpcRecv = 6,
    QueryClock = 7,
    NvmeWriteBlocks = 8,
    InputPoll = 9,
    /// Flushes TX frames and polls RX frames on the bound NIC into `AsutraNetRing` (`net_cap`).
    NetKick = 10,
    /// Installs and initializes a dynamic `.adm` driver module from path/buffer in a Ring-3 sandbox.
    ModuleInstall = 11,
    /// Live-updates a running `.adm` driver module without rebooting.
    ModuleUpdate = 12,
    /// Unloads a running `.adm` driver module and releases its memory + IRQ.
    ModuleRemove = 13,
    /// Lists loaded `.adm`/`.aep` packages (`flags=0`) or discoverable VFS files (`flags=1`).
    ModuleList = 14,
    /// Launches an installed `.aep` (`AEP8`) user application inside its zero-HW Ring-3 sandbox.
    PackageRun = 15,
    /// Routes a unified VFS request (`VfsOpRequest`) into the active hot-loaded FS `.adm` driver.
    VfsDispatch = 16,
    /// Dispatches ACPI/PM power transition (`1 = Restart`, `2 = Off`, `3 = Sleep`) to `.adm` power driver.
    PowerControl = 17,
    /// Future-proof socket syscalls routed to the hot-loaded `netstack.adm` Ring-3 driver.
    NetSocketOpen = 18,
    NetConnect = 19,
    NetTlsHandshake = 20,
    NetSend = 21,
    NetRecv = 22,
    NetPoll = 23,
    NetClose = 24,
    /// Injects a virtual keyboard event (`KeyPress`/`KeyRelease`) into `AsutraInputRing` (`input_cap`).
    InjectKeyEvent = 25,
    /// Dispatches a versioned GDI v1.0 graphics request (`GdiRequest`) to `asutra_gpu.adm` or GOP fallback.
    GdiDispatch = 26,
    /// Creates a zero-copy capability grant sharing owner physical frames with a peer domain.
    GrantCreate = 27,
    /// Maps an authorized zero-copy grant into the caller's Ring-3 address space with `FLAG_BORROWED`.
    GrantMap = 28,
    /// Revokes a zero-copy grant owned by the caller, unmapping peer PTEs and flushing TLB/INVPCID.
    GrantRevoke = 29,
    /// Registers a zero-copy grant-backed lock-free SPSC doorbell ring with a peer domain.
    DoorbellRegister = 30,
    /// Rings an async doorbell channel to wake the peer domain after enqueuing batched descriptors.
    DoorbellRing = 31,
    PinDomainCore = 32,
    Mmap = 33,
    Munmap = 34,
    Clone = 35,
    Futex = 36,
    /// Submits/drains verified PCM frames on the shared 64 KiB `AsutraAudioRing` (`AUDIO_RING_VA`).
    AudioSubmit = 37,
    /// Dynamically resolves a kernel-registered `.adm` service by ASCII name (`[u8; 32]`).
    LookupService = 38,
    ExitDomain = 60,
}

pub const SYS_GRANT_CREATE: u64 = SyscallNumber::GrantCreate as u64;
pub const SYS_GRANT_MAP: u64 = SyscallNumber::GrantMap as u64;
pub const SYS_GRANT_REVOKE: u64 = SyscallNumber::GrantRevoke as u64;
pub const SYS_DOORBELL_REGISTER: u64 = SyscallNumber::DoorbellRegister as u64;
pub const SYS_DOORBELL_RING: u64 = SyscallNumber::DoorbellRing as u64;
pub const SYS_PIN_DOMAIN_CORE: u64 = SyscallNumber::PinDomainCore as u64;
pub const SYS_MMAP: u64 = SyscallNumber::Mmap as u64;
pub const SYS_MUNMAP: u64 = SyscallNumber::Munmap as u64;
pub const SYS_CLONE: u64 = SyscallNumber::Clone as u64;
pub const SYS_FUTEX: u64 = SyscallNumber::Futex as u64;
pub const SYS_AUDIO_SUBMIT: u64 = SyscallNumber::AudioSubmit as u64;
pub const SYS_LOOKUP_SERVICE: u64 = SyscallNumber::LookupService as u64;

#[repr(i64)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SyscallError {
    InvalidSyscall = -1,
    InvalidCapability = -2,
    PermissionDenied = -3,
    InvalidPointer = -4,
    DeviceBusy = -5,
    QueueEmpty = -6,
    HardwareFault = -7,
    NotFound = -8,
    InvalidBinary = -9,
    InvalidUriScheme = -10,
    AfsFormatRequired = -11,
}

impl SyscallNumber {
    #[inline]
    pub const fn from_u64(val: u64) -> Option<Self> {
        match val {
            1 => Some(Self::ConsoleWrite),
            2 => Some(Self::Yield),
            3 => Some(Self::GpuSubmit),
            4 => Some(Self::NvmeReadBlocks),
            5 => Some(Self::IpcSend),
            6 => Some(Self::IpcRecv),
            7 => Some(Self::QueryClock),
            8 => Some(Self::NvmeWriteBlocks),
            9 => Some(Self::InputPoll),
            10 => Some(Self::NetKick),
            11 => Some(Self::ModuleInstall),
            12 => Some(Self::ModuleUpdate),
            13 => Some(Self::ModuleRemove),
            14 => Some(Self::ModuleList),
            15 => Some(Self::PackageRun),
            16 => Some(Self::VfsDispatch),
            17 => Some(Self::PowerControl),
            18 => Some(Self::NetSocketOpen),
            19 => Some(Self::NetConnect),
            20 => Some(Self::NetTlsHandshake),
            21 => Some(Self::NetSend),
            22 => Some(Self::NetRecv),
            23 => Some(Self::NetPoll),
            24 => Some(Self::NetClose),
            25 => Some(Self::InjectKeyEvent),
            26 => Some(Self::GdiDispatch),
            27 => Some(Self::GrantCreate),
            28 => Some(Self::GrantMap),
            29 => Some(Self::GrantRevoke),
            30 => Some(Self::DoorbellRegister),
            31 => Some(Self::DoorbellRing),
            32 => Some(Self::PinDomainCore),
            33 => Some(Self::Mmap),
            34 => Some(Self::Munmap),
            35 => Some(Self::Clone),
            36 => Some(Self::Futex),
            37 => Some(Self::AudioSubmit),
            38 => Some(Self::LookupService),
            60 => Some(Self::ExitDomain),
            _ => None,
        }
    }
}

/// # Safety
/// Caller must ensure pointer arguments point to valid user-space virtual memory.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
pub unsafe fn syscall3(num: SyscallNumber, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") num as u64 => ret,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

/// # Safety
/// Caller must ensure pointer arguments point to valid user-space virtual memory.
#[cfg(all(target_arch = "aarch64", not(kani)))]
#[inline(always)]
pub unsafe fn syscall3(num: SyscallNumber, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") num as u64,
            inlateout("x0") arg0 => ret,
            in("x1") arg1,
            in("x2") arg2,
            options(nostack, preserves_flags)
        );
    }
    ret
}

/// # Safety
/// Caller must ensure pointer arguments point to valid user-space virtual memory.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
pub unsafe fn syscall4(num: SyscallNumber, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") num as u64 => ret,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            in("r10") arg3,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

/// # Safety
/// Caller must ensure pointer arguments point to valid user-space virtual memory.
#[cfg(all(target_arch = "aarch64", not(kani)))]
#[inline(always)]
pub unsafe fn syscall4(num: SyscallNumber, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") num as u64,
            inlateout("x0") arg0 => ret,
            in("x1") arg1,
            in("x2") arg2,
            in("x3") arg3,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[inline(always)]
pub fn sys_console_write(console_cap: u64, bytes: &[u8]) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::ConsoleWrite,
            console_cap,
            bytes.as_ptr() as u64,
            bytes.len() as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (console_cap, bytes);
        0
    }
}

#[inline(always)]
pub fn sys_yield() -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(SyscallNumber::Yield, 0, 0, 0)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    0
}

#[inline(always)]
pub fn sys_query_clock() -> u64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(SyscallNumber::QueryClock, 0, 0, 0) as u64
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    0
}

#[inline(always)]
pub fn sys_gpu_submit(ring_cap: u64) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(SyscallNumber::GpuSubmit, ring_cap, 0, 0)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = ring_cap;
        0
    }
}

#[inline(always)]
pub fn sys_nvme_read_blocks(nvme_cap: u64, lba: u64, buf: &mut [u8], sector_count: u64) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall4(
            SyscallNumber::NvmeReadBlocks,
            nvme_cap,
            lba,
            buf.as_mut_ptr() as u64,
            sector_count,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (nvme_cap, lba, buf, sector_count);
        0
    }
}

#[inline(always)]
pub fn sys_nvme_write_blocks(nvme_cap: u64, lba: u64, buf: &[u8], sector_count: u64) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall4(
            SyscallNumber::NvmeWriteBlocks,
            nvme_cap,
            lba,
            buf.as_ptr() as u64,
            sector_count,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (nvme_cap, lba, buf, sector_count);
        0
    }
}

#[inline(always)]
pub fn sys_input_poll(input_cap: u64) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(SyscallNumber::InputPoll, input_cap, 0, 0)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = input_cap;
        0
    }
}

#[inline(always)]
pub fn sys_net_kick(net_cap: u64) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(SyscallNumber::NetKick, net_cap, 0, 0)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = net_cap;
        0
    }
}

#[inline(always)]
pub fn sys_ipc_send(endpoint_cap: u64, msg: &[u8]) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::IpcSend,
            endpoint_cap,
            msg.as_ptr() as u64,
            msg.len() as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (endpoint_cap, msg);
        0
    }
}

#[inline(always)]
pub fn sys_ipc_recv(endpoint_cap: u64, buf: &mut [u8]) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::IpcRecv,
            endpoint_cap,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (endpoint_cap, buf);
        0
    }
}

#[inline(always)]
pub fn sys_module_install(mod_cap: u64, req: &crate::module_lifecycle::AdmLifecycleRequest) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::ModuleInstall,
            mod_cap,
            req as *const _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmLifecycleRequest>() as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (mod_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_module_update(mod_cap: u64, req: &crate::module_lifecycle::AdmLifecycleRequest) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::ModuleUpdate,
            mod_cap,
            req as *const _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmLifecycleRequest>() as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (mod_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_module_remove(mod_cap: u64, req: &crate::module_lifecycle::AdmLifecycleRequest) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::ModuleRemove,
            mod_cap,
            req as *const _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmLifecycleRequest>() as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (mod_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_module_list(
    mod_cap: u64,
    out: &mut crate::module_lifecycle::AdmModuleListResponse,
) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall4(
            SyscallNumber::ModuleList,
            mod_cap,
            out as *mut _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmModuleListResponse>() as u64,
            crate::module_lifecycle::ADM_LIST_ACTIVE,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (mod_cap, out);
        0
    }
}

#[inline(always)]
pub fn sys_module_catalog(
    mod_cap: u64,
    out: &mut crate::module_lifecycle::AdmCatalogResponse,
) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall4(
            SyscallNumber::ModuleList,
            mod_cap,
            out as *mut _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmCatalogResponse>() as u64,
            crate::module_lifecycle::ADM_LIST_CATALOG,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (mod_cap, out);
        0
    }
}

#[inline(always)]
pub fn sys_package_run(
    mod_cap: u64,
    req: &crate::module_lifecycle::AdmLifecycleRequest,
) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::PackageRun,
            mod_cap,
            req as *const _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmLifecycleRequest>() as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (mod_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_vfs_dispatch(
    fs_cap: u64,
    req: &mut crate::module_lifecycle::VfsOpRequest,
) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::VfsDispatch,
            fs_cap,
            req as *mut _ as u64,
            core::mem::size_of::<crate::module_lifecycle::VfsOpRequest>() as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (fs_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_power_control(power_cap: u64, mode: u64) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(SyscallNumber::PowerControl, power_cap, mode, 0)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (power_cap, mode);
        0
    }
}

#[inline(always)]
fn sys_net_call(num: SyscallNumber, net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            num,
            net_sock_cap,
            req as *mut _ as u64,
            core::mem::size_of::<crate::net_socket::NetSocketRequest>() as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (num, net_sock_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_net_socket_open(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetSocketOpen, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_connect(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetConnect, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_tls_handshake(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetTlsHandshake, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_send(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetSend, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_recv(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetRecv, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_poll(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetPoll, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_close(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetClose, net_sock_cap, req)
}

/// Injects a virtual keyboard `KeyPress` or `KeyRelease` into the shared `AsutraInputRing`.
#[inline(always)]
pub fn sys_inject_key_event(
    input_cap: u64,
    hid_usage: u16,
    ascii: u8,
    modifiers: u8,
    pressed: bool,
) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        let flags = (modifiers as u64) | ((pressed as u64) << 8);
        syscall4(
            SyscallNumber::InjectKeyEvent,
            input_cap,
            hid_usage as u64,
            ascii as u64,
            flags,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (input_cap, hid_usage, ascii, modifiers, pressed);
        0
    }
}

/// Dispatches a versioned GDI v1.0 request (`GdiRequest`) + sideband slice into the
/// kernel-validated GDI endpoint (`asutra_gpu.adm` or GOP fallback).
#[inline(always)]
pub fn sys_gdi_dispatch(
    gdi_cap: u64,
    req: &mut crate::gdi::GdiRequest,
    data: &mut [u8],
) -> i64 {
    req.data_cap = data.len() as u32;
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall4(
            SyscallNumber::GdiDispatch,
            gdi_cap,
            req as *mut _ as u64,
            data.as_mut_ptr() as u64,
            data.len() as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (gdi_cap, req, data);
        0
    }
}

/// Creates a zero-copy capability grant over `[owner_va, owner_va + byte_len)` for `peer_domain`.
/// Returns positive `grant_id` on success (and writes `req.out_grant_id`), or negative `SyscallError`.
#[inline(always)]
pub fn sys_grant_create(req: &mut crate::grant::GrantCreateRequest) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::GrantCreate,
            req as *mut _ as u64,
            core::mem::size_of::<crate::grant::GrantCreateRequest>() as u64,
            0,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = req;
        0
    }
}

/// Maps an authorized zero-copy grant directly into the caller's Ring-3 page table at `peer_va`.
/// Returns mapped byte count on success, or negative `SyscallError`.
#[inline(always)]
pub fn sys_grant_map(grant_id: u64, peer_va: u64, req_perms: u32) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::GrantMap,
            grant_id,
            peer_va,
            req_perms as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (grant_id, peer_va, req_perms);
        0
    }
}

/// Revokes a zero-copy grant owned by the calling domain, unmapping peer PTEs and invalidating TLB.
/// Returns `0` on success, or negative `SyscallError`.
#[inline(always)]
pub fn sys_grant_revoke(grant_id: u64) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(SyscallNumber::GrantRevoke, grant_id, 0, 0)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = grant_id;
        0
    }
}

/// Registers an async SPSC doorbell ring backed by an existing zero-copy grant (`grant_id`)
/// connecting the caller with `peer_domain`. Returns positive `doorbell_id` on success.
#[inline(always)]
pub fn sys_doorbell_register(grant_id: u64, peer_domain: u64, flags: u64) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::DoorbellRegister,
            grant_id,
            peer_domain,
            flags,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (grant_id, peer_domain, flags);
        0
    }
}

/// Signals an async doorbell channel (`doorbell_id`) so the peer wakes and drains batched descriptors.
/// Returns pending/woken count (`>= 0`) on success, or negative `SyscallError`.
#[inline(always)]
pub fn sys_doorbell_ring(doorbell_id: u64, batch_count: u64) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(SyscallNumber::DoorbellRing, doorbell_id, batch_count, 0)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (doorbell_id, batch_count);
        0
    }
}

#[inline(always)]
pub fn sys_exit(code: u64) -> ! {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        let _ = syscall3(SyscallNumber::ExitDomain, code, 0, 0);
        loop {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("pause", options(nomem, nostack));
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("wfe", options(nomem, nostack));
        }
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = code;
        loop {
            core::hint::spin_loop();
        }
    }
}

/// # Safety
/// Caller must ensure pointer arguments point to valid user-space virtual memory.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
pub unsafe fn syscall4_raw(num: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> isize {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") num => ret,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            in("r10") arg3,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret as isize
}

/// # Safety
/// Caller must ensure pointer arguments point to valid user-space virtual memory.
#[cfg(all(target_arch = "aarch64", not(kani)))]
#[inline(always)]
pub unsafe fn syscall4_raw(num: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> isize {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") num,
            inlateout("x0") arg0 => ret,
            in("x1") arg1,
            in("x2") arg2,
            in("x3") arg3,
            options(nostack, preserves_flags)
        );
    }
    ret as isize
}

#[inline(always)]
pub fn sys_mmap(addr_hint: u64, len: u64, prot: u64, flags: u64) -> isize {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall4_raw(SYS_MMAP, addr_hint, len, prot, flags)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (addr_hint, len, prot, flags);
        -1
    }
}

#[inline(always)]
pub fn sys_munmap(addr: u64, len: u64) -> isize {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall4_raw(SYS_MUNMAP, addr, len, 0, 0)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (addr, len);
        -1
    }
}

#[inline(always)]
pub fn sys_clone(entry_rip: u64, child_rsp: u64, arg: u64, flags: u64) -> isize {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall4_raw(SYS_CLONE, entry_rip, child_rsp, arg, flags)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (entry_rip, child_rsp, arg, flags);
        -1
    }
}

#[inline(always)]
pub fn sys_futex(uaddr: *const u32, op: u32, val: u32, timeout_ms: u64) -> isize {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall4_raw(SYS_FUTEX, uaddr as u64, op as u64, val as u64, timeout_ms)
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (uaddr, op, val, timeout_ms);
        -1
    }
}

/// Submits or drains PCM audio frames on the mapped 64 KiB `AsutraAudioRing`.
/// Returns total ring frames validated/submitted (`>= 0`), or negative `SyscallError`.
#[inline(always)]
pub fn sys_audio_submit(audio_cap: u64, submitted_frames: u64, flags: u64) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::AudioSubmit,
            audio_cap,
            submitted_frames,
            flags,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (audio_cap, submitted_frames, flags);
        0
    }
}

/// Resolves a kernel-registered `.adm` service by ASCII name (max 32 bytes, e.g., `"abanto.web_engine"`)
/// into a `ServiceLookupResult` containing its dynamically assigned `u16` service ID and `IpcEndpoint` capability.
/// Returns `service_id as i64` (`>= 1`) on success, or negative `SyscallError::NotFound`.
#[inline(always)]
pub fn sys_lookup_service(
    name: &[u8],
    out: &mut crate::module_lifecycle::ServiceLookupResult,
) -> i64 {
    #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::LookupService,
            name.as_ptr() as u64,
            name.len() as u64,
            out as *mut _ as u64,
        )
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(kani))))]
    {
        let _ = (name, out);
        SyscallError::NotFound as i64
    }
}

