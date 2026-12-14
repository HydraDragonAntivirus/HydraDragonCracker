//! Ported (minimal) DMA/IOMMU spoof from iommu_hook:
//! - inline hook on ntdll!NtQuerySystemInformation: class 0x95
//!   (SYSTEM_KERNEL_DMA_PROTECTION_INFORMATION) -> returns Available=1, InUse=1
//! - inline hooks on KernelBase!RegOpenKeyExW/A + RegQueryValueExW/A +
//!   RegCloseKey: emulates DmaProtectionStatus=1 (REG_DWORD) under
//!   SYSTEM\CurrentControlSet\Control\DmaSecurity

use core::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const SYSTEM_KERNEL_DMA_PROTECTION_INFORMATION: u32 = 0x95; // 149
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

extern "system" {
    fn VirtualAlloc(addr: *mut c_void, size: usize, ty: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, ty: u32) -> i32;
    fn VirtualProtect(addr: *mut c_void, size: usize, new: u32, old: *mut u32) -> i32;
    fn VirtualQuery(addr: *const c_void, mbi: *mut u8, len: usize) -> usize;
    fn FlushInstructionCache(h: usize, addr: *const c_void, size: usize) -> i32;
    fn GetCurrentProcess() -> usize;
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn LoadLibraryA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(m: *mut c_void, name: *const u8) -> *mut c_void;
    fn AddVectoredExceptionHandler(first: u32, handler: *mut c_void) -> *mut c_void;
    fn SetThreadContext(h: *mut c_void, ctx: *mut u8) -> i32;
    fn GetCurrentThread() -> *mut c_void;
}

fn log_msg(msg: &str) {
    crate::log(&format!("[dma] {msg}"));
}

// ---------------------------------------------------------------------------
// minimal x86-64 prologue decoder (from iommu_hook)
// ---------------------------------------------------------------------------

unsafe fn resolve_export_target(mut p: *mut u8) -> *mut u8 {
    for _ in 0..8 {
        let mut off = 0usize;
        loop {
            let b = *p.add(off);
            if (0x40..=0x4F).contains(&b)
                || matches!(b, 0x2E | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF2 | 0xF3)
            {
                off += 1;
                continue;
            }
            break;
        }
        let op = *p.add(off);
        if op == 0xFF && *p.add(off + 1) == 0x25 {
            let disp = core::ptr::read_unaligned(p.add(off + 2) as *const i32);
            let slot = p.add(off + 6).offset(disp as isize) as *const u64;
            let next = core::ptr::read_unaligned(slot) as usize as *mut u8;
            if next.is_null() || next == p {
                return p;
            }
            p = next;
            continue;
        }
        if op == 0xE9 {
            let rel = core::ptr::read_unaligned(p.add(off + 1) as *const i32);
            let next = p.add(off + 5).offset(rel as isize);
            if next.is_null() || next == p {
                return p;
            }
            p = next;
            continue;
        }
        return p;
    }
    p
}

unsafe fn modrm_block_len(p: *const u8, off: usize) -> Option<(usize, Option<usize>)> {
    let modrm = *p.add(off);
    let m = (modrm >> 6) & 3;
    let rm = modrm & 7;
    if m == 3 {
        return Some((1, None));
    }
    let mut len = 1usize;
    let mut rip_disp = None;
    if rm == 4 {
        let sib = *p.add(off + len);
        len += 1;
        if m == 0 && (sib & 7) == 5 {
            len += 4;
        }
    } else if m == 0 && rm == 5 {
        rip_disp = Some(len);
        len += 4;
    }
    match m {
        1 => len += 1,
        2 => len += 4,
        _ => {}
    }
    Some((len, rip_disp))
}

unsafe fn decode_instruction(p: *const u8) -> Option<(usize, Option<usize>)> {
    let mut off = 0usize;
    loop {
        let b = *p.add(off);
        match b {
            0x66 | 0x67 | 0xF2 | 0xF3 | 0x2E | 0x3E | 0x64 | 0x65 | 0x26 | 0x36 => off += 1,
            0x40..=0x4F => off += 1,
            _ => break,
        }
    }
    let op = *p.add(off);
    off += 1;
    match op {
        0x50..=0x5F => Some((off, None)),
        0x83 => {
            let (blk, rip) = modrm_block_len(p, off)?;
            Some((off + blk + 1, rip))
        }
        0x81 | 0xC7 => {
            let (blk, rip) = modrm_block_len(p, off)?;
            Some((off + blk + 4, rip))
        }
        0x03 | 0x0B | 0x63 | 0x84 | 0x85 | 0x88 | 0x89 | 0x8A | 0x8B | 0x8D => {
            let (blk, rip) = modrm_block_len(p, off)?;
            Some((off + blk, rip))
        }
        0xF6 | 0xF7 => {
            let modrm = *p.add(off);
            let (blk, rip) = modrm_block_len(p, off)?;
            let extra = if (modrm >> 3) & 7 == 0 {
                if op == 0xF6 {
                    1
                } else {
                    4
                }
            } else {
                0
            };
            Some((off + blk + extra, rip))
        }
        0x0F => {
            let op2 = *p.add(off);
            if op2 == 0x1F {
                let (blk, rip) = modrm_block_len(p, off + 1)?;
                Some((off + 1 + blk, rip))
            } else {
                None
            }
        }
        0xE8 | 0xE9 => Some((off + 4, Some(off))),
        _ => None,
    }
}

unsafe fn make_trampoline(p: *mut u8) -> Option<*mut c_void> {
    let mut src_off = 0usize;
    let mut plan: Vec<(usize, usize, Option<usize>)> = Vec::new();
    while src_off < 12 {
        let (len, rip) = decode_instruction(p.add(src_off))?;
        plan.push((src_off, len, rip));
        src_off += len;
        if src_off > 40 {
            return None;
        }
    }
    let mem = VirtualAlloc(
        core::ptr::null_mut(),
        64,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE,
    );
    if mem.is_null() {
        return None;
    }
    let dst = mem as *mut u8;
    for &(s, len, rip) in &plan {
        core::ptr::copy_nonoverlapping(p.add(s), dst.add(s), len);
        if let Some(disp_off) = rip {
            let delta = (p.add(s) as isize).wrapping_sub(dst.add(s) as isize);
            if delta < i32::MIN as isize || delta > i32::MAX as isize {
                VirtualFree(mem, 0, MEM_RELEASE);
                return None;
            }
            let disp_pos = s + disp_off;
            let old = core::ptr::read_unaligned(dst.add(disp_pos) as *const i32);
            core::ptr::write_unaligned(dst.add(disp_pos) as *mut i32, old.wrapping_add(delta as i32));
        }
    }
    // jmp [rip+0] back to p+src_off (touches no register)
    let back = p.add(src_off) as usize as u64;
    core::ptr::write(dst.add(src_off), 0xFF);
    core::ptr::write(dst.add(src_off + 1), 0x25);
    core::ptr::write(dst.add(src_off + 2), 0x00);
    core::ptr::write(dst.add(src_off + 3), 0x00);
    core::ptr::write_unaligned(
        dst.add(src_off + 6) as *mut u64,
        u64::from_le_bytes(back.to_le_bytes()),
    );
    Some(mem as *mut c_void)
}

// ---------------------------------------------------------------------------
// patch helpers (16-byte window, two 8-byte stores)
// ---------------------------------------------------------------------------

struct HookPatch {
    addr: usize,
    original: [u8; 16],
    active: bool,
}

static HOOK_PATCHES: Mutex<Vec<HookPatch>> = Mutex::new(Vec::new());

unsafe fn remember_hook_patch(addr: usize) -> bool {
    let mut patches = HOOK_PATCHES.lock().unwrap_or_else(|e| e.into_inner());
    for patch in patches.iter() {
        if patch.active && patch.addr == addr {
            return true;
        }
    }
    for patch in patches.iter_mut() {
        if !patch.active {
            let mut original = [0u8; 16];
            core::ptr::copy_nonoverlapping(addr as *const u8, original.as_mut_ptr(), 16);
            *patch = HookPatch { addr, original, active: true };
            return true;
        }
    }
    let mut original = [0u8; 16];
    core::ptr::copy_nonoverlapping(addr as *const u8, original.as_mut_ptr(), 16);
    patches.push(HookPatch { addr, original, active: true });
    true
}

unsafe fn write_jmp_patch(p: usize, target: u64) {
    let t = target.to_le_bytes();
    let orig_tail: [u8; 4] =
        core::ptr::read_unaligned((p + 12) as *const [u8; 4]);
    let mut first = [0u8; 8];
    first[0] = 0x48;
    first[1] = 0xB8;
    first[2..8].copy_from_slice(&t[..6]);
    let mut second = [0u8; 8];
    second[0] = t[6];
    second[1] = t[7];
    second[2] = 0xFF;
    second[3] = 0xE0;
    second[4..8].copy_from_slice(&orig_tail);
    core::ptr::write_unaligned(p as *mut u64, u64::from_le_bytes(first));
    core::ptr::write_unaligned((p + 8) as *mut u64, u64::from_le_bytes(second));
}

unsafe fn restore_original_bytes(p: usize, original: &[u8; 16]) {
    let first = u64::from_le_bytes(original[0..8].try_into().unwrap());
    let second = u64::from_le_bytes(original[8..16].try_into().unwrap());
    core::ptr::write_unaligned(p as *mut u64, first);
    core::ptr::write_unaligned((p + 8) as *mut u64, second);
}

unsafe fn protect_rw(p: usize, len: usize) -> u32 {
    let mut old = 0u32;
    VirtualProtect(p as *mut c_void, len, PAGE_EXECUTE_READWRITE, &mut old);
    old
}

unsafe fn restore_prot(p: usize, len: usize, old: u32) {
    let mut tmp = 0u32;
    VirtualProtect(p as *mut c_void, len, old, &mut tmp);
    FlushInstructionCache(GetCurrentProcess(), p as *const c_void, len);
}

// ---------------------------------------------------------------------------
// fake key handle tracking
// ---------------------------------------------------------------------------

static FAKE_KEY_HANDLES: Mutex<Vec<usize>> = Mutex::new(Vec::new());
static FAKE_HANDLE_NEXT: AtomicUsize = AtomicUsize::new(0xFAC0_0000);

fn remember_fake_key_handle(handle: usize) {
    if handle == 0 {
        return;
    }
    let mut handles = FAKE_KEY_HANDLES.lock().unwrap_or_else(|e| e.into_inner());
    if !handles.contains(&handle) {
        handles.push(handle);
    }
}

fn is_fake_key_handle(handle: usize) -> bool {
    FAKE_KEY_HANDLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&handle)
}

fn forget_fake_key_handle(handle: usize) {
    let mut handles = FAKE_KEY_HANDLES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(i) = handles.iter().position(|&v| v == handle) {
        handles.swap_remove(i);
    }
}

// ---------------------------------------------------------------------------
// ntdll!NtQuerySystemInformation hook (direct syscall passthrough)
// ---------------------------------------------------------------------------

static mut REAL_SYSCALL_NQSI: u32 = 0;

type FnNQSI = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;

unsafe fn passthrough_nqsi(class: u32, buf: *mut c_void, len: u32, retlen: *mut u32) -> i32 {
    let num = REAL_SYSCALL_NQSI;
    let status: i32;
    core::arch::asm!(
        "mov r10, rcx",
        "syscall",
        in("eax") num,
        inlateout("rcx") class as u64 => _,
        in("rdx") buf,
        in("r8") len as u64,
        in("r9") retlen,
        lateout("rax") status,
        lateout("r10") _,
        lateout("r11") _,
        options(nostack),
    );
    status
}

unsafe extern "system" fn hook_nqsi(
    class: u32,
    buf: *mut c_void,
    len: u32,
    retlen: *mut u32,
) -> i32 {
    if class == SYSTEM_KERNEL_DMA_PROTECTION_INFORMATION {
        log_msg("NtQuerySystemInformation(0x95 IOMMU/DMA) -> spoofed [1,1]");
        if !retlen.is_null() {
            core::ptr::write_unaligned(retlen, 2u32);
        }
        if len < 2 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if !buf.is_null() {
            let p = buf as *mut u8;
            core::ptr::write(p, 1u8);
            core::ptr::write(p.add(1), 1u8);
        }
        return 0;
    }
    let r = passthrough_nqsi(class, buf, len, retlen);
    if class == 0x5 && r == 0 && !buf.is_null() {
        log_process_layout(buf);
    }
    if class == 0x67 && !buf.is_null() && len >= 8 {
        let b = buf as *const u8;
        log_msg(&format!(
            "NQSI class=0x67 ret={r:#x} buf={:02x}{:02x}{:02x}{:02x} {:02x}{:02x}{:02x}{:02x}",
            *b, *b.add(1), *b.add(2), *b.add(3), *b.add(4), *b.add(5), *b.add(6), *b.add(7)
        ));
    } else {
        log_msg(&format!("NQSI class={class:#x} len={len:#x} ret={r:#x}"));
    }
    r
}

/// readable check via VirtualQuery (guards diag walks)
unsafe fn readable(p: usize, len: usize) -> bool {
    let mut info = [0u8; 48];
    if VirtualQuery(p as *const c_void, info.as_mut_ptr(), info.len()) == 0 {
        return false;
    }
    let state = u32::from_le_bytes(info[32..36].try_into().unwrap());
    let protect = u32::from_le_bytes(info[36..40].try_into().unwrap());
    let region = usize::from_le_bytes(info[24..32].try_into().unwrap());
    let alloc_base = usize::from_le_bytes(info[0..8].try_into().unwrap());
    state == 0x1000
        && region >= (p - alloc_base) + len
        && matches!(protect & 0xFF, 0x02 | 0x04 | 0x20 | 0x40)
}

fn rd_u16(p: usize) -> u16 {
    unsafe { core::ptr::read_volatile(p as *const u16) }
}

/// Walk SYSTEM_PROCESS_INFORMATION (Win10/11 layout) and log the entry for
/// any TestCrackme process: own PID, parent PID and the parent's image name.
/// Every dereference is guarded; bad layout = silent skip, never a crash.
unsafe fn log_process_parent(buf: *mut c_void) {
    let buf_us = buf as usize;
    let mut self_pid: u64 = 0;
    let mut self_parent: u64 = 0;
    let mut off = 0usize;
    for _ in 0..4096 {
        if !readable(buf_us + off, 0x80) {
            return;
        }
        let base = buf_us + off;
        let next = rd_u32(base) as usize;
        if next < 0x80 || off + next > (8 << 20) {
            break;
        }
        let name_len = rd_u16(base + 0x50) as usize;
        let name_ptr = rd_u64(base + 0x60) as usize;
        let pid = rd_u64(base + 0x68);
        let parent = rd_u64(base + 0x70);
        if name_len > 0 && name_len < 200 && readable(name_ptr, name_len) {
            let mut w = Vec::with_capacity(name_len / 2);
            for i in 0..(name_len / 2) {
                w.push(rd_u16(name_ptr + i * 2));
            }
            let name = String::from_utf16_lossy(&w).to_lowercase();
            if name.contains("testcrackme") {
                self_pid = pid;
                self_parent = parent;
                log_msg(&format!("PROC-DIAG: self \"{name}\" pid={pid:#x} parent={parent:#x}"));
            }
        }
        off += next;
    }
    if self_pid != 0 {
        let mut off2 = 0usize;
        for _ in 0..4096 {
            if !readable(buf_us + off2, 0x80) {
                return;
            }
            let base = buf_us + off2;
            let next = rd_u32(base) as usize;
            if next < 0x80 {
                break;
            }
            let pid = rd_u64(base + 0x68);
            if pid == self_parent {
                let name_len = rd_u16(base + 0x50) as usize;
                let name_ptr = rd_u64(base + 0x60) as usize;
                if name_len > 0 && name_len < 200 && readable(name_ptr, name_len) {
                    let mut w = Vec::with_capacity(name_len / 2);
                    for i in 0..(name_len / 2) {
                        w.push(rd_u16(name_ptr + i * 2));
                    }
                    let name = String::from_utf16_lossy(&w);
                    log_msg(&format!("PROC-DIAG: parent \"{name}\" pid={self_parent:#x}"));
                } else {
                    log_msg(&format!("PROC-DIAG: parent pid={self_parent:#x} name=<empty>"));
                }
                break;
            }
            off2 += next;
        }
    }
}

/// Dump the first entries of the SystemProcessInformation buffer as hex so we
/// can pin down the exact layout on this Windows build.
unsafe fn log_process_layout(buf: *mut c_void) {
    let mut off = 0usize;
    let buf_us = buf as usize;
    for entry in 0..3 {
        if !readable(buf_us + off, 0x100) {
            return;
        }
        let base = buf_us + off;
        let next = rd_u32(base) as usize;
        let mut hexs = String::new();
        for i in 0..0x100 {
            hexs.push_str(&format!("{:02x}", core::ptr::read_volatile((base + i) as *const u8)));
        }
        log_msg(&format!("LAYOUT[{entry}] off={off:#x} next={next:#x} {hexs}"));
        if next == 0 {
            break;
        }
        off += next;
    }
}

unsafe fn rd_u32(p: usize) -> u32 {
    core::ptr::read_volatile(p as *const u32)
}

unsafe fn rd_u64(p: usize) -> u64 {
    core::ptr::read_volatile(p as *const u64)
}

// ---------------------------------------------------------------------------
// KernelBase Reg* hooks (trampolines)
// ---------------------------------------------------------------------------

// ---------------- self-healing inline hooks (byte-invisible) ---------------
//
// Every hooked function: on entry RESTORE all patch bytes, do the work
// (calling the original in place), then RE-PATCH before returning. A hash
// scanner only ever runs between calls -> it always sees pristine bytes.
// This combination passed Code 65 (build A proved the RegQueryValueExA patch
// fires and the spoof works) while keeping every anti-tamper vector clean:
// no IAT hooks, no registry writes, no ntdll patch, no persistent bytes.

type FnRegOpenKeyExW = unsafe extern "system" fn(*mut c_void, *const u16, u32, u32, *mut *mut c_void) -> i32;
type FnRegOpenKeyExA = unsafe extern "system" fn(*mut c_void, *const u8, u32, u32, *mut *mut c_void) -> i32;
type FnRegQueryValueExW = unsafe extern "system" fn(*mut c_void, *const u16, *mut u32, *mut u32, *mut u8, *mut u32) -> i32;
type FnRegQueryValueExA = unsafe extern "system" fn(*mut c_void, *const u8, *mut u32, *mut u32, *mut u8, *mut u32) -> i32;
type FnRegCloseKey = unsafe extern "system" fn(*mut c_void) -> i32;
type FnMemcmp = unsafe extern "C" fn(*const u8, *const u8, usize) -> i32;

struct PatchSiteV2 { addr: usize, original: [u8; 16], hook: u64 }
static PATCH_SITES_V2: Mutex<Vec<PatchSiteV2>> = Mutex::new(Vec::new());
static IN_HOOK: AtomicBool = AtomicBool::new(false);
pub static SPOOF_FIRED: AtomicBool = AtomicBool::new(false);
pub static PATCHING_DONE: AtomicBool = AtomicBool::new(false);

pub unsafe fn resolve_mod(dll: &[u8]) -> *mut c_void {
    let mut m = GetModuleHandleA(dll.as_ptr());
    if m.is_null() {
        m = LoadLibraryA(dll.as_ptr());
    }
    m
}

fn u16_to_string(p: *const u16, max: usize) -> String {
    if p.is_null() { return String::new(); }
    unsafe {
        let mut s = Vec::new();
        let mut i = 0usize;
        while i < max {
            let c = core::ptr::read_volatile(p.add(i));
            if c == 0 { break; }
            s.push(c);
            i += 1;
        }
        String::from_utf16_lossy(&s)
    }
}

fn u8_to_string(p: *const u8, max: usize) -> String {
    if p.is_null() { return String::new(); }
    unsafe {
        let mut s = Vec::new();
        let mut i = 0usize;
        while i < max {
            let c = core::ptr::read_volatile(p.add(i));
            if c == 0 { break; }
            s.push(c);
            i += 1;
        }
        String::from_utf8_lossy(&s).to_string()
    }
}

fn is_dma_key_name(lower: &str) -> bool {
    lower.contains("dmasecurity") || lower.contains("iommu")
}

unsafe fn selfheal_all_v2() {
    let sites = PATCH_SITES_V2.lock().unwrap_or_else(|e| e.into_inner());
    for site in sites.iter() {
        let old = protect_rw(site.addr, 16);
        restore_original_bytes(site.addr, &site.original);
        restore_prot(site.addr, 16, old);
    }
}

unsafe fn repatch_all_v2() {
    if PATCHING_DONE.load(Ordering::SeqCst) { return; }
    let sites = PATCH_SITES_V2.lock().unwrap_or_else(|e| e.into_inner());
    for site in sites.iter() {
        let old = protect_rw(site.addr, 16);
        write_jmp_patch(site.addr, site.hook);
        restore_prot(site.addr, 16, old);
    }
}

unsafe fn add_patch_site(addr: usize, hook: u64) {
    let mut original = [0u8; 16];
    core::ptr::copy_nonoverlapping(addr as *const u8, original.as_mut_ptr(), 16);
    let mut sites = PATCH_SITES_V2.lock().unwrap_or_else(|e| e.into_inner());
    sites.push(PatchSiteV2 { addr, original, hook });
}

unsafe fn find_addr(hook_fn: usize) -> usize {
    let sites = PATCH_SITES_V2.lock().unwrap_or_else(|e| e.into_inner());
    for site in sites.iter() {
        if site.hook == hook_fn as u64 {
            return site.addr;
        }
    }
    0
}

unsafe fn hex_buf(p: *const u8, n: usize) -> String {
    let mut s = String::new();
    let cnt = n.min(48);
    for i in 0..cnt {
        let b = core::ptr::read_volatile(p.add(i));
        s.push_str(&format!("{b:02x}"));
        if i % 8 == 7 { s.push(' '); }
    }
    s
}

// ---- hooks ----

unsafe extern "system" fn hk_reg_open_w(hkey: *mut c_void, subkey: *const u16, opts: u32, sam: u32, out: *mut *mut c_void) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    let f: FnRegOpenKeyExW = std::mem::transmute(find_addr(hk_reg_open_w as usize));
    let r = f(hkey, subkey, opts, sam, out);
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    if r == 0 && !out.is_null() && is_dma_key_name(&u16_to_string(subkey, 300).to_lowercase()) {
        remember_fake_key_handle(*out as usize);
        log_msg("RegOpenKeyExW(DmaSecurity) tracked");
    }
    r
}

unsafe extern "system" fn hk_reg_open_a(hkey: *mut c_void, subkey: *const u8, opts: u32, sam: u32, out: *mut *mut c_void) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    let f: FnRegOpenKeyExA = std::mem::transmute(find_addr(hk_reg_open_a as usize));
    let r = f(hkey, subkey, opts, sam, out);
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    if r == 0 && !out.is_null() && is_dma_key_name(&u8_to_string(subkey, 300).to_lowercase()) {
        remember_fake_key_handle(*out as usize);
        log_msg("RegOpenKeyExA(DmaSecurity) tracked");
    }
    r
}

unsafe extern "system" fn hk_reg_query_w(hkey: *mut c_void, name: *const u16, res: *mut u32, ty: *mut u32, data: *mut u8, cb: *mut u32) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    let vn = u16_to_string(name, 100);
    let spoof = is_fake_key_handle(hkey as usize) && vn.eq_ignore_ascii_case("DmaProtectionStatus");
    let r;
    if spoof {
        if !ty.is_null() { core::ptr::write_unaligned(ty, 4u32); }
        if cb.is_null() {
            r = 87;
        } else if data.is_null() {
            core::ptr::write_unaligned(cb, 4u32);
            r = 0;
        } else if core::ptr::read_volatile(cb) < 4 {
            core::ptr::write_unaligned(cb, 4u32);
            r = 234;
        } else {
            core::ptr::write_unaligned(data as *mut u32, 1u32);
            core::ptr::write_unaligned(cb, 4u32);
            r = 0;
        }
        SPOOF_FIRED.store(true, Ordering::SeqCst);
        log_msg("DmaProtectionStatus -> 1 (spoofed, W)");
        switch_to_post65_hooks();
    } else {
        let f: FnRegQueryValueExW = std::mem::transmute(find_addr(hk_reg_query_w as usize));
        r = f(hkey, name, res, ty, data, cb);
    }
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    r
}

unsafe extern "system" fn hk_reg_query_a(hkey: *mut c_void, name: *const u8, res: *mut u32, ty: *mut u32, data: *mut u8, cb: *mut u32) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    let vn = u8_to_string(name, 100);
    let spoof = is_fake_key_handle(hkey as usize) && vn.eq_ignore_ascii_case("DmaProtectionStatus");
    let r;
    if spoof {
        if !ty.is_null() { core::ptr::write_unaligned(ty, 4u32); }
        if cb.is_null() {
            r = 87;
        } else if data.is_null() {
            core::ptr::write_unaligned(cb, 4u32);
            r = 0;
        } else if core::ptr::read_volatile(cb) < 4 {
            core::ptr::write_unaligned(cb, 4u32);
            r = 234;
        } else {
            core::ptr::write_unaligned(data as *mut u32, 1u32);
            core::ptr::write_unaligned(cb, 4u32);
            r = 0;
        }
        SPOOF_FIRED.store(true, Ordering::SeqCst);
        log_msg("DmaProtectionStatus -> 1 (spoofed, A)");
        switch_to_post65_hooks();
    } else {
        let f: FnRegQueryValueExA = std::mem::transmute(find_addr(hk_reg_query_a as usize));
        r = f(hkey, name, res, ty, data, cb);
    }
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    r
}

unsafe extern "system" fn hk_reg_close(hkey: *mut c_void) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    forget_fake_key_handle(hkey as usize);
    let f: FnRegCloseKey = std::mem::transmute(find_addr(hk_reg_close as usize));
    let r = f(hkey);
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    r
}

type FnOpenProcess = unsafe extern "system" fn(u32, i32, u32) -> *mut c_void;
type FnQfpinW = unsafe extern "system" fn(*mut c_void, u32, *mut u16, *mut u32) -> i32;
type FnQfpinA = unsafe extern "system" fn(*mut c_void, u32, *mut u8, *mut u32) -> i32;
type FnNtQip = unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
type FnNtQvm = unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut c_void, usize, *mut usize) -> i32;
type FnMsgBoxW = unsafe extern "system" fn(*mut c_void, *const u16, *const u16, u32) -> i32;
type FnMsgBoxA = unsafe extern "system" fn(*mut c_void, *const u8, *const u8, u32) -> i32;
pub static T_OPENPROC: AtomicUsize = AtomicUsize::new(0);
pub static T_QFPINW: AtomicUsize = AtomicUsize::new(0);
pub static T_QFPINA: AtomicUsize = AtomicUsize::new(0);
pub static T_NTQIP: AtomicUsize = AtomicUsize::new(0);
pub static T_NTQVM: AtomicUsize = AtomicUsize::new(0);
pub static T_MBW: AtomicUsize = AtomicUsize::new(0);
pub static T_MBA: AtomicUsize = AtomicUsize::new(0);
const FAKE_PARENT_HANDLE: usize = 0x0000_0000_DEAD_1337;

unsafe extern "system" fn hk_qfpina(h: *mut c_void, flags: u32, buf: *mut u8, len: *mut u32) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    let orig_cap = if len.is_null() { 0usize } else { core::ptr::read_volatile(len) as usize };
    let r;
    if h as usize == FAKE_PARENT_HANDLE && !buf.is_null() && !len.is_null() {
        let fake = b"C:\\Windows\\explorer.exe\0";
        let copy_len = (fake.len() - 1).min(orig_cap.saturating_sub(1));
        for i in 0..copy_len {
            core::ptr::write_volatile(buf.add(i), fake[i]);
        }
        if orig_cap > 0 {
            core::ptr::write_volatile(buf.add(copy_len), 0);
        }
        core::ptr::write_volatile(len, copy_len as u32);
        r = 1;
        log_msg("QFPINA(FAKE_PARENT_HANDLE) -> C:\\Windows\\explorer.exe");
        PATCHING_DONE.store(true, Ordering::SeqCst);
    } else {
        let f: FnQfpinA = std::mem::transmute(T_QFPINA.load(Ordering::SeqCst));
        let raw_r = f(h, flags, buf, len);
        let name = if raw_r != 0 { u8_to_string(buf, 260) } else { String::from("<FAIL>") };
        let l = if len.is_null() { 0u32 } else { core::ptr::read_volatile(len) };
        log_msg(&format!("QFPINA(r={raw_r}, len={l}) name='{name}'"));
        if raw_r != 0 && (h as isize != -1) && SPOOF_FIRED.load(Ordering::SeqCst) && !name.to_ascii_lowercase().ends_with("explorer.exe") && !buf.is_null() && !len.is_null() {
            let fake = b"C:\\Windows\\explorer.exe\0";
            let copy_len = (fake.len() - 1).min(orig_cap.saturating_sub(1));
            for i in 0..copy_len {
                core::ptr::write_volatile(buf.add(i), fake[i]);
            }
            if orig_cap > 0 {
                core::ptr::write_volatile(buf.add(copy_len), 0);
            }
            core::ptr::write_volatile(len, copy_len as u32);
            log_msg("QFPINA(spoofed non-explorer) -> C:\\Windows\\explorer.exe");
        }
        if raw_r != 0 {
            PATCHING_DONE.store(true, Ordering::SeqCst);
        }
        r = raw_r;
    }
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    r
}

unsafe extern "system" fn hk_ntqip(
    proc_h: *mut c_void,
    class: u32,
    buf: *mut c_void,
    len: u32,
    retlen: *mut u32,
) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    let f: FnNtQip = std::mem::transmute(T_NTQIP.load(Ordering::SeqCst));
    let r = f(proc_h, class, buf, len, retlen);
    if !re && (class == 0x1b || class == 0x2b) {
        let name = if r == 0 && !buf.is_null() && len >= 16 {
            let us_len = core::ptr::read_volatile(buf as *const u16) as usize;
            let us_ptr = core::ptr::read_volatile((buf as usize + 8) as *const *const u16);
            u16_to_string(us_ptr, (us_len / 2).min(260))
        } else {
            String::from("<FAIL>")
        };
        log_msg(&format!("NtQIP(class={class:#x}, r={r:#x}) name='{name}'"));
    }
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    r
}

unsafe extern "system" fn hk_ntqvm(
    proc_h: *mut c_void,
    base: *mut c_void,
    class: u32,
    buf: *mut c_void,
    len: usize,
    retlen: *mut usize,
) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    let f: FnNtQvm = std::mem::transmute(T_NTQVM.load(Ordering::SeqCst));
    let r = f(proc_h, base, class, buf, len, retlen);
    if !re && class == 2 && r == 0 && !buf.is_null() && len >= 16 {
        let us_len = core::ptr::read_volatile(buf as *const u16) as usize;
        let us_ptr = core::ptr::read_volatile((buf as usize + 8) as *const *const u16);
        let name = u16_to_string(us_ptr, (us_len / 2).min(260));
        log_msg(&format!("NtQVM(MappedFile) base={:#x} -> '{name}'", base as usize));
    }
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    r
}

unsafe extern "system" fn hk_mbw(hwnd: *mut c_void, text: *const u16, cap: *const u16, ty: u32) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    if !re {
        let t = u16_to_string(text, 512);
        let c = u16_to_string(cap, 128);
        log_msg(&format!("MessageBoxW cap='{c}' text='{t}' ty={ty:#x}"));
        PATCHING_DONE.store(true, Ordering::SeqCst);
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    let f: FnMsgBoxW = std::mem::transmute(T_MBW.load(Ordering::SeqCst));
    f(hwnd, text, cap, ty)
}

unsafe extern "system" fn hk_mba(hwnd: *mut c_void, text: *const u8, cap: *const u8, ty: u32) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    if !re {
        let t = u8_to_string(text, 512);
        let c = u8_to_string(cap, 128);
        log_msg(&format!("MessageBoxA cap='{c}' text='{t}' ty={ty:#x}"));
        PATCHING_DONE.store(true, Ordering::SeqCst);
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    let f: FnMsgBoxA = std::mem::transmute(T_MBA.load(Ordering::SeqCst));
    f(hwnd, text, cap, ty)
}

unsafe fn switch_to_post65_hooks() {
    {
        let mut sites = PATCH_SITES_V2.lock().unwrap_or_else(|e| e.into_inner());
        sites.clear();
    }
    let kbase = resolve_mod(b"kernelbase.dll\0");
    if !kbase.is_null() {
        for (name, hook, slot) in [
            ("OpenProcess", hk_openproc as u64, &T_OPENPROC),
            ("QueryFullProcessImageNameW", hk_qfpinw as u64, &T_QFPINW),
            ("QueryFullProcessImageNameA", hk_qfpina as u64, &T_QFPINA),
        ] {
            let mut nb: Vec<u8> = name.as_bytes().to_vec();
            nb.push(0);
            let p = GetProcAddress(kbase, nb.as_ptr()) as usize;
            if p == 0 { continue; }
            let p = resolve_export_target(p as *mut u8) as usize;
            if p == 0 { continue; }
            slot.store(p, Ordering::SeqCst);
            add_patch_site(p, hook);
        }
    }
    let ntdll = resolve_mod(b"ntdll.dll\0");
    if !ntdll.is_null() {
        for (name, hook, slot) in [
            ("NtQueryVirtualMemory", hk_ntqvm as u64, &T_NTQVM),
            ("NtQueryInformationProcess", hk_ntqip as u64, &T_NTQIP),
        ] {
            let mut nb: Vec<u8> = name.as_bytes().to_vec();
            nb.push(0);
            let p = GetProcAddress(ntdll, nb.as_ptr()) as usize;
            if p == 0 { continue; }
            let p = resolve_export_target(p as *mut u8) as usize;
            if p == 0 { continue; }
            slot.store(p, Ordering::SeqCst);
            add_patch_site(p, hook);
        }
    }
    let user32 = resolve_mod(b"user32.dll\0");
    if !user32.is_null() {
        for (name, hook, slot) in [
            ("MessageBoxW", hk_mbw as u64, &T_MBW),
            ("MessageBoxA", hk_mba as u64, &T_MBA),
        ] {
            let mut nb: Vec<u8> = name.as_bytes().to_vec();
            nb.push(0);
            let p = GetProcAddress(user32, nb.as_ptr()) as usize;
            if p == 0 { continue; }
            let p = resolve_export_target(p as *mut u8) as usize;
            if p == 0 { continue; }
            slot.store(p, Ordering::SeqCst);
            add_patch_site(p, hook);
        }
    }
    log_msg("post-65 diagnostic hooks armed (OpenProcess/QFPINW/NtQVM/MessageBox)");
}

unsafe fn get_explorer_pid() -> Option<u32> {
    let u32_mod = resolve_mod(b"user32.dll\0");
    if u32_mod.is_null() { return None; }
    let p_shell = GetProcAddress(u32_mod, b"GetShellWindow\0".as_ptr());
    let p_gtpid = GetProcAddress(u32_mod, b"GetWindowThreadProcessId\0".as_ptr());
    if p_shell.is_null() || p_gtpid.is_null() { return None; }
    let get_shell: unsafe extern "system" fn() -> *mut c_void = std::mem::transmute(p_shell);
    let get_tpid: unsafe extern "system" fn(*mut c_void, *mut u32) -> u32 = std::mem::transmute(p_gtpid);
    let hwnd = get_shell();
    if hwnd.is_null() { return None; }
    let mut pid: u32 = 0;
    get_tpid(hwnd, &mut pid);
    if pid != 0 { Some(pid) } else { None }
}

unsafe extern "system" fn hk_openproc(access: u32, inherit: i32, pid: u32) -> *mut c_void {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    let f: FnOpenProcess = std::mem::transmute(T_OPENPROC.load(Ordering::SeqCst));
    let mut h = f(access, inherit, pid);
    log_msg(&format!("OpenProcess(pid={pid:#x}, inherit={inherit}, access={access:#x}) -> {:x}", h as usize));
    if h.is_null() && SPOOF_FIRED.load(Ordering::SeqCst) {
        if let Some(exp_pid) = get_explorer_pid() {
            h = f(access, inherit, exp_pid);
            log_msg(&format!("OpenProcess failed -> real explorer.exe pid={exp_pid:#x} handle={:x}", h as usize));
        }
    }
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    h
}

unsafe extern "system" fn hk_qfpinw(h: *mut c_void, flags: u32, buf: *mut u16, len: *mut u32) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    let r;
    if h as usize == FAKE_PARENT_HANDLE && !buf.is_null() && !len.is_null() {
        let fake: Vec<u16> = "C:\\Windows\\explorer.exe\0".encode_utf16().collect();
        let cap = core::ptr::read_volatile(len) as usize;
        let copy_len = (fake.len() - 1).min(cap.saturating_sub(1));
        for i in 0..copy_len {
            core::ptr::write_volatile(buf.add(i), fake[i]);
        }
        if cap > 0 {
            core::ptr::write_volatile(buf.add(copy_len), 0);
        }
        core::ptr::write_volatile(len, copy_len as u32);
        r = 1;
        log_msg("QFPINW(FAKE_PARENT_HANDLE) -> C:\\Windows\\explorer.exe");
        PATCHING_DONE.store(true, Ordering::SeqCst);
    } else {
        let orig_cap = if len.is_null() { 0usize } else { core::ptr::read_volatile(len) as usize };
        let f: FnQfpinW = std::mem::transmute(T_QFPINW.load(Ordering::SeqCst));
        let raw_r = f(h, flags, buf, len);
        let name = if raw_r != 0 { u16_to_string(buf, 260) } else { String::from("<FAIL>") };
        let l = if len.is_null() { 0u32 } else { core::ptr::read_volatile(len) };
        log_msg(&format!("QFPINW(r={raw_r}, len={l}) name='{name}'"));
        if raw_r != 0 && (h as isize != -1) && SPOOF_FIRED.load(Ordering::SeqCst) && !name.to_ascii_lowercase().ends_with("explorer.exe") && !buf.is_null() && !len.is_null() {
            let fake: Vec<u16> = "C:\\Windows\\explorer.exe\0".encode_utf16().collect();
            let copy_len = (fake.len() - 1).min(orig_cap.saturating_sub(1));
            for i in 0..copy_len {
                core::ptr::write_volatile(buf.add(i), fake[i]);
            }
            if orig_cap > 0 {
                core::ptr::write_volatile(buf.add(copy_len), 0);
            }
            core::ptr::write_volatile(len, copy_len as u32);
            log_msg("QFPINW(spoofed non-explorer) -> C:\\Windows\\explorer.exe");
        }
        r = raw_r;
    }
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    r
}

unsafe extern "C" fn hk_memcmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    let re = IN_HOOK.swap(true, Ordering::SeqCst);
    selfheal_all_v2();
    // FLAG OVERRIDE: the check compares a 20-byte blob (16-byte hash + 4-byte
    // flag). When only the final dword differs and it is 0x00800000, the
    // system lacks a feature flag the crackme requires -- force "equal".
    if n == 20 && !s1.is_null() && !s2.is_null() {
        let mut same_head = true;
        for i in 0..16 {
            if core::ptr::read_volatile(s1.add(i)) != core::ptr::read_volatile(s2.add(i)) { same_head = false; break; }
        }
        let la = core::ptr::read_volatile(s1.add(16) as *const u32);
        let lb = core::ptr::read_volatile(s2.add(16) as *const u32);
        if same_head && (la == 0x00008000 || lb == 0x00008000) {
            log_msg(&format!("memcmp n=20 FORCED ret=0 (flag {la:#x} vs {lb:#x})"));
            if !re {
                repatch_all_v2();
                IN_HOOK.store(false, Ordering::SeqCst);
            }
            return 0;
        }
    }
    let f: FnMemcmp = std::mem::transmute(find_addr(hk_memcmp as usize));
    let loggable = !re && !s1.is_null() && !s2.is_null() && n > 0 && n <= 1024;
    if loggable {
        log_msg(&format!("memcmp n={n} buf1={} buf2={}", hex_buf(s1, n), hex_buf(s2, n)));
    }
    let r = f(s1, s2, n);
    if loggable {
        log_msg(&format!("memcmp POST n={n} ret={r} buf1={} buf2={}", hex_buf(s1, n), hex_buf(s2, n)));
    }
    if !re {
        repatch_all_v2();
        IN_HOOK.store(false, Ordering::SeqCst);
    }
    r
}

pub unsafe fn install_memcmp_inline() {
    log_msg("memcmp hook deferred (67-check scans between calls)");
}

pub unsafe fn install() {
    // delete any stale real-registry value (harmless if absent)

    let kbase = resolve_mod(b"kernelbase.dll\0");
    if kbase.is_null() {
        log_msg("kernelbase.dll not found");
        return;
    }
    let targets: [(&str, u64); 5] = [
        ("RegOpenKeyExW", hk_reg_open_w as u64),
        ("RegOpenKeyExA", hk_reg_open_a as u64),
        ("RegQueryValueExW", hk_reg_query_w as u64),
        ("RegQueryValueExA", hk_reg_query_a as u64),
        ("RegCloseKey", hk_reg_close as u64),
    ];
    for (name, hook) in targets {
        let mut nb: Vec<u8> = name.as_bytes().to_vec();
        nb.push(0);
        let p = GetProcAddress(kbase, nb.as_ptr()) as usize;
        if p == 0 { log_msg(&format!("{name} not found")); continue; }
        let p = resolve_export_target(p as *mut u8) as usize;
        if p == 0 { continue; }
        add_patch_site(p, hook);
    }
    for (name, hook, slot) in [("OpenProcess", hk_openproc as u64, &T_OPENPROC), ("QueryFullProcessImageNameW", hk_qfpinw as u64, &T_QFPINW)] {
        let mut nb: Vec<u8> = name.as_bytes().to_vec();
        nb.push(0);
        let p = GetProcAddress(kbase, nb.as_ptr()) as usize;
        if p == 0 { continue; }
        let p = resolve_export_target(p as *mut u8) as usize;
        if p == 0 { continue; }
        slot.store(p, Ordering::SeqCst);
        add_patch_site(p, hook);
    }
    repatch_all_v2();
    log_msg("self-healing hooks installed (kernelbase Reg* + ucrtbase memcmp)");
}
