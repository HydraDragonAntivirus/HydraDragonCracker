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
    log_msg(&format!("NQSI class={class:#x} len={len:#x} ret={r:#x}"));
    r
}

// ---------------------------------------------------------------------------
// KernelBase Reg* hooks (trampolines)
// ---------------------------------------------------------------------------

type FnRegOpenKeyExW = unsafe extern "system" fn(*mut c_void, *const u16, u32, u32, *mut *mut c_void) -> i32;
type FnRegOpenKeyExA = unsafe extern "system" fn(*mut c_void, *const u8, u32, u32, *mut *mut c_void) -> i32;
type FnRegQueryValueExW = unsafe extern "system" fn(*mut c_void, *const u16, *mut u32, *mut u32, *mut u8, *mut u32) -> i32;
type FnRegQueryValueExA = unsafe extern "system" fn(*mut c_void, *const u8, *mut u32, *mut u32, *mut u8, *mut u32) -> i32;
type FnRegCloseKey = unsafe extern "system" fn(*mut c_void) -> i32;

static mut REAL_REG_OPEN_KEY_EX_W: Option<FnRegOpenKeyExW> = None;
static mut REAL_REG_OPEN_KEY_EX_A: Option<FnRegOpenKeyExA> = None;
static mut REAL_REG_QUERY_VALUE_EX_W: Option<FnRegQueryValueExW> = None;
static mut REAL_REG_QUERY_VALUE_EX_A: Option<FnRegQueryValueExA> = None;
static mut REAL_REG_CLOSE_KEY: Option<FnRegCloseKey> = None;

fn u16_to_string(p: *const u16, max: usize) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut s = Vec::new();
        let mut i = 0usize;
        while i < max {
            let c = *p.add(i);
            if c == 0 {
                break;
            }
            s.push(c);
            i += 1;
        }
        String::from_utf16_lossy(&s)
    }
}

fn u8_to_string(p: *const u8, max: usize) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut s = Vec::new();
        let mut i = 0usize;
        while i < max {
            let c = *p.add(i);
            if c == 0 {
                break;
            }
            s.push(c);
            i += 1;
        }
        String::from_utf8_lossy(&s).to_string()
    }
}

fn is_dma_key_name(lower: &str) -> bool {
    lower.contains("dmasecurity") || lower.contains("iommu")
}

unsafe extern "system" fn hook_reg_open_key_ex_w(
    hkey: *mut c_void,
    subkey: *const u16,
    opts: u32,
    sam: u32,
    result: *mut *mut c_void,
) -> i32 {
    let name = u16_to_string(subkey, 300);
    let lower = name.to_lowercase();
    if is_dma_key_name(&lower) {
        let real = REAL_REG_OPEN_KEY_EX_W.take();
        let r = if let Some(f) = real {
            let status = f(hkey, subkey, opts, sam, result);
            REAL_REG_OPEN_KEY_EX_W = Some(f);
            status
        } else {
            2
        };
        if r == 0 && !result.is_null() {
            remember_fake_key_handle(*result as usize);
            log_msg(&format!("RegOpenKeyExW('{}') -> values emulated", name));
        }
        return r;
    }
    let real = REAL_REG_OPEN_KEY_EX_W.take();
    let out = if let Some(f) = real {
        let r = f(hkey, subkey, opts, sam, result);
        REAL_REG_OPEN_KEY_EX_W = Some(f);
        r
    } else {
        2
    };
    out
}

unsafe extern "system" fn hook_reg_open_key_ex_a(
    hkey: *mut c_void,
    subkey: *const u8,
    opts: u32,
    sam: u32,
    result: *mut *mut c_void,
) -> i32 {
    let name = u8_to_string(subkey, 300);
    let lower = name.to_lowercase();
    if is_dma_key_name(&lower) {
        let real = REAL_REG_OPEN_KEY_EX_A.take();
        let r = if let Some(f) = real {
            let status = f(hkey, subkey, opts, sam, result);
            REAL_REG_OPEN_KEY_EX_A = Some(f);
            status
        } else {
            2
        };
        if r == 0 && !result.is_null() {
            remember_fake_key_handle(*result as usize);
            log_msg(&format!("RegOpenKeyExA('{}') -> values emulated", name));
        }
        return r;
    }
    let real = REAL_REG_OPEN_KEY_EX_A.take();
    let out = if let Some(f) = real {
        let r = f(hkey, subkey, opts, sam, result);
        REAL_REG_OPEN_KEY_EX_A = Some(f);
        r
    } else {
        2
    };
    out
}

unsafe extern "system" fn hook_reg_query_value_ex_w(
    hkey: *mut c_void,
    val_name: *const u16,
    reserved: *mut u32,
    val_type: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> i32 {
    let name = u16_to_string(val_name, 100);
    if is_fake_key_handle(hkey as usize) && name.eq_ignore_ascii_case("DmaProtectionStatus") {
        if !val_type.is_null() {
            *val_type = 4; // REG_DWORD
        }
        if cb_data.is_null() {
            return 87;
        }
        if data.is_null() {
            *cb_data = 4;
            return 0;
        }
        if *cb_data < 4 {
            *cb_data = 4;
            return 234;
        }
        core::ptr::write_unaligned(data as *mut u32, 1u32);
        *cb_data = 4;
        log_msg("DmaProtectionStatus -> 1 (spoofed)");
        return 0;
    }
    let real = REAL_REG_QUERY_VALUE_EX_W.take();
    let out = if let Some(f) = real {
        let r = f(hkey, val_name, reserved, val_type, data, cb_data);
        REAL_REG_QUERY_VALUE_EX_W = Some(f);
        r
    } else {
        2
    };
    out
}

unsafe extern "system" fn hook_reg_query_value_ex_a(
    hkey: *mut c_void,
    val_name: *const u8,
    reserved: *mut u32,
    val_type: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> i32 {
    let name = u8_to_string(val_name, 100);
    if is_fake_key_handle(hkey as usize) && name.eq_ignore_ascii_case("DmaProtectionStatus") {
        if !val_type.is_null() {
            *val_type = 4;
        }
        if cb_data.is_null() {
            return 87;
        }
        if data.is_null() {
            *cb_data = 4;
            return 0;
        }
        if *cb_data < 4 {
            *cb_data = 4;
            return 234;
        }
        core::ptr::write_unaligned(data as *mut u32, 1u32);
        *cb_data = 4;
        log_msg("DmaProtectionStatus -> 1 (spoofed, A)");
        return 0;
    }
    let real = REAL_REG_QUERY_VALUE_EX_A.take();
    let out = if let Some(f) = real {
        let r = f(hkey, val_name, reserved, val_type, data, cb_data);
        REAL_REG_QUERY_VALUE_EX_A = Some(f);
        r
    } else {
        2
    };
    out
}

unsafe extern "system" fn hook_reg_close_key(hkey: *mut c_void) -> i32 {
    if is_fake_key_handle(hkey as usize) {
        forget_fake_key_handle(hkey as usize);
        return 0;
    }
    let real = REAL_REG_CLOSE_KEY.take();
    let out = if let Some(f) = real {
        let r = f(hkey);
        REAL_REG_CLOSE_KEY = Some(f);
        r
    } else {
        0
    };
    out
}

// ---------------------------------------------------------------------------
// install
// ---------------------------------------------------------------------------

unsafe fn resolve_mod(dll: &[u8]) -> *mut c_void {
    let mut m = GetModuleHandleA(dll.as_ptr());
    if m.is_null() {
        m = LoadLibraryA(dll.as_ptr());
    }
    m
}

pub unsafe fn install() {
    // ntdll!NtQuerySystemInformation
    let ntdll = resolve_mod(b"ntdll.dll\0");
    if !ntdll.is_null() {
        let mut addr = GetProcAddress(ntdll, b"NtQuerySystemInformation\0".as_ptr()) as *mut u8;
        if !addr.is_null() {
            addr = resolve_export_target(addr);
            // save syscall number from the stub: mov r10,rcx; mov eax,SSN
            if *addr == 0x4C && *addr.add(1) == 0x8B && *addr.add(2) == 0xD1 && *addr.add(3) == 0xB8 {
                let ssn = core::ptr::read_unaligned(addr.add(4) as *const u32);
                REAL_SYSCALL_NQSI = ssn;
                remember_hook_patch(addr as usize);
                let old = protect_rw(addr as usize, 16);
                write_jmp_patch(addr as usize, hook_nqsi as u64);
                restore_prot(addr as usize, 16, old);
                log_msg(&format!("ntdll!NtQuerySystemInformation hooked (SSN={ssn:#x})"));
            } else {
                log_msg("ntdll!NtQuerySystemInformation stub pattern mismatch");
            }
        }
    }

    // KernelBase Reg* hooks with trampolines
    let kbase = resolve_mod(b"kernelbase.dll\0");
    if kbase.is_null() {
        log_msg("kernelbase.dll not found");
        return;
    }

    let mut addr = GetProcAddress(kbase, b"RegOpenKeyExW\0".as_ptr()) as *mut u8;
    if !addr.is_null() {
        let addr = resolve_export_target(addr);
        if let Some(tramp) = make_trampoline(addr) {
            remember_hook_patch(addr as usize);
            let old = protect_rw(addr as usize, 16);
            write_jmp_patch(addr as usize, hook_reg_open_key_ex_w as u64);
            restore_prot(addr as usize, 16, old);
            REAL_REG_OPEN_KEY_EX_W = Some(core::mem::transmute(tramp));
            log_msg("KernelBase!RegOpenKeyExW hooked");
        }
    }
    let mut addr = GetProcAddress(kbase, b"RegOpenKeyExA\0".as_ptr()) as *mut u8;
    if !addr.is_null() {
        let addr = resolve_export_target(addr);
        if let Some(tramp) = make_trampoline(addr) {
            remember_hook_patch(addr as usize);
            let old = protect_rw(addr as usize, 16);
            write_jmp_patch(addr as usize, hook_reg_open_key_ex_a as u64);
            restore_prot(addr as usize, 16, old);
            REAL_REG_OPEN_KEY_EX_A = Some(core::mem::transmute(tramp));
            log_msg("KernelBase!RegOpenKeyExA hooked");
        }
    }
    let mut addr = GetProcAddress(kbase, b"RegQueryValueExW\0".as_ptr()) as *mut u8;
    if !addr.is_null() {
        let addr = resolve_export_target(addr);
        if let Some(tramp) = make_trampoline(addr) {
            remember_hook_patch(addr as usize);
            let old = protect_rw(addr as usize, 16);
            write_jmp_patch(addr as usize, hook_reg_query_value_ex_w as u64);
            restore_prot(addr as usize, 16, old);
            REAL_REG_QUERY_VALUE_EX_W = Some(core::mem::transmute(tramp));
            log_msg("KernelBase!RegQueryValueExW hooked");
        }
    }
    let mut addr = GetProcAddress(kbase, b"RegQueryValueExA\0".as_ptr()) as *mut u8;
    if !addr.is_null() {
        let addr = resolve_export_target(addr);
        if let Some(tramp) = make_trampoline(addr) {
            remember_hook_patch(addr as usize);
            let old = protect_rw(addr as usize, 16);
            write_jmp_patch(addr as usize, hook_reg_query_value_ex_a as u64);
            restore_prot(addr as usize, 16, old);
            REAL_REG_QUERY_VALUE_EX_A = Some(core::mem::transmute(tramp));
            log_msg("KernelBase!RegQueryValueExA hooked");
        }
    }
    let mut addr = GetProcAddress(kbase, b"RegCloseKey\0".as_ptr()) as *mut u8;
    if !addr.is_null() {
        let addr = resolve_export_target(addr);
        if let Some(tramp) = make_trampoline(addr) {
            remember_hook_patch(addr as usize);
            let old = protect_rw(addr as usize, 16);
            write_jmp_patch(addr as usize, hook_reg_close_key as u64);
            restore_prot(addr as usize, 16, old);
            REAL_REG_CLOSE_KEY = Some(core::mem::transmute(tramp));
            log_msg("KernelBase!RegCloseKey hooked");
        }
    }
}
