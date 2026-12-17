//! Permanent thread-safe trampoline hooks for DMA/IOMMU spoofing and process-identity masking:
//! - inline trampoline hooks on KernelBase!RegOpenKeyExW/A, RegQueryValueExW/A, RegCloseKey:
//!   emulates DmaProtectionStatus=1 (REG_DWORD) under SYSTEM\CurrentControlSet\Control\DmaSecurity
//!   for both initial startup checks and periodic post-GUI watchdog checks
//! - inline trampoline hooks on KernelBase!OpenProcess + QueryFullProcessImageNameW/A:
//!   spoofs parent/launcher identity as C:\Windows\explorer.exe
//! - inline trampoline hooks on user32!MessageBoxW/A: diagnostic logging

#![allow(dead_code)]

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

/// Win10/11 ntdll syscall stub decoder:
/// 4C 8B D1            mov r10, rcx
/// B8 imm32            mov eax, <ssn>
/// [F6 04 25 08 0F FE 7F 01]  test byte ptr [SharedUserData+0x308], 1
/// 0F 05               syscall
/// C3 | C2 imm16 | CD 2E   ret
unsafe fn decode_syscall_stub(p: *const u8) -> Option<(usize, Option<usize>)> {
    if *p != 0x4C || *p.add(1) != 0x8B || *p.add(2) != 0xD1 || *p.add(3) != 0xB8 {
        return None;
    }
    let mut len = 8usize;
    if *p.add(8) == 0xF6 && *p.add(9) == 0x04 && *p.add(10) == 0x25 {
        len += 8;
    }
    // Win11: optional jne +3 (CFG stub) before syscall
    if *p.add(len) == 0x75 {
        len += 2;
    }
    if *p.add(len) == 0x0F && *p.add(len + 1) == 0x05 {
        len += 2;
    } else {
        return None;
    }
    if *p.add(len) == 0xC3 {
        len += 1;
    } else if *p.add(len) == 0xC2 {
        len += 3;
    } else if *p.add(len) == 0xCD && *p.add(len + 1) == 0x2E {
        len += 2;
        if *p.add(len) == 0xC3 {
            len += 1;
        }
    } else {
        return None;
    }
    Some((len, None))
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
        0x03 | 0x0B | 0x31 | 0x33 | 0x39 | 0x3B | 0x63 | 0x84 | 0x85 | 0x88 | 0x89 | 0x8A | 0x8B | 0x8D => {
            let (blk, rip) = modrm_block_len(p, off)?;
            Some((off + blk, rip.map(|r| off + r)))
        }
        0x83 => {
            let (blk, rip) = modrm_block_len(p, off)?;
            Some((off + blk + 1, rip.map(|r| off + r)))
        }
        0x81 | 0xC7 => {
            let (blk, rip) = modrm_block_len(p, off)?;
            Some((off + blk + 4, rip.map(|r| off + r)))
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
            Some((off + blk + extra, rip.map(|r| off + r)))
        }
        0x0F => {
            let op2 = *p.add(off);
            if op2 == 0x1F {
                let (blk, rip) = modrm_block_len(p, off + 1)?;
                Some((off + 1 + blk, rip.map(|r| off + 1 + r)))
            } else {
                None
            }
        }
        0xE8 | 0xE9 => Some((off + 4, Some(off))),
        _ => None,
    }
}

unsafe fn alloc_trampoline_mem(target: usize, needs_near: bool) -> *mut c_void {
    if !needs_near {
        return VirtualAlloc(
            core::ptr::null_mut(),
            64,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        );
    }
    let aligned = target & !0xFFFFusize;
    let max_delta = 0x7000_0000usize;
    for step in 1usize..=4096 {
        let delta = step * 0x10000usize;
        if delta > max_delta {
            break;
        }
        if let Some(hi) = aligned.checked_add(delta) {
            let mem = VirtualAlloc(
                hi as *mut c_void,
                64,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            );
            if !mem.is_null() {
                return mem;
            }
        }
        if let Some(lo) = aligned.checked_sub(delta) {
            if lo >= 0x10000 {
                let mem = VirtualAlloc(
                    lo as *mut c_void,
                    64,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                );
                if !mem.is_null() {
                    return mem;
                }
            }
        }
    }
    core::ptr::null_mut()
}

unsafe fn make_trampoline(p: *mut u8) -> Option<*mut c_void> {
    // syscall stub pattern: mov r10,rcx; mov eax,imm32; [test byte [0x7FFE0F08],1;]
    // syscall; ret/C3/C2/CD 2E — ntdll Nt* stubs (NtCreateThreadEx etc.)
    if let Some((stub_len, _rip)) = decode_syscall_stub(p) {
        let mem = alloc_trampoline_mem(p as usize, false);
        if mem.is_null() {
            return None;
        }
        let dst = mem as *mut u8;
        core::ptr::copy_nonoverlapping(p, dst, stub_len);
        // jmp [rip+0] back to p+stub_len (touches no register)
        let back = p.add(stub_len) as usize as u64;
        core::ptr::write(dst.add(stub_len), 0xFF);
        core::ptr::write(dst.add(stub_len + 1), 0x25);
        core::ptr::write(dst.add(stub_len + 2), 0x00);
        core::ptr::write(dst.add(stub_len + 3), 0x00);
        core::ptr::write(dst.add(stub_len + 4), 0x00);
        core::ptr::write(dst.add(stub_len + 5), 0x00);
        core::ptr::write_unaligned(
            dst.add(stub_len + 6) as *mut u64,
            u64::from_le_bytes(back.to_le_bytes()),
        );
        FlushInstructionCache(GetCurrentProcess(), mem, 64);
        let old = protect_rw(p as usize, stub_len + 16);
        if old == 0 {
            return None;
        }
        write_jmp_patch(p as usize, dst as u64);
        restore_prot(p as usize, stub_len + 16, old);
        return Some(mem as *mut c_void);
    }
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
    let needs_near = plan.iter().any(|x| x.2.is_some());
    let mem = alloc_trampoline_mem(p as usize, needs_near);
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
    core::ptr::write(dst.add(src_off + 4), 0x00);
    core::ptr::write(dst.add(src_off + 5), 0x00);
    core::ptr::write_unaligned(
        dst.add(src_off + 6) as *mut u64,
        u64::from_le_bytes(back.to_le_bytes()),
    );
    FlushInstructionCache(GetCurrentProcess(), mem, 64);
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
// KernelBase / User32 permanent thread-safe trampoline hooks
// ---------------------------------------------------------------------------

type FnRegOpenKeyExW = unsafe extern "system" fn(*mut c_void, *const u16, u32, u32, *mut *mut c_void) -> i32;
type FnRegOpenKeyExA = unsafe extern "system" fn(*mut c_void, *const u8, u32, u32, *mut *mut c_void) -> i32;
type FnRegQueryValueExW = unsafe extern "system" fn(*mut c_void, *const u16, *mut u32, *mut u32, *mut u8, *mut u32) -> i32;
type FnRegQueryValueExA = unsafe extern "system" fn(*mut c_void, *const u8, *mut u32, *mut u32, *mut u8, *mut u32) -> i32;
type FnRegCloseKey = unsafe extern "system" fn(*mut c_void) -> i32;
type FnOpenProcess = unsafe extern "system" fn(u32, i32, u32) -> *mut c_void;
type FnQfpinW = unsafe extern "system" fn(*mut c_void, u32, *mut u16, *mut u32) -> i32;
type FnQfpinA = unsafe extern "system" fn(*mut c_void, u32, *mut u8, *mut u32) -> i32;
type FnMsgBoxW = unsafe extern "system" fn(*mut c_void, *const u16, *const u16, u32) -> i32;
type FnMsgBoxA = unsafe extern "system" fn(*mut c_void, *const u8, *const u8, u32) -> i32;

pub static SPOOF_FIRED: AtomicBool = AtomicBool::new(false);

static T_REG_OPEN_W: AtomicUsize = AtomicUsize::new(0);
static T_REG_OPEN_A: AtomicUsize = AtomicUsize::new(0);
static T_REG_QUERY_W: AtomicUsize = AtomicUsize::new(0);
static T_REG_QUERY_A: AtomicUsize = AtomicUsize::new(0);
static T_REG_CLOSE: AtomicUsize = AtomicUsize::new(0);
pub static T_OPENPROC: AtomicUsize = AtomicUsize::new(0);
pub static T_QFPINW: AtomicUsize = AtomicUsize::new(0);
pub static T_QFPINA: AtomicUsize = AtomicUsize::new(0);
pub static T_MBW: AtomicUsize = AtomicUsize::new(0);
pub static T_MBA: AtomicUsize = AtomicUsize::new(0);

static OPENPROC_LOG_CNT: AtomicUsize = AtomicUsize::new(0);
static QFPIN_LOG_CNT: AtomicUsize = AtomicUsize::new(0);
static DMA_LOG_CNT: AtomicUsize = AtomicUsize::new(0);
const FAKE_PARENT_HANDLE: usize = 0x0000_0000_DEAD_1337;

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

unsafe fn prepare_trampoline(module: *mut c_void, name: &str) -> Option<(usize, usize)> {
    let mut nb: Vec<u8> = name.as_bytes().to_vec();
    nb.push(0);
    let raw = GetProcAddress(module, nb.as_ptr()) as usize;
    if raw == 0 {
        log_msg(&format!("{name}: export not found"));
        return None;
    }
    let p = resolve_export_target(raw as *mut u8) as usize;
    if p == 0 {
        log_msg(&format!("{name}: resolve_export_target returned 0"));
        return None;
    }
    let Some(tramp) = make_trampoline(p as *mut u8) else {
        log_msg(&format!("{name}: trampoline failed"));
        return None;
    };
    Some((p, tramp as usize))
}

unsafe fn commit_trampoline_patch(p: usize, hook: u64) {
    let old = protect_rw(p, 16);
    write_jmp_patch(p, hook);
    restore_prot(p, 16, old);
}

unsafe fn install_trampoline_hook(
    module: *mut c_void,
    name: &str,
    hook: u64,
    slot: &AtomicUsize,
) -> bool {
    let Some((p, tramp)) = prepare_trampoline(module, name) else {
        return false;
    };
    slot.store(tramp, Ordering::SeqCst);
    commit_trampoline_patch(p, hook);
    true
}

pub unsafe fn install_trampoline_into(
    dll: &[u8],
    name: &str,
    hook: u64,
    out_tramp: *mut usize,
) -> bool {
    let module = resolve_mod(dll);
    if module.is_null() {
        log_msg(&format!("{name}: module not loaded"));
        return false;
    }
    let Some((p, tramp)) = prepare_trampoline(module, name) else {
        return false;
    };
    core::ptr::write_volatile(out_tramp, tramp);
    commit_trampoline_patch(p, hook);
    true
}

unsafe fn write_spoofed_dma_dword(
    ty: *mut u32,
    data: *mut u8,
    cb: *mut u32,
    label: &str,
) -> i32 {
    if !ty.is_null() {
        core::ptr::write_unaligned(ty, 4u32);
    }
    let r = if cb.is_null() {
        87
    } else if data.is_null() {
        core::ptr::write_unaligned(cb, 4u32);
        0
    } else if core::ptr::read_volatile(cb) < 4 {
        core::ptr::write_unaligned(cb, 4u32);
        234
    } else {
        core::ptr::write_unaligned(data as *mut u32, 1u32);
        core::ptr::write_unaligned(cb, 4u32);
        0
    };
    SPOOF_FIRED.store(true, Ordering::SeqCst);
    if DMA_LOG_CNT.fetch_add(1, Ordering::Relaxed) < 12 {
        log_msg(&format!("DmaProtectionStatus -> 1 (spoofed, {label}, r={r})"));
    }
    r
}

unsafe fn write_fake_explorer_a(buf: *mut u8, len: *mut u32, cap: usize) {
    let fake = b"C:\\Windows\\explorer.exe\0";
    let copy_len = (fake.len() - 1).min(cap.saturating_sub(1));
    for i in 0..copy_len {
        core::ptr::write_volatile(buf.add(i), fake[i]);
    }
    if cap > 0 {
        core::ptr::write_volatile(buf.add(copy_len), 0);
    }
    core::ptr::write_volatile(len, copy_len as u32);
}

unsafe fn write_fake_explorer_w(buf: *mut u16, len: *mut u32, cap: usize) {
    let fake: Vec<u16> = "C:\\Windows\\explorer.exe\0".encode_utf16().collect();
    let copy_len = (fake.len() - 1).min(cap.saturating_sub(1));
    for i in 0..copy_len {
        core::ptr::write_volatile(buf.add(i), fake[i]);
    }
    if cap > 0 {
        core::ptr::write_volatile(buf.add(copy_len), 0);
    }
    core::ptr::write_volatile(len, copy_len as u32);
}

// ---- hooks ----

unsafe extern "system" fn hk_reg_open_w(
    hkey: *mut c_void,
    subkey: *const u16,
    opts: u32,
    sam: u32,
    out: *mut *mut c_void,
) -> i32 {
    let f: FnRegOpenKeyExW = std::mem::transmute(T_REG_OPEN_W.load(Ordering::SeqCst));
    let r = f(hkey, subkey, opts, sam, out);
    if r == 0 && !out.is_null() && is_dma_key_name(&u16_to_string(subkey, 300).to_lowercase()) {
        remember_fake_key_handle(*out as usize);
        if DMA_LOG_CNT.fetch_add(1, Ordering::Relaxed) < 12 {
            log_msg("RegOpenKeyExW(DmaSecurity) tracked");
        }
    }
    r
}

unsafe extern "system" fn hk_reg_open_a(
    hkey: *mut c_void,
    subkey: *const u8,
    opts: u32,
    sam: u32,
    out: *mut *mut c_void,
) -> i32 {
    let f: FnRegOpenKeyExA = std::mem::transmute(T_REG_OPEN_A.load(Ordering::SeqCst));
    let r = f(hkey, subkey, opts, sam, out);
    if r == 0 && !out.is_null() && is_dma_key_name(&u8_to_string(subkey, 300).to_lowercase()) {
        remember_fake_key_handle(*out as usize);
        if DMA_LOG_CNT.fetch_add(1, Ordering::Relaxed) < 12 {
            log_msg("RegOpenKeyExA(DmaSecurity) tracked");
        }
    }
    r
}

unsafe extern "system" fn hk_reg_query_w(
    hkey: *mut c_void,
    name: *const u16,
    res: *mut u32,
    ty: *mut u32,
    data: *mut u8,
    cb: *mut u32,
) -> i32 {
    let vn = u16_to_string(name, 100);
    if is_fake_key_handle(hkey as usize) && vn.eq_ignore_ascii_case("DmaProtectionStatus") {
        return write_spoofed_dma_dword(ty, data, cb, "W");
    }
    let f: FnRegQueryValueExW = std::mem::transmute(T_REG_QUERY_W.load(Ordering::SeqCst));
    f(hkey, name, res, ty, data, cb)
}

unsafe extern "system" fn hk_reg_query_a(
    hkey: *mut c_void,
    name: *const u8,
    res: *mut u32,
    ty: *mut u32,
    data: *mut u8,
    cb: *mut u32,
) -> i32 {
    let vn = u8_to_string(name, 100);
    if is_fake_key_handle(hkey as usize) && vn.eq_ignore_ascii_case("DmaProtectionStatus") {
        return write_spoofed_dma_dword(ty, data, cb, "A");
    }
    let f: FnRegQueryValueExA = std::mem::transmute(T_REG_QUERY_A.load(Ordering::SeqCst));
    f(hkey, name, res, ty, data, cb)
}

unsafe extern "system" fn hk_reg_close(hkey: *mut c_void) -> i32 {
    forget_fake_key_handle(hkey as usize);
    let f: FnRegCloseKey = std::mem::transmute(T_REG_CLOSE.load(Ordering::SeqCst));
    f(hkey)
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
    let f: FnOpenProcess = std::mem::transmute(T_OPENPROC.load(Ordering::SeqCst));
    let mut h = f(access, inherit, pid);
    if OPENPROC_LOG_CNT.fetch_add(1, Ordering::Relaxed) < 30 {
        log_msg(&format!(
            "OpenProcess(pid={pid:#x}, inherit={inherit}, access={access:#x}) -> {:x}",
            h as usize
        ));
    }
    if h.is_null() && SPOOF_FIRED.load(Ordering::SeqCst) {
        if let Some(exp_pid) = get_explorer_pid() {
            h = f(access, inherit, exp_pid);
            if DMA_LOG_CNT.fetch_add(1, Ordering::Relaxed) < 12 {
                log_msg(&format!(
                    "OpenProcess failed -> real explorer.exe pid={exp_pid:#x} handle={:x}",
                    h as usize
                ));
            }
        }
    }
    h
}

unsafe extern "system" fn hk_qfpina(h: *mut c_void, flags: u32, buf: *mut u8, len: *mut u32) -> i32 {
    let orig_cap = if len.is_null() { 0usize } else { core::ptr::read_volatile(len) as usize };
    if h as usize == FAKE_PARENT_HANDLE && !buf.is_null() && !len.is_null() {
        write_fake_explorer_a(buf, len, orig_cap);
        log_msg("QFPINA(FAKE_PARENT_HANDLE) -> C:\\Windows\\explorer.exe");
        return 1;
    }
    let f: FnQfpinA = std::mem::transmute(T_QFPINA.load(Ordering::SeqCst));
    let raw_r = f(h, flags, buf, len);
    if raw_r == 0 && !buf.is_null() && !len.is_null() {
        // Launch-method check: parent identity query failed -> synthesize
        // explorer.exe so a double-click launch looks legitimate.
        write_fake_explorer_a(buf, len, orig_cap);
        log_msg(&format!(
            "QFPINA(raw FAIL h={:x} gle={}) -> synthesized C:\\Windows\\explorer.exe",
            h as usize,
            crate::last_error()
        ));
        return 1;
    }
    let name = if raw_r != 0 { u8_to_string(buf, 260) } else { String::from("<FAIL>") };
    if QFPIN_LOG_CNT.fetch_add(1, Ordering::Relaxed) < 30 {
        let l = if len.is_null() { 0u32 } else { core::ptr::read_volatile(len) };
        log_msg(&format!("QFPINA(r={raw_r}, len={l}) name='{name}'"));
    }
    if raw_r != 0
        && (h as isize != -1)
        && SPOOF_FIRED.load(Ordering::SeqCst)
        && !name.to_ascii_lowercase().ends_with("explorer.exe")
        && !buf.is_null()
        && !len.is_null()
    {
        write_fake_explorer_a(buf, len, orig_cap);
        log_msg("QFPINA(spoofed non-explorer) -> C:\\Windows\\explorer.exe");
    }
    raw_r
}

unsafe extern "system" fn hk_qfpinw(h: *mut c_void, flags: u32, buf: *mut u16, len: *mut u32) -> i32 {
    let orig_cap = if len.is_null() { 0usize } else { core::ptr::read_volatile(len) as usize };
    if h as usize == FAKE_PARENT_HANDLE && !buf.is_null() && !len.is_null() {
        write_fake_explorer_w(buf, len, orig_cap);
        log_msg("QFPINW(FAKE_PARENT_HANDLE) -> C:\\Windows\\explorer.exe");
        return 1;
    }
    let f: FnQfpinW = std::mem::transmute(T_QFPINW.load(Ordering::SeqCst));
    let raw_r = f(h, flags, buf, len);
    if raw_r == 0 && !buf.is_null() && !len.is_null() {
        // Launch-method check: parent identity query failed -> synthesize
        // explorer.exe so a double-click launch looks legitimate.
        write_fake_explorer_w(buf, len, orig_cap);
        log_msg(&format!(
            "QFPINW(raw FAIL h={:x} gle={}) -> synthesized C:\\Windows\\explorer.exe",
            h as usize,
            crate::last_error()
        ));
        return 1;
    }
    let name = if raw_r != 0 { u16_to_string(buf, 260) } else { String::from("<FAIL>") };
    if QFPIN_LOG_CNT.fetch_add(1, Ordering::Relaxed) < 30 {
        let l = if len.is_null() { 0u32 } else { core::ptr::read_volatile(len) };
        log_msg(&format!("QFPINW(r={raw_r}, len={l}) name='{name}'"));
    }
    if raw_r != 0
        && (h as isize != -1)
        && SPOOF_FIRED.load(Ordering::SeqCst)
        && !name.to_ascii_lowercase().ends_with("explorer.exe")
        && !buf.is_null()
        && !len.is_null()
    {
        write_fake_explorer_w(buf, len, orig_cap);
        log_msg("QFPINW(spoofed non-explorer) -> C:\\Windows\\explorer.exe");
    }
    raw_r
}

unsafe extern "system" fn hk_mbw(hwnd: *mut c_void, text: *const u16, cap: *const u16, ty: u32) -> i32 {
    let t = u16_to_string(text, 512);
    let c = u16_to_string(cap, 128);
    log_msg(&format!("MessageBoxW cap='{c}' text='{t}' ty={ty:#x}"));
    let f: FnMsgBoxW = std::mem::transmute(T_MBW.load(Ordering::SeqCst));
    f(hwnd, text, cap, ty)
}

unsafe extern "system" fn hk_mba(hwnd: *mut c_void, text: *const u8, cap: *const u8, ty: u32) -> i32 {
    let t = u8_to_string(text, 512);
    let c = u8_to_string(cap, 128);
    let one = t.replace('\r', " ").replace('\n', " | ");
    log_msg(&format!("MessageBoxA cap='{c}' text='{one}' ty={ty:#x}"));
    if t.starts_with("Code ") || t.contains("is currently open") {
        log_msg("MessageBoxA suppressed (anti-tamper box) -> returning IDOK");
        return 1;
    }
    let f: FnMsgBoxA = std::mem::transmute(T_MBA.load(Ordering::SeqCst));
    f(hwnd, text, cap, ty)
}

pub unsafe fn install_memcmp_inline() {
    log_msg("memcmp hook deferred (67-check scans between calls)");
}

pub unsafe fn install() {
    let kbase = resolve_mod(b"kernelbase.dll\0");
    if kbase.is_null() {
        log_msg("kernelbase.dll not found");
        return;
    }
    let mut ok = 0usize;
    for (name, hook, slot) in [
        ("RegOpenKeyExW", hk_reg_open_w as u64, &T_REG_OPEN_W),
        ("RegOpenKeyExA", hk_reg_open_a as u64, &T_REG_OPEN_A),
        ("RegQueryValueExW", hk_reg_query_w as u64, &T_REG_QUERY_W),
        ("RegQueryValueExA", hk_reg_query_a as u64, &T_REG_QUERY_A),
        ("RegCloseKey", hk_reg_close as u64, &T_REG_CLOSE),
        ("OpenProcess", hk_openproc as u64, &T_OPENPROC),
        ("QueryFullProcessImageNameW", hk_qfpinw as u64, &T_QFPINW),
        ("QueryFullProcessImageNameA", hk_qfpina as u64, &T_QFPINA),
    ] {
        if install_trampoline_hook(kbase, name, hook, slot) {
            ok += 1;
        }
    }
    let user32 = resolve_mod(b"user32.dll\0");
    if !user32.is_null() {
        for (name, hook, slot) in [
            ("MessageBoxW", hk_mbw as u64, &T_MBW),
            ("MessageBoxA", hk_mba as u64, &T_MBA),
        ] {
            if install_trampoline_hook(user32, name, hook, slot) {
                ok += 1;
            }
        }
    } else {
        log_msg("user32.dll not found");
    }
    log_msg(&format!(
        "trampoline hooks installed: {ok}/10 (kernelbase Reg*/OpenProcess/QFPIN + user32 MessageBox)"
    ));
}

/// Resolve the SSN (syscall number) of an ntdll Nt* function by decoding its
/// stub head (mov r10,rcx; mov eax,imm32) — works even when the stub is
/// inline-hooked after the immediate.
pub unsafe fn syscall_ssn(name: &[u8]) -> Option<u32> {
    let h = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
    if h.is_null() {
        return None;
    }
    let p = GetProcAddress(h, name.as_ptr()) as *const u8;
    if p.is_null() {
        return None;
    }
    decode_syscall_stub(p)?;
    // ssn is the imm32 operand of "mov eax, imm32" (bytes 4..8)
    let ssn = u32::from_le_bytes([
        *p.add(4),
        *p.add(5),
        *p.add(6),
        *p.add(7),
    ]);
    Some(ssn)
}

/// Windows x64 direct syscall with 5 arguments (arg5 via [rsp+0x20]).
pub fn direct_syscall5(ssn: u32, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "sub rsp, 0x30",
            "mov [rsp+0x28], {a5}",
            "mov r10, {a1}",
            "mov eax, {ssn:e}",
            "syscall",
            "add rsp, 0x30",
            a1 = in(reg) a1,
            a5 = in(reg) a5,
            ssn = in(reg) ssn,
            in("rdx") a2,
            in("r8") a3,
            in("r9") a4,
            lateout("rax") ret,
            out("r10") _,
            out("r11") _,
        );
    }
    ret
}

/// Public wrapper for inline hook installation at arbitrary address
pub unsafe fn make_trampoline_public(p: *mut u8) -> Option<*mut c_void> {
    make_trampoline(p)
}

/// Public wrapper for writing JMP patch at arbitrary address
pub unsafe fn write_jmp_patch_public(p: usize, target: u64) {
    let old = protect_rw(p, 16);
    write_jmp_patch(p, target);
    restore_prot(p, 16, old);
}
