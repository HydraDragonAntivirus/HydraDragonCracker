use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

mod dmaspoof;

static VM_HIT_CNT: AtomicUsize = AtomicUsize::new(0);

const LOG_PATH: &str = r"C:\Users\semae\AppData\Local\Temp\oc\hijack\run42_vmp\trace.log";
const SNAP_PATH: &str = r"C:\Users\semae\AppData\Local\Temp\oc\hijack\run42_vmp\snap.bin";

static INIT_DONE: AtomicBool = AtomicBool::new(false);
static INIT_ACTIVE: AtomicBool = AtomicBool::new(false);
static LOG_TRUNCATED: AtomicBool = AtomicBool::new(false);
static TAMPER: AtomicBool = AtomicBool::new(false);
static AUTO: AtomicBool = AtomicBool::new(false);
static TRACE_ACTIVE: AtomicBool = AtomicBool::new(false);
static SNAP_ARMED: AtomicBool = AtomicBool::new(false);
static SNAP_DONE: AtomicBool = AtomicBool::new(false);

static ENTER_TID: AtomicUsize = AtomicUsize::new(0);
static SNAP_TID: AtomicUsize = AtomicUsize::new(0);
static SNAP_OBJ: AtomicUsize = AtomicUsize::new(0);
static VMP_EXC_CNT: AtomicUsize = AtomicUsize::new(0);

static SUBMIT_TRACE: AtomicBool = AtomicBool::new(false);
// bit0: TLS slot0 cleanup, bit1: BG thread suspend (default: 3)
static SUBMIT_MODE: AtomicUsize = AtomicUsize::new(3);
static VQ_CNT: AtomicUsize = AtomicUsize::new(0);
static QPC_CNT: AtomicUsize = AtomicUsize::new(0);
static GTICK_CNT: AtomicUsize = AtomicUsize::new(0);
static GSAT_CNT: AtomicUsize = AtomicUsize::new(0);
static GTC_CNT: AtomicUsize = AtomicUsize::new(0);
static SLEEP_CNT: AtomicUsize = AtomicUsize::new(0);
static BG_HANDLE: AtomicUsize = AtomicUsize::new(0);

static STUB_DUMP_DONE: AtomicBool = AtomicBool::new(false);

static EXE_BASE: AtomicUsize = AtomicUsize::new(0);
static EXC_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static EXE_SIZE: AtomicUsize = AtomicUsize::new(0);
static SELF_BASE: AtomicUsize = AtomicUsize::new(0);
static SELF_SIZE: AtomicUsize = AtomicUsize::new(0);

static O_MEMCMP: AtomicUsize = AtomicUsize::new(0);
static MEMCMP_POST_CNT: AtomicUsize = AtomicUsize::new(0);
static BCRYPT_CRYPTO_CNT: AtomicUsize = AtomicUsize::new(0);
static BCRYPT_HASH_LOG_CNT: AtomicUsize = AtomicUsize::new(0);
static SHARD_UNLOCK_CNT: AtomicUsize = AtomicUsize::new(0);
static SHARD_LOG_CNT: AtomicUsize = AtomicUsize::new(0);
static VP_OTHER_CNT: AtomicUsize = AtomicUsize::new(0);
static VP_OBJ_CNT: AtomicUsize = AtomicUsize::new(0);

static SHARD_PAGES: [AtomicUsize; 8] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];

static LOG_FILE: Mutex<Option<File>> = Mutex::new(None);

thread_local! {
    static IN_HOOK: Cell<u64> = const { Cell::new(0) };
}

extern "system" {
    fn GetTickCount() -> u32;
}

struct HookGuard;

impl HookGuard {
    fn enter() -> Option<Self> {
        // self-healing: a guard stuck for >2s (e.g. thread killed mid-hook)
        // is automatically re-armed
        let now = unsafe { GetTickCount() } as u64;
        IN_HOOK.with(|c| {
            let prev = c.get();
            if prev == 0 || now.wrapping_sub(prev) > 2000 {
                c.set(now);
                Some(Self)
            } else {
                None
            }
        })
    }
}

impl Drop for HookGuard {
    fn drop(&mut self) {
        IN_HOOK.with(|c| c.set(0));
    }
}

static mut GUESS: Vec<u8> = Vec::new();
static mut GUESS_POS: usize = 0;

static mut O_GPA: usize = 0;
static mut O_VP: usize = 0;
static mut O_GCPID: usize = 0;
static mut O_CREATEFILEA: usize = 0;
static mut O_GETFILEATTRSA: usize = 0;
static mut O_FINDWINDOWA: usize = 0;
static mut O_OPENMUTEXA: usize = 0;
static mut O_SNAPSHOT: usize = 0;
static mut O_P32FIRST: usize = 0;
static mut O_P32NEXT: usize = 0;
static mut O_M32FIRST: usize = 0;
static mut O_M32NEXT: usize = 0;
static mut O_NTQSI: usize = 0;
static mut O_ENUMPROCS: usize = 0;
static mut O_OPENPROC: usize = 0;
static mut O_QFPIN: usize = 0;
static HANDLE_PID_MAP: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());

const FAKE_EXPLORER_W: &str = "C:\\Windows\\explorer.exe";

fn remember_handle_pid(h: usize, pid: u32) {
    if h == 0 || pid == 0 {
        return;
    }
    let mut m = HANDLE_PID_MAP.lock().unwrap_or_else(|e| e.into_inner());
    if !m.iter().any(|&(hh, _)| hh == h) {
        m.push((h, pid));
        if m.len() > 64 {
            m.remove(0);
        }
    }
}

fn pid_for_handle(h: usize) -> u32 {
    HANDLE_PID_MAP
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|&&(hh, _)| hh == h)
        .map(|&(_, p)| p)
        .unwrap_or(0)
}
static mut O_CLOSEHANDLE: usize = 0;
static mut O_QFPINA: usize = 0;
static mut O_GPIFA: usize = 0;
static mut O_GPIFW: usize = 0;
static mut O_EXIT: usize = 0;
static mut O_TERM: usize = 0;

static mut O_MB: usize = 0;
static mut O_GETCH: usize = 0;
static mut O_STRICMP: usize = 0;
static mut O_STRNCPY: usize = 0;
static mut O_STRNCAT: usize = 0;

static mut O_BCRYPT_OPEN_ALG: usize = 0;
static mut O_BCRYPT_CLOSE_ALG: usize = 0;
static mut O_BCRYPT_GET_PROP: usize = 0;
static mut O_BCRYPT_SET_PROP: usize = 0;
static mut O_BCRYPT_CREATE_HASH: usize = 0;
static mut O_BCRYPT_HASH_DATA: usize = 0;
static mut O_BCRYPT_FINISH_HASH: usize = 0;
static mut O_BCRYPT_DESTROY_HASH: usize = 0;
static mut O_BCRYPT_GEN_KEY: usize = 0;
static mut O_BCRYPT_DECRYPT: usize = 0;
static mut O_BCRYPT_DESTROY_KEY: usize = 0;
static mut O_BCRYPT_GEN_RANDOM: usize = 0;

static mut O_SHELL_EXECUTE_W: usize = 0;
static mut O_SHELL_EXEC_EX_A: usize = 0;
static mut O_SHELL_EXEC_EX_W: usize = 0;
static mut O_GET_TOKEN_INFO: usize = 0;
static mut O_PRIVILEGE_CHECK: usize = 0;
static mut O_ADJUST_TOKEN_PRIV: usize = 0;
static mut O_EXIT_WINDOWS_EX: usize = 0;
static mut O_CREATE_WINDOW_EX_W: usize = 0;
static mut O_SHOW_WINDOW: usize = 0;
static mut O_CREATE_PROCESS_A: usize = 0;
static CREATEWIN_CNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static SHOWWIN_CNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static CREATEPROC_CNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static mut O_VQ: usize = 0;
static VQ_SNAP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static DEBUG_PROBE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static mut O_CT: usize = 0;
static mut O_BTE: usize = 0;
static mut O_NTCT: usize = 0;
static mut O_VERIFY_RET: usize = 0;

// ---- per-char check oracle (hk_charchk) ----
// hook at exe_base+0x86BEB (right after `call 0x140056260` in the per-char
// verify loop): capture rbx=char index, rdx=candidate char, al=check result
// entry format: (round<<32) | (al<<24) | (ch<<8) | idx
static CHARCHK_RING: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static CHARCHK_ROUND: AtomicU64 = AtomicU64::new(0);
static SOLVE_ACTIVE: AtomicU64 = AtomicU64::new(0);

/// ntdll!NtCreateThreadEx hook: grow exe-spawned worker stacks
/// (deep devirt recursion overflows 1MB stacks and kills the process).
extern "system" fn hk_ntct(
    th: *mut c_void,
    access: u32,
    attr: *mut c_void,
    proc_: *mut c_void,
    start: usize,
    arg: *mut c_void,
    flags: u32,
    zerobits: usize,
    stacksize: usize,
    maxstacksize: usize,
    alist: *mut c_void,
) -> i32 {
    unsafe {
        let base = EXE_BASE.load(Ordering::Relaxed);
        let sz = EXE_SIZE.load(Ordering::Relaxed);
        let in_exe = base != 0 && start >= base && start < base + sz;
        let (ns_commit, ns_max) = if in_exe {
            (
                if stacksize != 0 && stacksize < 0x8000000 { 0x8000000 } else { stacksize },
                if maxstacksize != 0 && maxstacksize < 0x8000000 { 0x8000000 } else { maxstacksize },
            )
        } else {
            (stacksize, maxstacksize)
        };
        if in_exe {
            if let Some(_g) = HookGuard::enter() {
                log(&format!(
                    "NtCreateThreadEx start=+{:#x} stack={stacksize:#x}/{maxstacksize:#x}->{ns_commit:#x}/{ns_max:#x} flags={flags:#x}",
                    start - base
                ));
            }
        }
        let f: extern "system" fn(
            *mut c_void,
            u32,
            *mut c_void,
            *mut c_void,
            usize,
            *mut c_void,
            u32,
            usize,
            usize,
            usize,
            *mut c_void,
        ) -> i32 = std::mem::transmute(O_NTCT);
        f(
            th,
            access,
            attr,
            proc_,
            start,
            arg,
            flags,
            zerobits,
            ns_commit,
            ns_max,
            alist,
        )
    }
}

/// Verify return hook: capture result immediately after verify returns
/// VA = 0x1400870C2 (RVA 0x870C2, right after call 0x77D80 at 0x870BD)
/// Original: XOR EDX,EDX; LEA RCX,[RBP+0x400]; MOV R8D,0x100; CALL ...
unsafe extern "system" fn hk_verify_ret() {
    unsafe {
        if let Some(_g) = HookGuard::enter() {
            let exe_base = EXE_BASE.load(Ordering::Relaxed);
            if exe_base != 0 {
                let res_msg = exe_base + 0xAD8A0;
                let copy90 = exe_base + 0xADB90;
                let res_str = safe_cstr(res_msg as *const u8, 0x100);
                let copy_str = safe_cstr(copy90 as *const u8, 0x100);
                log(&format!(
                    "VERIFY_RET resMsg={res_str:?} copy90={copy_str:?} rax=?"
                ));
                dump_vmpdata("VERIFY_RET");
            }
        }
        // Manually execute original instructions: XOR EDX,EDX; LEA RCX,[RBP+0x400]; MOV R8D,0x100
        // Then jump to continuation at 0x870D1 (verify_ret + 15)
        let exe_base = EXE_BASE.load(Ordering::Relaxed);
        if exe_base != 0 {
            let cont = exe_base + 0x870D1;
            std::arch::asm!(
                "xor edx, edx",
                "lea rcx, [rbp + 0x400]",
                "mov r8d, 0x100",
                "jmp rax",
                in("rax") cont,
                options(noreturn)
            );
        }
    }
}

/// Per-char check oracle hook, entered via `jmp` at exe_base+0x86BEB.
/// On entry: rbx = candidate index, rdx = candidate char, al = check result.
/// Original overwritten 12 bytes: test al,al; movzx esi,sil; cmovne esi,ebp;
/// inc rbx. We re-execute them, then jump to exe_base+0x86BF7 (cmp rbx,rdi)
/// so the original loop continues (cmp/jl bytes preserved by the 12-byte patch).
/// Naked: no prologue — rsp must be preserved exactly (verify reads
/// the candidate copy at [rsp+rbx+0x48]).
#[unsafe(naked)]
unsafe extern "system" fn hk_charchk() {
    std::arch::naked_asm!(
            // ---- capture into ring ----
            "movzx r10d, al",                        // r10 = al
            "shl r10, 24",                           // bits 24-31
            "movzx r11d, dl",                        // ch
            "shl r11, 8",                            // bits 8-15
            "or r10, r11",
            "mov r9, rbx",
            "and r9, 0xFF",                          // idx bits 0-7
            "or r10, r9",
            "mov r9d, dword ptr [rip + {round_id}]", // round id (low 32 bits)
            "shl r9, 32",                            // bits 32+
            "or r10, r9",
            "lea r11, [rip + {ring}]",
            "mov rax, rbx",
            "and rax, 15",                           // slot = idx & 15
            "mov [r11 + rax*8], r10",
            // ---- re-execute the overwritten instructions ----
            "shr r10, 24",                           // recover al
            "movzx eax, r10b",                       // restore al
            "test al, al",
            "movzx esi, sil",
            "cmovne esi, ebp",
            "inc rbx",
            // ---- back to preserved cmp rbx,rdi / jl ----
            "mov r11, {cont}",
            "jmp r11",
            cont = const (0x140086BF7u64),
            round_id = sym CHARCHK_ROUND,
            ring = sym CHARCHK_RING,
        );
}
/// (vcruntime140 inner loop) does not overflow 1MB and kill the process.
extern "system" fn hk_ct(
    attr: *mut c_void,
    stack: usize,
    start: usize,
    param: *mut c_void,
    flags: u32,
    tid_out: *mut u32,
) -> isize {
    unsafe {
        let base = EXE_BASE.load(Ordering::Relaxed);
        let sz = EXE_SIZE.load(Ordering::Relaxed);
        let start_rva = if base != 0 && start >= base && start < base + sz {
            Some(start - base)
        } else {
            None
        };
        let new_stack = if stack != 0 && stack < 0x8000000 {
            0x8000000 // 128MB
        } else {
            stack
        };
        if let Some(rva) = start_rva {
            if let Some(_g) = HookGuard::enter() {
                log(&format!(
                    "CreateThread start=+{rva:#x} stack={stack:#x}->{new_stack:#x}"
                ));
            }
        }
        let f: extern "system" fn(
            *mut c_void,
            usize,
            usize,
            *mut c_void,
            u32,
            *mut u32,
        ) -> isize = std::mem::transmute(O_CT);
        f(attr, new_stack, start, param, flags, tid_out)
    }
}
static mut O_GTC: usize = 0;
static mut O_SLEEP: usize = 0;
static mut O_QPC: usize = 0;
static mut O_GTICK: usize = 0;
static mut O_GSAT: usize = 0;
static mut O_NTQIT: usize = 0;

extern "system" {
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn GetModuleHandleExW(flags: u32, addr: *const u16, mh: *mut *mut c_void) -> i32;
    fn GetModuleFileNameW(mh: *mut c_void, buf: *mut u16, max: u32) -> u32;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetEnvironmentVariableA(name: *const u8, buf: *mut u8, size: u32) -> u32;
    fn LoadLibraryW(path: *const u16) -> *mut c_void;
    fn GetCurrentThread() -> *mut c_void;
    fn GetLastError() -> u32;
    fn RtlCaptureStackBackTrace(
        skip: u32,
        capture: u32,
        frames: *mut *mut c_void,
        hash: *mut u32,
    ) -> u16;
    fn AddVectoredExceptionHandler(first: u32, handler: *mut c_void) -> *mut c_void;
    fn VirtualProtect(addr: *mut c_void, size: usize, new: u32, old: *mut u32) -> i32;
    fn VirtualQuery(addr: *const c_void, mbi: *mut Mbi, len: usize) -> usize;
    fn ExitProcess(code: u32) -> !;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Thread32First(h: isize, e: *mut ThreadEntry32) -> i32;
    fn Thread32Next(h: isize, e: *mut ThreadEntry32) -> i32;
    fn OpenThread(access: u32, inherit: i32, tid: u32) -> *mut c_void;
    fn SuspendThread(h: *mut c_void) -> u32;
    fn ResumeThread(h: *mut c_void) -> u32;
    fn CloseHandle(h: *mut c_void) -> i32;
    fn GetCurrentProcessId() -> u32;
}

#[repr(C)]
struct ThreadEntry32 {
    dwsize: u32,
    cnt_usage: u32,
    tid: u32,
    owner_pid: u32,
    base_pri: i32,
    delta_pri: i32,
    sticky: u32,
}

unsafe fn win_tid() -> u32 {
    let tid: u32;
    std::arch::asm!("mov {:e}, gs:[0x48]", out(reg) tid, options(nostack, preserves_flags));
    tid
}

unsafe fn teb_ptr() -> usize {
    let teb: usize;
    std::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, preserves_flags));
    teb
}

unsafe fn peb_ptr() -> usize {
    let peb: usize;
    std::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    peb
}

#[repr(C)]
struct Mbi {
    base: usize,
    alloc_base: usize,
    alloc_protect: u32,
    partition: u16,
    _pad0: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    ty: u32,
    _pad1: u32,
}

#[repr(C)]
struct ExceptionRecord {
    code: u32,
    flags: u32,
    record: *mut ExceptionRecord,
    address: *mut c_void,
    num_params: u32,
    _pad: u32,
    info: [u64; 15],
}

#[repr(C)]
struct ExceptionPointers {
    record: *mut ExceptionRecord,
    context: *mut u8,
}

pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}

fn log(msg: &str) {
    let mut guard = match LOG_FILE.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if guard.is_none() {
        let trunc = !LOG_TRUNCATED.swap(true, Ordering::SeqCst);
        let f = if trunc {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(LOG_PATH)
        } else {
            OpenOptions::new().create(true).append(true).open(LOG_PATH)
        };
        if let Ok(file) = f {
            *guard = Some(file);
        }
    }
    if let Some(f) = guard.as_mut() {
        let _ = writeln!(f, "{msg}");
        let _ = f.flush();
    }
}

unsafe fn raw_virtual_query(addr: *const c_void, mbi: *mut Mbi, len: usize) -> usize {
    if O_VQ != 0 {
        let f: extern "system" fn(*const c_void, *mut Mbi, usize) -> usize =
            std::mem::transmute(O_VQ);
        f(addr, mbi, len)
    } else {
        VirtualQuery(addr, mbi, len)
    }
}

fn uc_read_q(addr: usize, out: &mut [u8; 8]) -> bool {
    unsafe {
        if is_readable(addr, 8) {
            out.copy_from_slice(std::slice::from_raw_parts(addr as *const u8, 8));
            true
        } else {
            false
        }
    }
}

unsafe fn dump_full_to(dir: &str, tag: &str) {
    let dump_path = format!("{dir}/fulldump_{tag}.bin");
    let idx_path = format!("{dir}/fulldump_{tag}.txt");
    let qv: unsafe extern "system" fn(usize, *mut u8, usize) -> usize =
        std::mem::transmute(GetProcAddress(
            GetModuleHandleA(b"kernel32.dll\\0".as_ptr()),
            b"VirtualQuery\\0".as_ptr(),
        ));
    use std::io::Write as IoWrite;
    let mut out = match std::fs::File::create(&dump_path) {
        Ok(f) => std::io::BufWriter::new(f),
        Err(_) => return,
    };
    let mut idx = match std::fs::File::create(&idx_path) {
        Ok(f) => std::io::BufWriter::new(f),
        Err(_) => return,
    };
    let mut addr = 0x10000usize;
    let mut buf = [0u8; 48];
    let mut total_bytes = 0u64;
    let mut page = vec![0u8; 0x1000];
    let mut cur_base = 0usize;
    let mut cur_foff = 0u64;
    let mut cur_len = 0u64;
    let mut have_run = false;
    while qv(addr, buf.as_mut_ptr(), 48) == 48 {
        let mbase = usize::from_le_bytes(buf[0..8].try_into().unwrap());
        let msize = usize::from_le_bytes(buf[24..32].try_into().unwrap());
        let state = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        if state == 0x1000 {
            let mut pa = mbase;
            let end = mbase + msize;
            while pa < end {
                let read_ok = is_readable(pa, 0x1000);
                if read_ok {
                    if !(have_run && cur_base + cur_len as usize == pa) {
                        if have_run {
                            let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");
                        }
                        cur_base = pa;
                        cur_foff = total_bytes;
                        cur_len = 0;
                        have_run = true;
                    }
                    cur_len += 0x1000;
                    let src = std::slice::from_raw_parts(pa as *const u8, 0x1000);
                    page.copy_from_slice(src);
                    let _ = out.write_all(&page);
                    total_bytes += 0x1000;
                    if total_bytes & 0xffffff == 0 {
                        let _ = out.flush();
                        log("D4 progress flush");
                    }
                } else {
                    if have_run {
                        let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");
                        have_run = false;
                    }
                    let _ = writeln!(idx, "{pa:#x} 0x1000 -hole");
                }
                pa += 0x1000;
            }
        }
        addr = mbase + msize;
        if addr < mbase {
            break;
        }
    }
    if have_run {
        let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");
    }
    let _ = out.flush();
    let _ = idx.flush();
    log(&format!("fulldump[{tag}]: written {total_bytes:#x} bytes"));
}

unsafe fn dump_filtered_to(dir: &str, tag: &str, base: usize) {
    let dump_path = format!("{dir}/fulldump_{tag}.bin");
    let idx_path = format!("{dir}/fulldump_{tag}.txt");
    let qv: unsafe extern "system" fn(usize, *mut u8, usize) -> usize =
        std::mem::transmute(GetProcAddress(
            GetModuleHandleA(b"kernel32.dll\\0".as_ptr()),
            b"VirtualQuery\\0".as_ptr(),
        ));
    use std::io::Write as IoWrite;
    let mut out = match std::fs::File::create(&dump_path) {
        Ok(f) => std::io::BufWriter::new(f),
        Err(_) => return,
    };
    let mut idx = match std::fs::File::create(&idx_path) {
        Ok(f) => std::io::BufWriter::new(f),
        Err(_) => return,
    };
    let want = |va: usize| -> bool {
        // VM arena (very high), input heap, stacks/low heap, exe .data window
        (va >= 0x7000_0000_0000 && va < 0x8000_0000_0000)
            || (0x1000_0000..=0x1400_0000).contains(&va)
            || (0x10_0000..=0x40_0000).contains(&va)
            || ((va >= base + 0xac0000) && (va < base + 0xb00000))
            || (0x1400_0000..=0x1500_0000).contains(&va)
    };
    let mut addr = 0x10000usize;
    let mut buf = [0u8; 48];
    let mut total_bytes = 0u64;
    let mut page = vec![0u8; 0x1000];
    let mut cur_base = 0usize;
    let mut cur_foff = 0u64;
    let mut cur_len = 0u64;
    let mut have_run = false;
    let mut dbg_n = 0u32;
    while qv(addr, buf.as_mut_ptr(), 48) == 48 {
        let mbase = usize::from_le_bytes(buf[0..8].try_into().unwrap());
        let msize = usize::from_le_bytes(buf[24..32].try_into().unwrap());
        let state = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        dbg_n += 1;
        if dbg_n < 40 || want(mbase) {
            log(&format!("D3 walk region base={mbase:#x} size={msize:#x} state={state:#x}"));
        }
        if state == 0x1000 && want(mbase) {
            let mut pa = mbase;
            let end = mbase + msize;
            while pa < end {
                let read_ok = is_readable(pa, 0x1000);
                if read_ok {
                    if !(have_run && cur_base + cur_len as usize == pa) {
                        if have_run {
                            let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");
                        }
                        cur_base = pa;
                        cur_foff = total_bytes;
                        cur_len = 0;
                        have_run = true;
                    }
                    cur_len += 0x1000;
                    let src = std::slice::from_raw_parts(pa as *const u8, 0x1000);
                    page.copy_from_slice(src);
                    let _ = out.write_all(&page);
                    total_bytes += 0x1000;
                } else {
                    if have_run {
                        let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");
                        have_run = false;
                    }
                    let _ = writeln!(idx, "{pa:#x} 0x1000 -hole");
                }
                pa += 0x1000;
            }
        }
        addr = mbase + msize;
        if addr < mbase {
            break;
        }
    }
    if have_run {
        let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");
    }
    let _ = out.flush();
    let _ = idx.flush();
    log(&format!("fulldump[{tag}]: fast dump {total_bytes:#x} bytes"));
}

unsafe fn dump_arena_suspended(dir: &str, tag: &str, base: usize) {
    use std::io::Write as IoWrite;
    let dump_path = format!("{dir}/fulldump_{tag}.bin");
    let idx_path = format!("{dir}/fulldump_{tag}.txt");
    let qv: unsafe extern "system" fn(usize, *mut u8, usize) -> usize = if VQ_SNAP.load(Ordering::SeqCst) != 0 {
        std::mem::transmute(VQ_SNAP.load(Ordering::SeqCst))
    } else {
        std::mem::transmute(GetProcAddress(
            GetModuleHandleA(b"kernel32.dll".as_ptr()),
            b"VirtualQuery".as_ptr(),
        ))
    };
    let out_file = match std::fs::File::create(&dump_path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let mut out = std::io::BufWriter::with_capacity(1 << 18, out_file);
    let mut page = vec![0u8; 0x1000];
    let want = |va: usize| -> bool {
        (0x10_0000..=0x40_0000).contains(&va)
            || (0x250_0000..=0x280_0000).contains(&va)
            || (0x13e0_0000..=0x1400_0000).contains(&va)
            || (0x700_0000..=0x800_0000).contains(&va)
            || (0x1400_0000..=0x1500_0000).contains(&va)
            || ((va >= base + 0xac0000) && (va < base + 0xb00000))
    };
    log("FS1 setup done");
    let mut addr = 0x10000usize;
    let mut buf = [0u8; 48];
    let mut total_bytes = 0u64;
    let mut regions: [(u64, u64, u64); 512] = [(0, 0, 0); 512];
    let mut nreg = 0usize;
    let mut cur_base = 0usize;
    let mut cur_foff = 0u64;
    let mut cur_len = 0u64;
    let mut have_run = false;
    let mut qvn = 0u32;
    while qv(addr, buf.as_mut_ptr(), 48) == 48 {
        let mbase = usize::from_le_bytes(buf[0..8].try_into().unwrap());
        let msize = usize::from_le_bytes(buf[24..32].try_into().unwrap());
        let state = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        qvn += 1;
        if qvn <= 3 || (state == 0x1000 && want(mbase)) {
            log(&format!("FS2 qv{:3} base={mbase:#x} size={msize:#x} st={state:#x}", qvn));
        }
        if state == 0x1000 && want(mbase) {
            let mut pa = mbase;
            let end = mbase + msize;
            while pa < end {
                if is_readable(pa, 0x1000) {
                    if !(have_run && cur_base + cur_len as usize == pa) {
                        if have_run && nreg < 512 {
                            regions[nreg] = (cur_base as u64, cur_len, cur_foff);
                            nreg += 1;
                        }
                        cur_base = pa;
                        cur_foff = total_bytes;
                        cur_len = 0;
                        have_run = true;
                    }
                    cur_len += 0x1000;
                    let src = std::slice::from_raw_parts(pa as *const u8, 0x1000);
                    page.copy_from_slice(src);
                    let _ = out.write_all(&page);
                    total_bytes += 0x1000;
                } else {
                    if have_run && nreg < 512 {
                        regions[nreg] = (cur_base as u64, cur_len, cur_foff);
                        nreg += 1;
                        have_run = false;
                    }
                    if nreg < 512 {
                        regions[nreg] = (pa as u64, 0x1000, u64::MAX);
                        nreg += 1;
                    }
                }
                pa += 0x1000;
            }
        }
        addr = mbase + msize;
        if addr < mbase {
            break;
        }
    }
    let _ = out.flush();
    if have_run && nreg < 512 {
        regions[nreg] = (cur_base as u64, cur_len, cur_foff);
        nreg += 1;
    }
    let mut idx = match std::fs::File::create(&idx_path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let mut r = 0usize;
    while r < nreg {
        let (b, l, f) = regions[r];
        if f == u64::MAX {
            let _ = writeln!(idx, "{b:#x} {l:#x} -hole");
        } else {
            let _ = writeln!(idx, "{b:#x} {l:#x} {f:#x}");
        }
        r += 1;
    }
    log(&format!("fulldump[{tag}]: FAST dump {total_bytes:#x} bytes, {nreg} regions"));
}

fn self_dir() -> String {
    unsafe {
        let mut name = [0u16; 512];
        let n = GetModuleFileNameW(std::ptr::null_mut(), name.as_mut_ptr(), 512) as usize;
        let s = String::from_utf16_lossy(&name[..n.min(512)]);
        match s.rfind(char::from(92)) {
            Some(p) => s[..p].to_string(),
            None => ".".to_string(),
        }
    }
}

unsafe fn is_readable(addr: usize, len: usize) -> bool {
    if addr < 0x10000 || addr >= 0x7fff_ffff_ffff {
        return false;
    }
    if len == 0 {
        return true;
    }
    let mut mbi: Mbi = std::mem::zeroed();
    if raw_virtual_query(addr as *const c_void, &mut mbi, std::mem::size_of::<Mbi>()) == 0 {
        return false;
    }
    let prot = mbi.protect & 0xff;
    if mbi.state != 0x1000 || prot == 0 || prot == 0x01 || (mbi.protect & 0x100) != 0 {
        if DEBUG_PROBE.load(Ordering::Relaxed) != 0 && addr >= DEBUG_PROBE.load(Ordering::Relaxed) && addr < DEBUG_PROBE.load(Ordering::Relaxed) + 0x1000 {
            log(&format!(
                "ISREJ addr={addr:#x} base={:#x} size={:#x} state={:#x} prot={:#x} ty={:#x}",
                mbi.base, mbi.region_size, mbi.state, mbi.protect, mbi.ty
            ));
        }
        return false;
    }
    let end = match addr.checked_add(len) {
        Some(v) => v,
        None => return false,
    };
    let reg_end = mbi.base.saturating_add(mbi.region_size);
    addr >= mbi.base && end <= reg_end
}

unsafe fn is_writable(addr: usize, len: usize) -> bool {
    if addr < 0x10000 || addr >= 0x7fff_ffff_ffff {
        return false;
    }
    if len == 0 {
        return true;
    }
    let mut mbi: Mbi = std::mem::zeroed();
    if raw_virtual_query(addr as *const c_void, &mut mbi, std::mem::size_of::<Mbi>()) == 0 {
        return false;
    }
    let prot = mbi.protect & 0xff;
    if mbi.state != 0x1000
        || (mbi.protect & 0x100) != 0
        || !matches!(prot, 0x04 | 0x08 | 0x40 | 0x80)
    {
        return false;
    }
    let end = match addr.checked_add(len) {
        Some(v) => v,
        None => return false,
    };
    let reg_end = mbi.base.saturating_add(mbi.region_size);
    addr >= mbi.base && end <= reg_end
}

unsafe fn format_tamper_state(base: usize) -> String {
    if base == 0 {
        return String::new();
    }
    let canaries = if is_readable(base + 0xad0bc, 24) {
        let mut parts = [
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ];
        for (idx, p) in parts.iter_mut().enumerate() {
            let v = *((base + 0xad0bc + idx * 4) as *const u32);
            *p = format!("{v:#x}");
        }
        parts.join(",")
    } else {
        String::from("<unreadable>")
    };
    let mask = if is_readable(base + 0xae590, 8) {
        *((base + 0xae590) as *const u64)
    } else {
        0
    };
    let score = if is_readable(base + 0xada40, 4) {
        *((base + 0xada40) as *const u32)
    } else {
        0
    };
    let canary_ptr = if is_readable(base + 0xadec0, 8) {
        *((base + 0xadec0) as *const usize)
    } else {
        0
    };
    let cval = if canary_ptr != 0 && is_readable(canary_ptr, 4) {
        *(canary_ptr as *const u32)
    } else {
        0
    };
    let env_flags = safe_hex((base + 0xade50) as *const u8, 10, 10);
    let mut tls_arr: usize = 0;
    core::arch::asm!(
        "mov {}, gs:[0x58]",
        out(reg) tls_arr,
        options(nostack, readonly, preserves_flags)
    );
    let tls0 = if tls_arr != 0 && is_readable(tls_arr, 8) {
        *(tls_arr as *const usize)
    } else {
        0
    };
    let (tls_1c, tls_20, tls_48) = if tls0 != 0 && is_readable(tls0 + 0x1c, 0x34) {
        (
            *((tls0 + 0x1c) as *const u32),
            *((tls0 + 0x20) as *const u32),
            *((tls0 + 0x48) as *const u64),
        )
    } else {
        (0, 0, 0)
    };
    format!(
        " canaries=[{canaries}] mask={mask:#x} score={score} cptr={canary_ptr:#x}({cval:#x}) tls=[1c={tls_1c:#x},20={tls_20:#x},48={tls_48:#x}] env=[{env_flags}]"
    )
}

unsafe fn safe_cstr(p: *const u8, max: usize) -> String {
    if p.is_null() || !is_readable(p as usize, 1) {
        return String::from("<null/bad>");
    }
    let mut v = Vec::new();
    for i in 0..max {
        let addr = (p as usize).wrapping_add(i);
        if (addr & 0xfff) == 0 && !is_readable(addr, 1) {
            break;
        }
        let c = *p.add(i);
        if c == 0 {
            break;
        }
        v.push(c);
    }
    String::from_utf8_lossy(&v).into_owned()
}

unsafe fn safe_wstr(p: *const u16, max: usize) -> String {
    if p.is_null() || !is_readable(p as usize, 2) {
        return String::from("<null/bad>");
    }
    let mut chars = Vec::new();
    for i in 0..max {
        let addr = (p as usize).wrapping_add(i * 2);
        if !is_readable(addr, 2) {
            break;
        }
        let c = *p.add(i);
        if c == 0 {
            break;
        }
        chars.push(c);
    }
    String::from_utf16_lossy(&chars)
}

unsafe fn safe_hex(p: *const u8, n: usize, cap: usize) -> String {
    if p.is_null() || n == 0 {
        return String::new();
    }
    let m = n.min(cap);
    if !is_readable(p as usize, m) {
        return format!("<unreadable:{:#x}>", p as usize);
    }
    let mut s = String::with_capacity(m * 2);
    for i in 0..m {
        s.push_str(&format!("{:02x}", *p.add(i)));
    }
    if n > cap {
        s.push_str("...");
    }
    s
}

/// Dump the VMP runtime data page (.vmpdata, RVA 0x79fb000, 0x400 bytes)
/// to observe verify-time mutations that are absent from startup dumps.
unsafe fn dump_vmpdata(tag: &str) {
    let base = EXE_BASE.load(Ordering::Relaxed);
    if base == 0 {
        log(&format!("VMPDATA {tag} base=0"));
        return;
    }
    let p = (base + 0x79fb000) as *const u8;
    let hex = safe_hex(p, 0x400, 0x400);
    log(&format!("VMPDATA {tag} base={base:#x} hex={hex}"));
}

unsafe fn safe_ascii(p: *const u8, n: usize, cap: usize) -> String {
    if p.is_null() || n == 0 {
        return String::new();
    }
    let m = n.min(cap);
    if !is_readable(p as usize, m) {
        return String::new();
    }
    let mut s = String::with_capacity(m);
    for i in 0..m {
        let c = *p.add(i);
        s.push(if (0x20..0x7f).contains(&c) {
            c as char
        } else {
            '.'
        });
    }
    s
}

unsafe fn caller_rvas(skip: u32, max_frames: usize) -> String {
    let base = EXE_BASE.load(Ordering::Relaxed);
    let sz = EXE_SIZE.load(Ordering::Relaxed);
    let sbase = SELF_BASE.load(Ordering::Relaxed);
    let ssz = SELF_SIZE.load(Ordering::Relaxed);
    let mut frames = [std::ptr::null_mut::<c_void>(); 16];
    let mut hash = 0u32;
    let nf = RtlCaptureStackBackTrace(skip, max_frames.min(16) as u32, frames.as_mut_ptr(), &mut hash)
        as usize;
    let mut out = String::new();
    for &f in &frames[..nf] {
        let v = f as usize;
        if sbase != 0 && v >= sbase && v < sbase + ssz {
            continue;
        }
        if base != 0 && v >= base && v < base + sz {
            out.push_str(&format!(" +{:#x}", v - base));
        } else {
            out.push_str(&format!(" {v:#x}"));
        }
    }
    out
}

unsafe fn first_exe_caller_rva() -> Option<usize> {
    let base = EXE_BASE.load(Ordering::Relaxed);
    let sz = EXE_SIZE.load(Ordering::Relaxed);
    let sbase = SELF_BASE.load(Ordering::Relaxed);
    let ssz = SELF_SIZE.load(Ordering::Relaxed);
    if base == 0 || sz == 0 {
        return None;
    }
    let mut frames = [std::ptr::null_mut::<c_void>(); 8];
    let mut hash = 0u32;
    let nf = RtlCaptureStackBackTrace(0, 8, frames.as_mut_ptr(), &mut hash) as usize;
    for &f in &frames[..nf] {
        let v = f as usize;
        if sbase != 0 && v >= sbase && v < sbase + ssz {
            continue;
        }
        if v >= base && v < base + sz {
            return Some(v - base);
        }
        break;
    }
    None
}

fn u16_at(addr: usize) -> u16 {
    unsafe { *(addr as *const u16) }
}

fn u32_at(addr: usize) -> u32 {
    unsafe { *(addr as *const u32) }
}

fn u64_at(addr: usize) -> u64 {
    unsafe { *(addr as *const u64) }
}

fn eq_ascii_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
    }
    true
}

unsafe fn cstr_bytes<'a>(p: *const u8, max: usize) -> &'a [u8] {
    let mut len = 0;
    while len < max && *p.add(len) != 0 {
        len += 1;
    }
    std::slice::from_raw_parts(p, len)
}

unsafe fn capture_shard_pages(obj_ptr: usize) {
    if obj_ptr == 0 || !is_readable(obj_ptr, 0x48) {
        return;
    }
    for i in 0..8 {
        let p = *((obj_ptr + 8 + i * 8) as *const usize);
        if p >= 0x10000 {
            SHARD_PAGES[i].store(p & !0xfff, Ordering::Relaxed);
        }
    }
}

unsafe fn hook_iat(module: usize, dll: &str, func: &str, handler: usize) -> usize {
    if module == 0 {
        return 0;
    }
    let e_lfanew = u32_at(module + 0x3C) as usize;
    let opt = module + e_lfanew + 24;
    let imp_rva = u32_at(opt + 120) as usize;
    if imp_rva == 0 {
        return 0;
    }
    let mut desc = module + imp_rva;
    loop {
        let oft = u32_at(desc) as usize;
        let name_rva = u32_at(desc + 12) as usize;
        let ft = u32_at(desc + 16) as usize;
        if name_rva == 0 || ft == 0 {
            break;
        }
        let dll_bytes = cstr_bytes((module + name_rva) as *const u8, 128);
        if eq_ascii_ci(dll_bytes, dll.as_bytes()) {
            let lookup_rva = if oft != 0 { oft } else { ft };
            let mut idx = 0usize;
            loop {
                let thunk = u64_at(module + lookup_rva + idx * 8);
                if thunk == 0 {
                    break;
                }
                if (thunk & 0x8000_0000_0000_0000) == 0 {
                    let name_ptr = (module + (thunk as usize) + 2) as *const u8;
                    let fname = cstr_bytes(name_ptr, 128);
                    if fname == func.as_bytes() {
                        let slot = module + ft + idx * 8;
                        let old = u64_at(slot) as usize;
                        let mut op = 0u32;
                        let vp_fn: unsafe extern "system" fn(*mut c_void, usize, u32, *mut u32) -> i32 =
                            if O_VP != 0 {
                                std::mem::transmute(O_VP)
                            } else {
                                VirtualProtect
                            };
                        if vp_fn(slot as *mut c_void, 8, 0x04, &mut op) != 0 {
                            *(slot as *mut u64) = handler as u64;
                            let mut op2 = 0u32;
                            let _ = vp_fn(slot as *mut c_void, 8, op, &mut op2);
                        }
                        return old;
                    }
                }
                idx += 1;
            }
        }
        desc += 20;
    }
    0
}

// =========================================================================
// ShellExecuteW hook (self-elevation / external launcher diagnostics)
// =========================================================================

extern "system" fn hk_shell_execute_w(
    hwnd: *mut c_void,
    lp_operation: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show_cmd: i32,
) -> *mut c_void {
    unsafe {
        let op = if lp_operation.is_null() {
            String::from("<null>")
        } else {
            safe_wstr(lp_operation, 64)
        };
        let file = if lp_file.is_null() {
            String::from("<null>")
        } else {
            safe_wstr(lp_file, 512)
        };
        let params = if lp_parameters.is_null() {
            String::from("<null>")
        } else {
            safe_wstr(lp_parameters, 512)
        };
        let dir = if lp_directory.is_null() {
            String::from("<null>")
        } else {
            safe_wstr(lp_directory, 512)
        };
        let mode = std::env::var("VC_SHELL_MODE")
            .unwrap_or_else(|_| String::from("log"))
            .to_ascii_lowercase();
        log(&format!(
            "ShellExecuteW op={op:?} file={file:?} params={params:?} dir={dir:?} show={n_show_cmd} mode={mode} caller={}",
            caller_rvas(1, 8)
        ));
        if mode == "fake" {
            log("ShellExecuteW -> fake 42 (suppressed)");
            return 42usize as *mut c_void;
        }
        if mode == "fake0" {
            log("ShellExecuteW -> fake 0 (suppressed)");
            return std::ptr::null_mut();
        }
        let f: extern "system" fn(
            *mut c_void,
            *const u16,
            *const u16,
            *const u16,
            *const u16,
            i32,
        ) -> *mut c_void = std::mem::transmute(O_SHELL_EXECUTE_W);
        if mode == "open" && op.eq_ignore_ascii_case("runas") {
            let open: Vec<u16> = "open\0".encode_utf16().collect();
            log("ShellExecuteW -> rewriting runas to open");
            return f(
                hwnd,
                open.as_ptr(),
                lp_file,
                lp_parameters,
                lp_directory,
                n_show_cmd,
            );
        }
        f(
            hwnd,
            lp_operation,
            lp_file,
            lp_parameters,
            lp_directory,
            n_show_cmd,
        )
    }
}

// =========================================================================
// Elevation / shell-exec / token hooks (UAC bypass diagnostics)
// =========================================================================

unsafe fn seh_ptr_str(ptr: usize, wide: bool) -> String {
    if ptr == 0 {
        return String::from("<null>");
    }
    if wide {
        safe_wstr(ptr as *const u16, 512)
    } else {
        safe_cstr(ptr as *const u8, 512)
    }
}

unsafe fn log_shell_exec_ex(p: *mut c_void, wide: bool, tag: &str, mode: &str) -> (String, u32) {
    let p0 = p as *mut u8;
    let cb = *(p0 as *const u32);
    let fmask = *(p0.add(4) as *const u32);
    let hwndv = *(p0.add(8) as *const usize);
    let verb = seh_ptr_str(*(p0.add(0x10) as *const usize), wide);
    let file = seh_ptr_str(*(p0.add(0x18) as *const usize), wide);
    let params = seh_ptr_str(*(p0.add(0x20) as *const usize), wide);
    let dir = seh_ptr_str(*(p0.add(0x28) as *const usize), wide);
    let nshow = *(p0.add(0x30) as *const i32);
    let hinst = *(p0.add(0x38) as *const usize);
    let hproc = *(p0.add(0x68) as *const usize);
    log(&format!(
        "{tag} cbSize={cb:#x} fMask={fmask:#x} hwnd={hwndv:#x} verb={verb:?} file={file:?} params={params:?} dir={dir:?} nShow={nshow} hInstApp={hinst:#x} hProcess={hproc:#x} mode={mode} caller={}",
        caller_rvas(1, 8)
    ));
    (verb, fmask)
}

static OPEN_ANSI: [u8; 5] = [b'o', b'p', b'e', b'n', 0];
static OPEN_WIDE: [u16; 5] = [111, 112, 101, 110, 0];

extern "system" fn hk_shell_exec_ex_a(p: *mut c_void) -> i32 {
    unsafe {
        let mode = std::env::var("VC_SHELLEX_MODE")
            .unwrap_or_else(|_| String::from("log"))
            .to_ascii_lowercase();
        let mut verb = String::new();
        let mut fmask = 0u32;
        if !p.is_null() && is_readable(p as usize, 0x70) {
            let (v, f) = log_shell_exec_ex(p, false, "ShellExecuteExA", &mode);
            verb = v;
            fmask = f;
        } else {
            log(&format!("ShellExecuteExA ptr={:p} unreadable mode={mode}", p));
        }
        if mode == "fake" {
            if !p.is_null() && is_readable(p as usize, 0x70) {
                let p0 = p as *mut u8;
                *(p0.add(0x38) as *mut usize) = 42;
                *(p0.add(0x68) as *mut usize) = 0;
                log(&format!("ShellExecuteExA -> fake TRUE hInstApp=42 hProcess=0 fmask={fmask:#x}"));
            }
            return 1;
        }
        if mode == "fake0" {
            log("ShellExecuteExA -> fake FALSE");
            return 0;
        }
        if mode == "open" && verb.eq_ignore_ascii_case("runas") {
            (p as *mut u8).add(0x10).cast::<usize>().write(OPEN_ANSI.as_ptr() as usize);
            log("ShellExecuteExA -> rewriting verb runas to open");
        }
        let f: extern "system" fn(*mut c_void) -> i32 = std::mem::transmute(O_SHELL_EXEC_EX_A);
        f(p)
    }
}

extern "system" fn hk_shell_exec_ex_w(p: *mut c_void) -> i32 {
    unsafe {
        let mode = std::env::var("VC_SHELLEX_MODE")
            .unwrap_or_else(|_| String::from("log"))
            .to_ascii_lowercase();
        let mut verb = String::new();
        let mut fmask = 0u32;
        if !p.is_null() && is_readable(p as usize, 0x70) {
            let (v, f) = log_shell_exec_ex(p, true, "ShellExecuteExW", &mode);
            verb = v;
            fmask = f;
        } else {
            log(&format!("ShellExecuteExW ptr={:p} unreadable mode={mode}", p));
        }
        if mode == "fake" {
            if !p.is_null() && is_readable(p as usize, 0x70) {
                let p0 = p as *mut u8;
                *(p0.add(0x38) as *mut usize) = 42;
                *(p0.add(0x68) as *mut usize) = 0;
                log(&format!("ShellExecuteExW -> fake TRUE hInstApp=42 hProcess=0 fmask={fmask:#x}"));
            }
            return 1;
        }
        if mode == "fake0" {
            log("ShellExecuteExW -> fake FALSE");
            return 0;
        }
        if mode == "open" && verb.eq_ignore_ascii_case("runas") {
            (p as *mut u8).add(0x10).cast::<usize>().write(OPEN_WIDE.as_ptr() as usize);
            log("ShellExecuteExW -> rewriting verb runas to open");
        }
        let f: extern "system" fn(*mut c_void) -> i32 = std::mem::transmute(O_SHELL_EXEC_EX_W);
        f(p)
    }
}

extern "system" fn hk_get_token_information(
    token: *mut c_void,
    class: u32,
    info: *mut c_void,
    len: u32,
    retlen: *mut u32,
) -> i32 {
    unsafe {
        let mode = std::env::var("VC_ELEV_MODE")
            .unwrap_or_else(|_| String::from("log"))
            .to_ascii_lowercase();
        if mode == "fakeadmin" && class == 20 && !info.is_null() {
            if !retlen.is_null() {
                *retlen = 4;
            }
            if len >= 4 {
                *(info as *mut u32) = 1;
                log(&format!(
                    "GetTokenInformation class=20 -> fake admin value=1 caller={}",
                    caller_rvas(1, 6)
                ));
                return 1;
            }
        }
        let f: extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32 =
            std::mem::transmute(O_GET_TOKEN_INFO);
        let r = f(token, class, info, len, retlen);
        let got = if r != 0 && !info.is_null() && len >= 4 {
            *(info as *const u32)
        } else {
            0
        };
        log(&format!(
            "GetTokenInformation token={token:p} class={class} len={len} ret={r} first={got:#x} mode={mode} caller={}",
            caller_rvas(1, 6)
        ));
        r
    }
}

extern "system" fn hk_privilege_check(
    token: *mut c_void,
    set: *mut c_void,
    result: *mut i32,
) -> i32 {
    unsafe {
        let mode = std::env::var("VC_ELEV_MODE")
            .unwrap_or_else(|_| String::from("log"))
            .to_ascii_lowercase();
        if mode == "fakeadmin" {
            if !result.is_null() {
                *result = 1;
            }
            log(&format!(
                "PrivilegeCheck -> fake TRUE caller={}",
                caller_rvas(1, 6)
            ));
            return 1;
        }
        let f: extern "system" fn(*mut c_void, *mut c_void, *mut i32) -> i32 =
            std::mem::transmute(O_PRIVILEGE_CHECK);
        let r = f(token, set, result);
        let rv = if !result.is_null() { *result } else { -1 };
        log(&format!(
            "PrivilegeCheck ret={r} result={rv} mode={mode} caller={}",
            caller_rvas(1, 6)
        ));
        r
    }
}

extern "system" fn hk_adjust_token_privileges(
    token: *mut c_void,
    disable: i32,
    new_state: *mut c_void,
    buf_len: u32,
    prev_state: *mut c_void,
    ret_len: *mut u32,
) -> i32 {
    unsafe {
        let mode = std::env::var("VC_ELEV_MODE")
            .unwrap_or_else(|_| String::from("log"))
            .to_ascii_lowercase();
        if mode == "fakeadmin" {
            if !ret_len.is_null() {
                *ret_len = 0;
            }
            log(&format!(
                "AdjustTokenPrivileges -> fake TRUE mode={mode} caller={}",
                caller_rvas(1, 6)
            ));
            return 1;
        }
        let f: extern "system" fn(*mut c_void, i32, *mut c_void, u32, *mut c_void, *mut u32) -> i32 =
            std::mem::transmute(O_ADJUST_TOKEN_PRIV);
        let r = f(token, disable, new_state, buf_len, prev_state, ret_len);
        log(&format!(
            "AdjustTokenPrivileges disable={disable} ret={r} mode={mode} caller={}",
            caller_rvas(1, 6)
        ));
        r
    }
}

extern "system" fn hk_exit_windows_ex(u_flags: u32, reason: u32) -> i32 {
    unsafe {
        let allow = std::env::var("VC_ALLOW_EXIT")
            .map(|v| v == "1")
            .unwrap_or(false);
        log(&format!(
            "ExitWindowsEx flags={u_flags:#x} reason={reason:#x} allow={allow} caller={}",
            caller_rvas(1, 8)
        ));
        if !allow {
            log("ExitWindowsEx blocked");
            return 1;
        }
        let f: extern "system" fn(u32, u32) -> i32 = std::mem::transmute(O_EXIT_WINDOWS_EX);
        f(u_flags, reason)
    }
}

extern "system" fn hk_create_window_ex_w(
    ex_style: u32,
    class_name: *const u16,
    window_name: *const u16,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: *mut c_void,
    menu: *mut c_void,
    inst: *mut c_void,
    param: *mut c_void,
) -> *mut c_void {
    unsafe {
        let n = CREATEWIN_CNT.fetch_add(1, Ordering::Relaxed);
        log(&format!(
            "CreateWindowExW ex={ex_style:#x} class={:?} title={:?} style={style:#x} rect=({x},{y},{w},{h}) parent={parent:p} caller={}",
            if class_name.is_null() { String::from("<null>") } else { safe_wstr(class_name, 128) },
            if window_name.is_null() { String::from("<null>") } else { safe_wstr(window_name, 256) },
            caller_rvas(1, 6)
        ));
        let f: extern "system" fn(u32, *const u16, *const u16, u32, i32, i32, i32, i32, *mut c_void, *mut c_void, *mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(O_CREATE_WINDOW_EX_W);
        let r = f(ex_style, class_name, window_name, style, x, y, w, h, parent, menu, inst, param);
        if n < 40 {
            log(&format!("CreateWindowExW -> {r:p}"));
        }
        r
    }
}

extern "system" fn hk_show_window(hwnd: *mut c_void, cmd: i32) -> i32 {
    unsafe {
        let n = SHOWWIN_CNT.fetch_add(1, Ordering::Relaxed);
        if n < 40 {
            log(&format!(
                "ShowWindow hwnd={hwnd:p} cmd={cmd} caller={}",
                caller_rvas(1, 6)
            ));
        }
        let f: extern "system" fn(*mut c_void, i32) -> i32 = std::mem::transmute(O_SHOW_WINDOW);
        f(hwnd, cmd)
    }
}

extern "system" fn hk_create_process_a(
    app: *const u8,
    cmd: *mut u8,
    pa: *mut c_void,
    ta: *mut c_void,
    inherit: i32,
    flags: u32,
    env: *mut c_void,
    cwd: *const u8,
    si: *mut c_void,
    pi: *mut c_void,
) -> i32 {
    unsafe {
        let n = CREATEPROC_CNT.fetch_add(1, Ordering::Relaxed);
        if n < 20 {
            let a = if app.is_null() { String::from("<null>") } else { safe_cstr(app, 512) };
            let c = if cmd.is_null() { String::from("<null>") } else { safe_cstr(cmd, 1024) };
            let d = if cwd.is_null() { String::from("<null>") } else { safe_cstr(cwd, 512) };
            log(&format!(
                "CreateProcessA app={a:?} cmd={c:?} cwd={d:?} flags={flags:#x} caller={}",
                caller_rvas(1, 8)
            ));
        }
        let f: extern "system" fn(*const u8, *mut u8, *mut c_void, *mut c_void, i32, u32, *mut c_void, *const u8, *mut c_void, *mut c_void) -> i32 =
            std::mem::transmute(O_CREATE_PROCESS_A);
        let r = f(app, cmd, pa, ta, inherit, flags, env, cwd, si, pi);
        if n < 20 {
            log(&format!("CreateProcessA -> {r}"));
        }
        r
    }
}

// =========================================================================
// BCrypt hooks
// =========================================================================

extern "system" fn hk_bcrypt_open_alg(
    ph: *mut *mut c_void,
    alg: *const u16,
    imp: *const u16,
    flags: u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut *mut c_void, *const u16, *const u16, u32) -> i32 =
            std::mem::transmute(O_BCRYPT_OPEN_ALG);
        let st = f(ph, alg, imp, flags);
        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        if let Some(_g) = HookGuard::enter() {
            let alg_s = safe_wstr(alg, 64);
            let imp_s = if imp.is_null() {
                String::from("NULL")
            } else {
                safe_wstr(imp, 64)
            };
            let hval = if !ph.is_null() && is_readable(ph as usize, 8) {
                *ph as usize
            } else {
                0
            };
            log(&format!(
                "BCryptOpenAlgorithmProvider alg=\"{alg_s}\" imp=\"{imp_s}\" flags={flags:#x} h={hval:#x} st={st:#010x} caller={}",
                caller_rvas(1, 6)
            ));
        }
        st
    }
}

extern "system" fn hk_bcrypt_close_alg(h: *mut c_void, flags: u32) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut c_void, u32) -> i32 = std::mem::transmute(O_BCRYPT_CLOSE_ALG);
        let st = f(h, flags);
        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        if let Some(_g) = HookGuard::enter() {
            log(&format!(
                "BCryptCloseAlgorithmProvider h={:#x} flags={flags:#x} st={st:#010x} caller={}",
                h as usize,
                caller_rvas(1, 4)
            ));
        }
        st
    }
}

extern "system" fn hk_bcrypt_get_prop(
    h_obj: *mut c_void,
    prop: *const u16,
    out: *mut u8,
    cb_out: u32,
    pcb_res: *mut u32,
    flags: u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut c_void, *const u16, *mut u8, u32, *mut u32, u32) -> i32 =
            std::mem::transmute(O_BCRYPT_GET_PROP);
        let st = f(h_obj, prop, out, cb_out, pcb_res, flags);
        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        if let Some(_g) = HookGuard::enter() {
            let prop_s = safe_wstr(prop, 64);
            let res_len = if !pcb_res.is_null() && is_readable(pcb_res as usize, 4) {
                *pcb_res as usize
            } else {
                0
            };
            let hex = if !out.is_null() && res_len > 0 {
                safe_hex(out, res_len, 64)
            } else {
                String::new()
            };
            log(&format!(
                "BCryptGetProperty h={:#x} prop=\"{prop_s}\" cbOut={cb_out} res={res_len} hex={hex} st={st:#010x} caller={}",
                h_obj as usize,
                caller_rvas(1, 4)
            ));
        }
        st
    }
}

extern "system" fn hk_bcrypt_set_prop(
    h_obj: *mut c_void,
    prop: *const u16,
    inp: *const u8,
    cb_in: u32,
    flags: u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut c_void, *const u16, *const u8, u32, u32) -> i32 =
            std::mem::transmute(O_BCRYPT_SET_PROP);
        let st = f(h_obj, prop, inp, cb_in, flags);
        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        if let Some(_g) = HookGuard::enter() {
            let prop_s = safe_wstr(prop, 64);
            let hex = safe_hex(inp, cb_in as usize, 128);
            let wstr = if cb_in >= 2 && (cb_in % 2) == 0 {
                safe_wstr(inp as *const u16, (cb_in as usize / 2).min(64))
            } else {
                String::new()
            };
            log(&format!(
                "BCryptSetProperty h={:#x} prop=\"{prop_s}\" cbIn={cb_in} hex={hex} w=\"{wstr}\" flags={flags:#x} st={st:#010x} caller={}",
                h_obj as usize,
                caller_rvas(1, 6)
            ));
        }
        st
    }
}

extern "system" fn hk_bcrypt_create_hash(
    h_alg: *mut c_void,
    ph_hash: *mut *mut c_void,
    hash_obj: *mut u8,
    cb_hash_obj: u32,
    secret: *const u8,
    cb_secret: u32,
    flags: u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(
            *mut c_void,
            *mut *mut c_void,
            *mut u8,
            u32,
            *const u8,
            u32,
            u32,
        ) -> i32 = std::mem::transmute(O_BCRYPT_CREATE_HASH);
        let st = f(h_alg, ph_hash, hash_obj, cb_hash_obj, secret, cb_secret, flags);
        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        if BCRYPT_HASH_LOG_CNT.fetch_add(1, Ordering::Relaxed) < 120 {
            if let Some(_g) = HookGuard::enter() {
                let hval = if !ph_hash.is_null() && is_readable(ph_hash as usize, 8) {
                    *ph_hash as usize
                } else {
                    0
                };
                let sec_hex = if !secret.is_null() && cb_secret > 0 {
                    safe_hex(secret, cb_secret as usize, 256)
                } else {
                    String::new()
                };
                let sec_asc = if !secret.is_null() && cb_secret > 0 {
                    safe_ascii(secret, cb_secret as usize, 128)
                } else {
                    String::new()
                };
                log(&format!(
                    "BCryptCreateHash hAlg={:#x} hHash={hval:#x} cbSecret={cb_secret} secretHex={sec_hex} secretAsc=\"{sec_asc}\" flags={flags:#x} st={st:#010x} caller={}",
                    h_alg as usize,
                    caller_rvas(1, 6)
                ));
            }
        }
        st
    }
}

extern "system" fn hk_bcrypt_hash_data(
    h_hash: *mut c_void,
    inp: *const u8,
    cb_in: u32,
    flags: u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut c_void, *const u8, u32, u32) -> i32 =
            std::mem::transmute(O_BCRYPT_HASH_DATA);
        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        if BCRYPT_HASH_LOG_CNT.fetch_add(1, Ordering::Relaxed) < 120 {
            if let Some(_g) = HookGuard::enter() {
                let hex = safe_hex(inp, cb_in as usize, 256);
                let asc = safe_ascii(inp, cb_in as usize, 256);
                log(&format!(
                    "BCryptHashData hHash={:#x} cbIn={cb_in} hex={hex} asc=\"{asc}\" flags={flags:#x} caller={}",
                    h_hash as usize,
                    caller_rvas(1, 6)
                ));
            }
        }
        f(h_hash, inp, cb_in, flags)
    }
}

extern "system" fn hk_bcrypt_finish_hash(
    h_hash: *mut c_void,
    out: *mut u8,
    cb_out: u32,
    flags: u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32 =
            std::mem::transmute(O_BCRYPT_FINISH_HASH);
        let st = f(h_hash, out, cb_out, flags);
        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        if BCRYPT_HASH_LOG_CNT.fetch_add(1, Ordering::Relaxed) < 120 {
            if let Some(_g) = HookGuard::enter() {
                let hex = safe_hex(out, cb_out as usize, 128);
                log(&format!(
                    "BCryptFinishHash hHash={:#x} cbOut={cb_out} out={hex} flags={flags:#x} st={st:#010x} caller={}",
                    h_hash as usize,
                    caller_rvas(1, 6)
                ));
            }
        }
        st
    }
}

extern "system" fn hk_bcrypt_destroy_hash(h_hash: *mut c_void) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut c_void) -> i32 =
            std::mem::transmute(O_BCRYPT_DESTROY_HASH);
        let st = f(h_hash);
        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        if let Some(_g) = HookGuard::enter() {
            log(&format!(
                "BCryptDestroyHash hHash={:#x} st={st:#010x} caller={}",
                h_hash as usize,
                caller_rvas(1, 4)
            ));
        }
        st
    }
}

extern "system" fn hk_bcrypt_gen_sym_key(
    h_alg: *mut c_void,
    ph_key: *mut *mut c_void,
    key_obj: *mut u8,
    cb_key_obj: u32,
    secret: *const u8,
    cb_secret: u32,
    flags: u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(
            *mut c_void,
            *mut *mut c_void,
            *mut u8,
            u32,
            *const u8,
            u32,
            u32,
        ) -> i32 = std::mem::transmute(O_BCRYPT_GEN_KEY);
        let st = f(h_alg, ph_key, key_obj, cb_key_obj, secret, cb_secret, flags);
        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        if let Some(_g) = HookGuard::enter() {
            let kval = if !ph_key.is_null() && is_readable(ph_key as usize, 8) {
                *ph_key as usize
            } else {
                0
            };
            let sec_hex = safe_hex(secret, cb_secret as usize, 256);
            let sec_asc = safe_ascii(secret, cb_secret as usize, 128);
            log(&format!(
                "BCryptGenerateSymmetricKey hAlg={:#x} hKey={kval:#x} cbSecret={cb_secret} secretHex={sec_hex} secretAsc=\"{sec_asc}\" flags={flags:#x} st={st:#010x} caller={}",
                h_alg as usize,
                caller_rvas(1, 6)
            ));
        }
        st
    }
}

extern "system" fn hk_bcrypt_decrypt(
    h_key: *mut c_void,
    inp: *const u8,
    cb_in: u32,
    pad_info: *const c_void,
    iv: *mut u8,
    cb_iv: u32,
    out: *mut u8,
    cb_out: u32,
    pcb_res: *mut u32,
    flags: u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(
            *mut c_void,
            *const u8,
            u32,
            *const c_void,
            *mut u8,
            u32,
            *mut u8,
            u32,
            *mut u32,
            u32,
        ) -> i32 = std::mem::transmute(O_BCRYPT_DECRYPT);

        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        let mut pre_info = String::new();
        if let Some(_g) = HookGuard::enter() {
            let in_hex = safe_hex(inp, cb_in as usize, 256);
            let iv_hex = if !iv.is_null() && cb_iv > 0 {
                safe_hex(iv, cb_iv as usize, 64)
            } else {
                String::new()
            };
            let mut pad_str = String::from("NULL");
            if !pad_info.is_null() && is_readable(pad_info as usize, 64) {
                let raw = safe_hex(pad_info as *const u8, 88, 88);
                let p = pad_info as usize;
                let cb_sz = *(p as *const u32);
                let ver = *((p + 4) as *const u32);
                if cb_sz >= 0x50 && ver == 1 && is_readable(p, 0x58) {
                    let p_nonce = *((p + 0x08) as *const *const u8);
                    let cb_nonce = *((p + 0x10) as *const u32) as usize;
                    let p_aad = *((p + 0x18) as *const *const u8);
                    let cb_aad = *((p + 0x20) as *const u32) as usize;
                    let p_tag = *((p + 0x28) as *const *const u8);
                    let cb_tag = *((p + 0x30) as *const u32) as usize;
                    pad_str = format!(
                        "AUTH_INFO(raw={raw} nonce={} aad={} tag={})",
                        safe_hex(p_nonce, cb_nonce, 64),
                        safe_hex(p_aad, cb_aad, 128),
                        safe_hex(p_tag, cb_tag, 64),
                    );
                } else {
                    pad_str = format!("raw64={}", safe_hex(pad_info as *const u8, 64, 64));
                }
            }
            pre_info = format!(
                "hKey={:#x} cbIn={cb_in} inHex={in_hex} cbIV={cb_iv} ivHex={iv_hex} pad={pad_str} cbOut={cb_out} flags={flags:#x}",
                h_key as usize
            );
        }

        let st = f(h_key, inp, cb_in, pad_info, iv, cb_iv, out, cb_out, pcb_res, flags);

        if let Some(_g) = HookGuard::enter() {
            let res_len = if !pcb_res.is_null() && is_readable(pcb_res as usize, 4) {
                *pcb_res as usize
            } else {
                0
            };
            let out_hex = if !out.is_null() && res_len > 0 {
                safe_hex(out, res_len, 256)
            } else {
                String::new()
            };
            let out_asc = if !out.is_null() && res_len > 0 {
                safe_ascii(out, res_len, 256)
            } else {
                String::new()
            };
            log(&format!(
                "BCryptDecrypt {pre_info} -> st={st:#010x} resLen={res_len} outHex={out_hex} outAsc=\"{out_asc}\" caller={}",
                caller_rvas(1, 6)
            ));
        }
        st
    }
}

extern "system" fn hk_bcrypt_destroy_key(h_key: *mut c_void) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut c_void) -> i32 =
            std::mem::transmute(O_BCRYPT_DESTROY_KEY);
        let st = f(h_key);
        BCRYPT_CRYPTO_CNT.fetch_add(1, Ordering::Relaxed);
        if let Some(_g) = HookGuard::enter() {
            log(&format!(
                "BCryptDestroyKey hKey={:#x} st={st:#010x} caller={}",
                h_key as usize,
                caller_rvas(1, 4)
            ));
        }
        st
    }
}

extern "system" fn hk_bcrypt_gen_random(
    h_alg: *mut c_void,
    buf: *mut u8,
    cb_buf: u32,
    flags: u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32 =
            std::mem::transmute(O_BCRYPT_GEN_RANDOM);
        let st = f(h_alg, buf, cb_buf, flags);
        if TRACE_ACTIVE.load(Ordering::Relaxed) {
            if let Some(_g) = HookGuard::enter() {
                let hex = safe_hex(buf, cb_buf as usize, 64);
                log(&format!(
                    "BCryptGenRandom hAlg={:#x} cb={cb_buf} out={hex} flags={flags:#x} st={st:#010x} caller={}",
                    h_alg as usize,
                    caller_rvas(1, 4)
                ));
            }
        }
        st
    }
}

// =========================================================================
// Kernel32 / User32 / CRT hooks
// =========================================================================

extern "system" fn hk_winverifytrust(
    _hwnd: *mut c_void,
    _pgaction: *mut c_void,
    _pwvt: *mut c_void,
) -> i32 {
    // Return S_OK (verified) so the packer's signature check accepts our
    // unsigned proxy vcruntime140.dll.
    unsafe {
        if TRACE_ACTIVE.load(Ordering::Relaxed) {
            if let Some(_g) = HookGuard::enter() {
                log(&format!(
                    "HIT WinVerifyTrust(hwnd={:?}) -> 0 (spoofed trusted)",
                    _hwnd
                ));
            }
        }
    }
    0
}

extern "system" fn hk_gpa(h: *mut c_void, name: *const u8) -> *mut c_void {
    unsafe {
        let f: extern "system" fn(*mut c_void, *const u8) -> *mut c_void =
            std::mem::transmute(O_GPA);
        if (name as usize) < 0x10000 {
            return f(h, name);
        }
        let r = f(h, name);
        let raw = cstr_bytes(name, 96);
        if TRACE_ACTIVE.load(Ordering::Relaxed) && !raw.is_empty() && raw.len() > 2 {
            if let Ok(nm) = std::str::from_utf8(raw) {
                if nm.is_ascii() && nm.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
                    if let Some(_g) = HookGuard::enter() {
                        log(&format!("GPA {nm}"));
                    }
                }
            }
        }
        if raw == b"WinVerifyTrust" {
            if TRACE_ACTIVE.load(Ordering::Relaxed) {
                if let Some(_g) = HookGuard::enter() {
                    log("HIT GetProcAddress(\"WinVerifyTrust\") -> spoofed stub");
                }
            }
            return hk_winverifytrust as *mut c_void;
        }
        if raw == b"NtSetDebugFilterState"
            && TRACE_ACTIVE.load(Ordering::Relaxed)
            && (win_tid() as usize) == ENTER_TID.load(Ordering::Relaxed)
            && !SNAP_ARMED.swap(true, Ordering::SeqCst)
        {
            if let Some(_g) = HookGuard::enter() {
                let base = EXE_BASE.load(Ordering::Relaxed);
                let obj = if base != 0 && is_readable(base + 0x3fab0, 8) {
                    *((base + 0x3fab0) as *const usize)
                } else {
                    0
                };
                if obj >= 0x10000 {
                    let tid = win_tid() as usize;
                    SNAP_OBJ.store(obj, Ordering::SeqCst);
                    SNAP_TID.store(tid, Ordering::SeqCst);
                    let mut old = 0u32;
                    let vp_fn: unsafe extern "system" fn(*mut c_void, usize, u32, *mut u32) -> i32 =
                        if O_VP != 0 {
                            std::mem::transmute(O_VP)
                        } else {
                            VirtualProtect
                        };
                    let ok = vp_fn((obj & !0xfff) as *mut c_void, 0x1000, 0x104, &mut old);
                    log(&format!(
                        "SNAP armed PAGE_GUARD on obj={obj:#x} tid={tid} old={old:#x} ok={ok} caller={}",
                        caller_rvas(1, 5)
                    ));
                }
            }
        }
        if !raw.starts_with(b"BCrypt") {
            return r;
        }
        if let Some(_g) = HookGuard::enter() {
            let n = String::from_utf8_lossy(raw);
            log(&format!(
                "GetProcAddress \"{n}\" -> {:#x} caller={}",
                r as usize,
                caller_rvas(1, 4)
            ));
            if !r.is_null() {
                match n.as_ref() {
                    "BCryptOpenAlgorithmProvider" => {
                        if O_BCRYPT_OPEN_ALG == 0 {
                            O_BCRYPT_OPEN_ALG = r as usize;
                        }
                        return hk_bcrypt_open_alg as usize as *mut c_void;
                    }
                    "BCryptCloseAlgorithmProvider" => {
                        if O_BCRYPT_CLOSE_ALG == 0 {
                            O_BCRYPT_CLOSE_ALG = r as usize;
                        }
                        return hk_bcrypt_close_alg as usize as *mut c_void;
                    }
                    "BCryptGetProperty" => {
                        if O_BCRYPT_GET_PROP == 0 {
                            O_BCRYPT_GET_PROP = r as usize;
                        }
                        return hk_bcrypt_get_prop as usize as *mut c_void;
                    }
                    "BCryptSetProperty" => {
                        if O_BCRYPT_SET_PROP == 0 {
                            O_BCRYPT_SET_PROP = r as usize;
                        }
                        return hk_bcrypt_set_prop as usize as *mut c_void;
                    }
                    "BCryptCreateHash" => {
                        if O_BCRYPT_CREATE_HASH == 0 {
                            O_BCRYPT_CREATE_HASH = r as usize;
                        }
                        return hk_bcrypt_create_hash as usize as *mut c_void;
                    }
                    "BCryptHashData" => {
                        if O_BCRYPT_HASH_DATA == 0 {
                            O_BCRYPT_HASH_DATA = r as usize;
                        }
                        return hk_bcrypt_hash_data as usize as *mut c_void;
                    }
                    "BCryptFinishHash" => {
                        if O_BCRYPT_FINISH_HASH == 0 {
                            O_BCRYPT_FINISH_HASH = r as usize;
                        }
                        return hk_bcrypt_finish_hash as usize as *mut c_void;
                    }
                    "BCryptDestroyHash" => {
                        if O_BCRYPT_DESTROY_HASH == 0 {
                            O_BCRYPT_DESTROY_HASH = r as usize;
                        }
                        return hk_bcrypt_destroy_hash as usize as *mut c_void;
                    }
                    "BCryptGenerateSymmetricKey" => {
                        if O_BCRYPT_GEN_KEY == 0 {
                            O_BCRYPT_GEN_KEY = r as usize;
                        }
                        return hk_bcrypt_gen_sym_key as usize as *mut c_void;
                    }
                    "BCryptDecrypt" => {
                        if O_BCRYPT_DECRYPT == 0 {
                            O_BCRYPT_DECRYPT = r as usize;
                        }
                        return hk_bcrypt_decrypt as usize as *mut c_void;
                    }
                    "BCryptDestroyKey" => {
                        if O_BCRYPT_DESTROY_KEY == 0 {
                            O_BCRYPT_DESTROY_KEY = r as usize;
                        }
                        return hk_bcrypt_destroy_key as usize as *mut c_void;
                    }
                    "BCryptGenRandom" => {
                        if O_BCRYPT_GEN_RANDOM == 0 {
                            O_BCRYPT_GEN_RANDOM = r as usize;
                        }
                        return hk_bcrypt_gen_random as usize as *mut c_void;
                    }
                    _ => {}
                }
            }
        }
        r
    }
}

extern "system" fn hk_gcpid(rcx: usize, rdx: usize) -> u32 {
    unsafe {
        let f: extern "system" fn() -> u32 = std::mem::transmute(O_GCPID);
        let pid = f();
        if TRACE_ACTIVE.load(Ordering::Relaxed) {
            let base = EXE_BASE.load(Ordering::Relaxed);
            if base != 0 && rdx >= base + 0x1b000 && rdx < base + 0x1d000 {
                let n = VM_HIT_CNT.fetch_add(1, Ordering::Relaxed) + 1;
                if n <= 300 {
                    if let Some(_g) = HookGuard::enter() {
                        log(&format!(
                            "VM#{n:04} handler=+{:#x} rcx={rcx:#x}",
                            rdx - base
                        ));
                    }
                }
            }
        }
        pid
    }
}

extern "system" fn hk_createfilea(
    name: *const u8,
    access: u32,
    share: u32,
    sa: *mut c_void,
    disp: u32,
    flags: u32,
    tmpl: *mut c_void,
) -> isize {
    unsafe {
        let f: extern "system" fn(*const u8, u32, u32, *mut c_void, u32, u32, *mut c_void) -> isize =
            std::mem::transmute(O_CREATEFILEA);
        let h = f(name, access, share, sa, disp, flags, tmpl);
        if TRACE_ACTIVE.load(Ordering::Relaxed) && h != -1 && h != 0 {
            if let Some(_g) = HookGuard::enter() {
                log(&format!("HIT CreateFileA(\"{}\") -> {h:#x}", safe_cstr(name, 260)));
            }
        }
        h
    }
}

extern "system" fn hk_getfileattrsa(name: *const u8) -> u32 {
    unsafe {
        let f: extern "system" fn(*const u8) -> u32 = std::mem::transmute(O_GETFILEATTRSA);
        let r = f(name);
        if TRACE_ACTIVE.load(Ordering::Relaxed) && r != 0xffff_ffff {
            if let Some(_g) = HookGuard::enter() {
                log(&format!("HIT GetFileAttributesA(\"{}\") -> {r:#x}", safe_cstr(name, 260)));
            }
        }
        r
    }
}

extern "system" fn hk_findwindowa(cls: *const u8, wnd: *const u8) -> usize {
    unsafe {
        let f: extern "system" fn(*const u8, *const u8) -> usize = std::mem::transmute(O_FINDWINDOWA);
        let h = f(cls, wnd);
        if TRACE_ACTIVE.load(Ordering::Relaxed) && h != 0 {
            if let Some(_g) = HookGuard::enter() {
                log(&format!(
                    "HIT FindWindowA(cls=\"{}\", wnd=\"{}\") -> {h:#x}",
                    safe_cstr(cls, 128),
                    safe_cstr(wnd, 128)
                ));
            }
        }
        h
    }
}

extern "system" fn hk_openmutexa(access: u32, inherit: i32, name: *const u8) -> usize {
    unsafe {
        let f: extern "system" fn(u32, i32, *const u8) -> usize = std::mem::transmute(O_OPENMUTEXA);
        let h = f(access, inherit, name);
        if TRACE_ACTIVE.load(Ordering::Relaxed) && h != 0 {
            if let Some(_g) = HookGuard::enter() {
                log(&format!("HIT OpenMutexA(\"{}\") -> {h:#x}", safe_cstr(name, 128)));
            }
        }
        h
    }
}

const HIDES_PROCS: &[&str] = &[
    "msedgewebview2.exe", "msedge.exe", "chrome.exe", "firefox.exe",
    "opera.exe", "brave.exe", "vivaldi.exe", "wireshark.exe",
    "x64dbg.exe", "x32dbg.exe", "ida64.exe", "ida.exe", "ghidra.exe",
    "procmon64.exe", "procmon.exe", "procexp64.exe", "procexp.exe",
    "httpdebugger.exe", "fiddler.exe", "dnspy.exe", "pestudio.exe",
    "httpdebuggerui.exe", "cheatengine.exe", "de4dot.exe", "die.exe",
    // --- expanded: local machine + common analysis toolkit ---
    "memreduct.exe", "everything.exe", "taskmgr.exe", "perfmon.exe",
    "mmc.exe", "snippingtool.exe", "screencl.exe", "screentocli.exe",
    "rustdesk.exe", "teamviewer.exe", "teamviewer_service.exe",
    "anydesk.exe", "mstsc.exe", "hxd.exe", "winscp.exe",
    "vmware-tray.exe", "vmware-authd.exe", "vmms.exe", "vmcompute.exe",
    "vmnat.exe", "vmnetdhcp.exe", "vmware-hostd.exe", "vmware-vmx.exe",
    "vboxsvc.exe", "vboxtray.exe", "virtualbox.exe",
    "sbiesvc.exe", "sandman.exe", "sandboxiedcomlaunch.exe",
    "proc_hacker.exe", "processhacker.exe", "systeminformer.exe",
    "githubdesktop.exe", "chatgpt.exe", "codex.exe", "antigravity.exe",
    "opencode.exe", "ollydbg.exe", "scylla.exe", "regshot.exe",
    "httpdebuggerpro.exe", "charles.exe", "apimonitor.exe",
    "httpdebuggerpro64.exe", "immunitydebugger.exe",
];

// window title/class substrings hidden from EnumWindows/FindWindow scans
const HIDES_WIN: &[&str] = &[
    "x64dbg", "x32dbg", "x96dbg", "ida", "ghidra", "cheat engine",
    "process hacker", "process monitor", "process explorer",
    "sysinternals", "hxd", "dnspy", "wireshark", "fiddler",
    "api monitor", "regshot", "detect it easy", "pestudio",
    "pe-bear", "scylla", "ollydbg", "immunity", "http debugger",
    "charles", "sandboxie", "mem reduct", "everything",
    "teamviewer", "rustdesk", "anydesk", "vmware", "virtualbox",
    "procmon", "procexp", "windbg", "ollydbg", "resource hacker",
];

unsafe fn p32_exe_name(ent: usize, is_wide: bool) -> String {
    // PROCESSENTRY32 / PROCESSENTRY32W: szExeFile at offset 0x2C.
    let p = ent + 0x2C;
    if is_wide {
        let mut w: Vec<u16> = Vec::new();
        let mut i = 0usize;
        while i < 260 {
            let c = u16_at((p + i * 2) as usize);
            if c == 0 { break; }
            w.push(c);
            i += 1;
        }
        String::from_utf16_lossy(&w)
    } else {
        let mut s = Vec::new();
        let mut i = 0usize;
        while i < 260 {
            let b = std::ptr::read_volatile((p + i) as *const u8);
            if b == 0 { break; }
            s.push(b);
            i += 1;
        }
        String::from_utf8_lossy(&s).to_string()
    }
}

unsafe fn p32_hidden(ent: usize, is_wide: bool) -> bool {
    let nm = p32_exe_name(ent, is_wide).to_ascii_lowercase();
    HIDES_PROCS.iter().any(|h| nm == *h)
}

extern "system" fn hk_wcsicmp_log(a: *const u16, b: *const u16) -> i32 {
    unsafe {
        // passthrough without original (case-insensitive approximation)
        let mut sa = Vec::new();
        let mut i = 0usize;
        while i < 256 {
            let c = std::ptr::read_volatile(a.add(i));
            if c == 0 { break; }
            sa.push(c);
            i += 1;
        }
        let mut sb = Vec::new();
        let mut i = 0usize;
        while i < 256 {
            let c = std::ptr::read_volatile(b.add(i));
            if c == 0 { break; }
            sb.push(c);
            i += 1;
        }
        let la = String::from_utf16_lossy(&sa).to_lowercase();
        let lb = String::from_utf16_lossy(&sb).to_lowercase();
        if TRACE_ACTIVE.load(Ordering::Relaxed) {
            if la.contains("edge") || lb.contains("edge") || la.contains("web") || lb.contains("web")
                || la.contains("explorer") || lb.contains("explorer")
            {
                if let Some(_g) = HookGuard::enter() {
                    log(&format!("WCS-CMP \"{}\" vs \"{}\"", la, lb));
                }
            }
        }
        if la == lb { 0 } else if la > lb { 1 } else { -1 }
    }
}

extern "system" fn hk_snapshot(flags: u32, pid: u32) -> isize {
    unsafe {
        if TRACE_ACTIVE.load(Ordering::Relaxed) {
            if let Some(_g) = HookGuard::enter() {
                log(&format!("HIT CreateToolhelp32Snapshot(flags={flags:#x}, pid={pid:#x})"));
            }
        }
        let f: extern "system" fn(u32, u32) -> isize = std::mem::transmute(O_SNAPSHOT);
        let r = f(flags, pid);
        // Arm the single-step tracer when the crackme snapshots modules of
        // another process (last visible event before the Code 65 check fires).
        // DISABLED: TF set here is detected by VM anti-debug and causes the
        // 29-char crash at 0x654D0 (invalid opcode). Keep STEP_ON false so
        // VEH dismisses single-step instead of re-arming TF (lib.rs:4560-4584).
        if flags == 0x18 && !STEP_DUMPING && !STEP_ON.load(Ordering::Relaxed) {
            log("STEP tracer condition hit but TF arm DISABLED (avoid VM anti-debug crash)");
        }
        r
    }
}

extern "system" fn hk_p32first(h: usize, ent: *mut u8) -> i32 {
    unsafe {
        let f: extern "system" fn(usize, *mut u8) -> i32 = std::mem::transmute(O_P32FIRST);
        let nf: extern "system" fn(usize, *mut u8) -> i32 = std::mem::transmute(O_P32NEXT);
        let dwsize = std::ptr::read_volatile(ent as *const u32);
        let is_wide = dwsize > 0x150;
        let r = f(h, ent);
        if r == 0 {
            return r;
        }
        if p32_hidden(ent as usize, is_wide) {
            log("HIT Process32First hid msedgewebview2-like process");
            return hk_p32next(h, ent);
        }
        r
    }
}

extern "system" fn hk_p32next(h: usize, ent: *mut u8) -> i32 {
    unsafe {
        let f: extern "system" fn(usize, *mut u8) -> i32 = std::mem::transmute(O_P32NEXT);
        let dwsize = std::ptr::read_volatile(ent as *const u32);
        let is_wide = dwsize > 0x150;
        loop {
            let r = f(h, ent);
            if r == 0 || !p32_hidden(ent as usize, is_wide) {
                return r;
            }
        }
    }
}

unsafe fn m32_spoof_path(ent: usize, is_wide: bool) {
    // MODULEENTRY32(W): szModule @+0x20, szExePath @+0x120 (A) / +0x220 (W)
    let name = p32_exe_name(ent, is_wide);
    let low = name.to_ascii_lowercase();
    if low.starts_with("vcruntime140") {
        let path_off = if is_wide { ent + 0x220 } else { ent + 0x120 };
        let real = r"C:\Windows\System32\VCRUNTIME140.dll";
        if is_wide {
            let w: Vec<u16> = real.encode_utf16().chain(std::iter::once(0)).collect();
            for (i, c) in w.iter().enumerate() {
                std::ptr::write_volatile((path_off + i * 2) as *mut u16, *c);
            }
        } else {
            let bytes = real.as_bytes();
            for (i, b) in bytes.iter().enumerate() {
                std::ptr::write_volatile((path_off + i) as *mut u8, *b);
            }
            std::ptr::write_volatile((path_off + bytes.len()) as *mut u8, 0);
        }
        log(&format!("Module32 spoofed path for {low} -> System32"));
    }
}

extern "system" fn hk_m32first(h: usize, ent: *mut u8) -> i32 {
    unsafe {
        let f: extern "system" fn(usize, *mut u8) -> i32 = std::mem::transmute(O_M32FIRST);
        let dwsize = std::ptr::read_volatile(ent as *const u32);
        let is_wide = dwsize > 0x300;
        let r = f(h, ent);
        if r != 0 {
            m32_spoof_path(ent as usize, is_wide);
        }
        r
    }
}

extern "system" fn hk_m32next(h: usize, ent: *mut u8) -> i32 {
    unsafe {
        let f: extern "system" fn(usize, *mut u8) -> i32 = std::mem::transmute(O_M32NEXT);
        let dwsize = std::ptr::read_volatile(ent as *const u32);
        let is_wide = dwsize > 0x300;
        loop {
            let r = f(h, ent);
            if r == 0 {
                return r;
            }
            m32_spoof_path(ent as usize, is_wide);
            return r;
        }
    }
}

// NtQuerySystemInformation(SystemProcessInformation=5): SYSTEM_PROCESS_INFORMATION
// listesinden gizlenecek süreçleri siler. Her giriş: NextEntryOffset@0,
// ImageName (UNICODE_STRING @+0x40 in x64: LEN@0, MAX@4, BUF@8), exe adı orada.
const SYS_PROC_INFO_CLASS: u32 = 5;

#[repr(C)]
struct UnicodeStr {
    len: u16,
    max: u16,
    _pad: u16,
    buf: *mut u16,
}

unsafe fn spi_hidden(entry: usize) -> bool {
    let us = entry + 0x40; // ImageName UNICODE_STRING offset for x64
    let len = *(us as *const u16) as usize;
    if len == 0 || len > 520 {
        return false;
    }
    let buf = *((us + 8) as *const *mut u16);
    if (buf as usize) < 0x10000 {
        return false;
    }
    let w = std::slice::from_raw_parts(buf, len / 2);
    let nm = String::from_utf16_lossy(w).to_ascii_lowercase();
    HIDES_PROCS.iter().any(|h| nm == *h)
}

extern "system" fn hk_qfpina(h: usize, flags: u32, buf: *mut u8, len: u32, retlen: *mut u32) -> i32 {
    unsafe {
        let f: extern "system" fn(usize, u32, *mut u8, u32, *mut u32) -> i32 =
            std::mem::transmute(O_QFPINA);
        let r = f(h, flags, buf, len, retlen);
        if r != 0 && !buf.is_null() {
            let mut i = 0usize;
            while i < 260 && *buf.add(i) != 0 { i += 1; }
            let s = String::from_utf8_lossy(std::slice::from_raw_parts(buf, i)).to_string();
            let low = s.to_ascii_lowercase();
            let base_nm = std::path::Path::new(&low)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| low.clone());
            if HIDES_PROCS.iter().any(|hname| base_nm == *hname) {
                if TRACE_ACTIVE.load(Ordering::Relaxed) {
                    if let Some(_g) = HookGuard::enter() {
                        log(&format!("HID QueryFullProcessImageNameA \"{s}\" -> fail"));
                    }
                }
                return 0;
            }
        }
        r
    }
}

extern "system" fn hk_gpifa(h: usize, buf: *mut u8, len: u32) -> u32 {
    unsafe {
        let f: extern "system" fn(usize, *mut u8, u32) -> u32 = std::mem::transmute(O_GPIFA);
        let r = f(h, buf, len);
        if r != 0 && !buf.is_null() {
            let mut i = 0usize;
            while i < 260 && *buf.add(i) != 0 { i += 1; }
            let s = String::from_utf8_lossy(std::slice::from_raw_parts(buf, i)).to_string();
            let low = s.to_ascii_lowercase();
            let base_nm = std::path::Path::new(&low)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| low.clone());
            if HIDES_PROCS.iter().any(|hname| base_nm == *hname) {
                if TRACE_ACTIVE.load(Ordering::Relaxed) {
                    if let Some(_g) = HookGuard::enter() {
                        log(&format!("HID GetProcessImageFileNameA \"{s}\" -> fail"));
                    }
                }
                return 0;
            }
        }
        r
    }
}

extern "system" fn hk_gpifw(h: usize, buf: *mut u16, len: u32) -> u32 {
    unsafe {
        let f: extern "system" fn(usize, *mut u16, u32) -> u32 = std::mem::transmute(O_GPIFW);
        let r = f(h, buf, len);
        if r != 0 && !buf.is_null() {
            let mut w = Vec::new();
            let mut i = 0usize;
            while i < 260 { let c = std::ptr::read_volatile(buf.add(i)); if c == 0 { break; } w.push(c); i += 1; }
            let s = String::from_utf16_lossy(&w);
            let low = s.to_ascii_lowercase();
            let base_nm = std::path::Path::new(&low)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| low.clone());
            if HIDES_PROCS.iter().any(|hname| base_nm == *hname) {
                if TRACE_ACTIVE.load(Ordering::Relaxed) {
                    if let Some(_g) = HookGuard::enter() {
                        log(&format!("HID GetProcessImageFileNameW \"{s}\" -> fail"));
                    }
                }
                return 0;
            }
        }
        r
    }
}

extern "system" fn hk_closehandle_log(h: usize) -> i32 {
    unsafe {
        let f: extern "system" fn(usize) -> i32 = std::mem::transmute(O_CLOSEHANDLE);
        f(h)
    }
}

extern "system" fn hk_enumprocs(pids: *mut u32, cb: u32, ret: *mut u32) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut u32, u32, *mut u32) -> i32 =
            std::mem::transmute(O_ENUMPROCS);
        let r = f(pids, cb, ret);
        if TRACE_ACTIVE.load(Ordering::Relaxed) {
            if let Some(_g) = HookGuard::enter() {
                let n = if ret.is_null() { 0 } else { (*ret as usize) / 4 };
                log(&format!("HIT EnumProcesses(cb={cb:#x}) -> {r} count={n}"));
            }
        }
        r
    }
}

extern "system" fn hk_openproc(access: u32, inherit: i32, pid: u32) -> isize {
    unsafe {
        let f: extern "system" fn(u32, i32, u32) -> isize = std::mem::transmute(O_OPENPROC);
        let h = f(access, inherit, pid);
        if h != 0 {
            remember_handle_pid(h as usize, pid);
        }
        if TRACE_ACTIVE.load(Ordering::Relaxed) && h != 0 {
            let mut nm = String::new();
            if O_QFPIN != 0 {
                let qf: extern "system" fn(usize, u32, *mut u16, u32, *mut u32) -> i32 =
                    std::mem::transmute(O_QFPIN);
                let mut wbuf = [0u16; 512];
                let mut rl: u32 = 0;
                if qf(h as usize, 0, wbuf.as_mut_ptr(), 512, &mut rl) != 0 {
                    let l = (rl as usize / 2).min(511);
                    nm = String::from_utf16_lossy(&wbuf[..l]);
                }
            }
            if let Some(_g) = HookGuard::enter() {
                log(&format!(
                    "HIT OpenProcess(pid={pid:#x}, access={access:#x}) name=\"{nm}\""
                ));
            }
        }
        h
    }
}

extern "system" fn hk_qfpin(h: usize, flags: u32, buf: *mut u16, len: u32, retlen: *mut u32) -> i32 {
    unsafe {
        let f: extern "system" fn(usize, u32, *mut u16, u32, *mut u32) -> i32 =
            std::mem::transmute(O_QFPIN);
        let r = f(h, flags, buf, len, retlen);
        if r == 0 {
            log(&format!("QFPIN raw-FAIL h={h:#x} gle={:#x}", GetLastError()));
        }
        if r == 0 && pid_for_handle(h) != 0 && !buf.is_null() && len >= 48 {
            let fake: Vec<u16> = FAKE_EXPLORER_W.encode_utf16().collect();
            let n = ((len as usize - 1) / 2).min(fake.len() - 1);
            std::ptr::copy_nonoverlapping(fake.as_ptr(), buf, n);
            *buf.add(n) = 0;
            if !retlen.is_null() {
                *retlen = (n * 2) as u32;
            }
                        log(&format!("QFPIN FAILED gle={:#x} -> synthesized explorer.exe", GetLastError()));
            return 1;
        }
        if r != 0 && !buf.is_null() {
            let mut w = Vec::new();
            let mut i = 0usize;
            while i < 260 {
                let c = std::ptr::read_volatile(buf.add(i));
                if c == 0 { break; }
                w.push(c);
                i += 1;
            }
            let s = String::from_utf16_lossy(&w);
            let low = s.to_ascii_lowercase();
            let base_nm = low.rsplit('\\').next().unwrap_or(&low).to_string();
            if HIDES_PROCS.iter().any(|hname| base_nm == *hname) {
                if TRACE_ACTIVE.load(Ordering::Relaxed) {
                    if let Some(_g) = HookGuard::enter() {
                        log(&format!("HID QueryFullProcessImageNameW \"{s}\" -> fail"));
                    }
                }
                return 0;
            }
        }
        if TRACE_ACTIVE.load(Ordering::Relaxed) && r != 0 && !buf.is_null() {
            let mut w = Vec::new();
            let mut i = 0usize;
            while i < 260 {
                let c = std::ptr::read_volatile(buf.add(i));
                if c == 0 { break; }
                w.push(c);
                i += 1;
            }
            let s = String::from_utf16_lossy(&w);
            let low = s.to_ascii_lowercase();
            if low.contains("edge") || low.contains("web") || low.contains("debug")
                || low.contains("proc") || low.contains("ida") || low.contains("ghidra")
                || low.contains("cheat") || low.contains("wireshark") || low.contains("fiddler")
            {
                if let Some(_g) = HookGuard::enter() {
                    log(&format!("HIT QueryFullProcessImageNameW -> \"{s}\""));
                }
            }
        }
        r
    }
}

extern "system" fn hk_ntqsi(
    handle: *mut c_void,
    cls: u32,
    buf: *mut c_void,
    len: u32,
    retlen: *mut u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32 =
            std::mem::transmute(O_NTQSI);
        let r = f(handle, cls, buf, len, retlen);
        if r == 0 && cls == SYS_PROC_INFO_CLASS && !buf.is_null() && TRACE_ACTIVE.load(Ordering::Relaxed) {
            let mut cur = buf as usize;
            let end = cur + *retlen as usize;
            let mut removed = 0usize;
            let mut prev_next: usize = 0;
            while cur + 0x50 <= end {
                let next = *(cur as *const usize);
                let entry = cur;
                let is_last = next == 0;
                if spi_hidden(entry) {
                    removed += 1;
                    if is_last {
                        if prev_next != 0 {
                            *(prev_next as *mut usize) = 0;
                            // shrink retlen by walking back isn't trivial; consumers iterate by NextEntryOffset=0
                            *retlen = (prev_next - buf as usize) as u32;
                        } else {
                            // only entry hidden: empty list
                            *(buf as *mut usize) = 0;
                            *retlen = 0x10;
                        }
                    } else {
                        // unlink: copy is unsafe mid-iteration; just skip by relinking prev
                        if prev_next != 0 {
                            *(prev_next as *mut usize) = next;
                            cur = prev_next;
                        } else {
                            // first entry hidden: move start pointer semantics — copy next over current
                            std::ptr::copy_nonoverlapping(next as *const u8, entry as *mut u8, next - entry);
                            cur = entry;
                            continue;
                        }
                    }
                }
                if is_last {
                    break;
                }
                prev_next = cur;
                cur = next;
            }
            if removed > 0 {
                log(&format!("HIT NtQuerySystemInformation hid {removed} process(es)"));
            }
        }
        r
    }
}

static INPUTBUF_ADDR: AtomicUsize = AtomicUsize::new(0);
static SCAN_RUNNING: AtomicBool = AtomicBool::new(false);
static DICT_IDX: AtomicUsize = AtomicUsize::new(0);
const DICT: &[&str] = &[
    "cheatglobal", "cheatglobal1", "CrackMe", "crackme", "password", "Password1",
    "admin", "administrator", "root", "letmein", "welcome", "secret", "dragon",
    "hydra", "hydradragon", "HydraDragon", "babapro", "BabaPro", "cheat", "global",
    "godmode", "test1234", "test", "test1", "123456", "12345678", "1234", "0000",
    "1111", "123123", "qwerty", "abc123", "iloveyou", "monkey", "shadow", "master",
    "hello", "freedom", "superman", "batman", "matrix", "neo", "unicorn", "devirt",
    "vmprotect", "keygen", "license", "serial", "passw0rd", "p@ssw0rd", "changeme",
    "default", "demo", "sample123", "free", "premium", "pro", "vip", "ultimate",
    "bypass", "crack", "hacked", "pwned", "shadow1", "dragon1", "hydra123",
    "dragon123", "cheat123", "global123", "admin123", "root123", "toor", "user",
    "guest", "player", "gamer", "gameover", "frag", "headshot", "aimbot",
    "wallhack", "esp", "trigger", "rage", "legit", "undetected", "reborn",
    "phoenix", "titan", "omega", "alpha", "beta", "gamma", "delta", "sigma",
    "zeus", "hades", "athena", "odin", "thor", "loki", "freya", "valhalla",
    "spartan", "warrior", "knight", "wizard", "witcher", "cyber", "neon", "ghost",
    "phantom", "specter", "viper", "venom", "cobra", "tiger", "wolf", "lion",
    "eagle", "hawk", "falcon", "raven", "crow", "wolfpack", "nightwolf",
    "darknight", "blackhawk", "warhawk", "death", "killer", "assassin", "sniper",
];

unsafe fn force_auth_state(base: usize) {
    if base == 0 {
        return;
    }
    if is_writable(base + 0xAD9E9, 1) {
        *((base + 0xAD9E9) as *mut u8) = 1;
    }
    if is_writable(base + 0xAD9EB, 1) {
        *((base + 0xAD9EB) as *mut u8) = 1;
    }
    if is_writable(base + 0xADB80, 4) {
        *((base + 0xADB80) as *mut u32) = 1;
    }
    let dst = (base + 0xADB90) as *mut u8;
    if is_writable(dst as usize, 3) {
        *dst = b'O';
        *dst.add(1) = b'K';
        *dst.add(2) = 0;
    }
}

unsafe fn snap_read(addr: usize, len: usize) -> Vec<u8> {
    if addr == 0 {
        return vec![0u8; len];
    }
    let vp_fn: unsafe extern "system" fn(*mut c_void, usize, u32, *mut u32) -> i32 =
        if O_VP != 0 {
            std::mem::transmute(O_VP)
        } else {
            VirtualProtect
        };
    let mut oldp = 0u32;
    let was_r = is_readable(addr, len.min(0x1000));
    if !was_r {
        let _ = vp_fn(addr as *mut c_void, len, 0x04, &mut oldp);
    }
    let mut out = vec![0u8; len];
    if is_readable(addr, len) {
        out.copy_from_slice(std::slice::from_raw_parts(addr as *const u8, len));
    } else {
        let mut off = 0usize;
        while off < len {
            let a = addr + off;
            let n = (len - off).min(0x1000);
            if is_readable(a, n) {
                out[off..off + n].copy_from_slice(std::slice::from_raw_parts(a as *const u8, n));
            }
            off += 0x1000;
        }
    }
    if !was_r {
        let mut tmp = 0u32;
        let _ = vp_fn(addr as *mut c_void, len, oldp, &mut tmp);
    }
    out
}

unsafe fn find_marker_xform(marker: &[u8]) -> Vec<usize> {
    let mut hits: Vec<usize> = Vec::new();
    if marker.len() < 4 {
        return hits;
    }
    let mut xdiff: Vec<u8> = Vec::new();
    let mut adiff: Vec<u8> = Vec::new();
    for i in 1..marker.len() {
        xdiff.push(marker[i] ^ marker[i - 1]);
        adiff.push(marker[i].wrapping_sub(marker[i - 1]));
    }
    let mut mbi: Mbi = std::mem::zeroed();
    let mut addr = 0x10000usize;
    while addr < 0x1_0000_0000 && hits.len() < 20 && INPUTBUF_ADDR.load(Ordering::Relaxed) == 0 {
        let r = VirtualQuery(addr as *const c_void, &mut mbi, std::mem::size_of::<Mbi>());
        if r == 0 {
            break;
        }
        let region_end = mbi.base.saturating_add(mbi.region_size);
        let prot_ok = (mbi.protect & 0xFF) != 0
            && (mbi.protect & 0xFF) != 0x01
            && (mbi.protect & 0x100) == 0;
        if mbi.state == 0x1000 && prot_ok && mbi.ty == 0x20000 {
            let mut a = mbi.base;
            while a < region_end {
                if is_readable(a, 0x1000) {
                    let slice = std::slice::from_raw_parts(a as *const u8, 0x1000);
                    if slice.len() >= marker.len() {
                        for i in 0..=slice.len() - marker.len() {
                            let mut okx = true;
                            let mut oka = true;
                            for j in 1..marker.len() {
                                if slice[i + j] ^ slice[i + j - 1] != xdiff[j - 1] {
                                    okx = false;
                                }
                                if slice[i + j].wrapping_sub(slice[i + j - 1]) != adiff[j - 1] {
                                    oka = false;
                                }
                                if !okx && !oka {
                                    break;
                                }
                            }
                            if okx || oka {
                                let kb = if okx {
                                    slice[i] ^ marker[0]
                                } else {
                                    slice[i].wrapping_sub(marker[0])
                                };
                                hits.push(a + i);
                                log(&format!(
                                    "XFORM hit VA={:#x} kind={} keybyte={kb:#x} ctx={:?}",
                                    a + i,
                                    if okx { "xor" } else { "add" },
                                    safe_cstr((a + i) as *const u8, 32)
                                ));
                            }
                        }
                    }
                }
                a = a.saturating_add(0x1000);
            }
        }
        if region_end <= addr {
            break;
        }
        addr = region_end;
    }
    hits
}

unsafe fn find_marker(marker: &[u8]) -> Vec<usize> {
    let mut hits: Vec<usize> = Vec::new();
    let mlen = marker.len();
    if mlen == 0 {
        return hits;
    }
    let mut mbi: Mbi = std::mem::zeroed();
    let mut addr = 0x10000usize;
    while addr < 0x1_0000_0000 && hits.len() < 20 {
        let r = VirtualQuery(addr as *const c_void, &mut mbi, std::mem::size_of::<Mbi>());
        if r == 0 {
            break;
        }
        let region_end = mbi.base.saturating_add(mbi.region_size);
        let prot_ok = (mbi.protect & 0xFF) != 0
            && (mbi.protect & 0xFF) != 0x01
            && (mbi.protect & 0x100) == 0;
        if mbi.state == 0x1000 && prot_ok && mbi.ty == 0x20000 {
            let mut a = mbi.base;
            while a < region_end && hits.len() < 20 {
                let chunk = (region_end - a).min(0x10_0000);
                let slice = std::slice::from_raw_parts(a as *const u8, chunk);
                if chunk >= mlen {
                    let mut i = 0usize;
                    while i + mlen <= chunk {
                        if slice[i] == marker[0] {
                            let mut ok = true;
                            for j in 1..mlen {
                                if slice[i + j] != marker[j] {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                hits.push(a + i);
                                if hits.len() >= 20 {
                                    break;
                                }
                            }
                        }
                        i += 1;
                    }
                }
                a += chunk;
            }
        }
        if region_end <= addr {
            break;
        }
        addr = region_end;
    }
    hits
}

static WATCHDOG_STARTED: AtomicBool = AtomicBool::new(false);

unsafe fn wd_scan(marker: &[u8], tag: &str, verbose: bool) {
    let hits = find_marker(marker);
    if hits.is_empty() {
        if verbose {
            log(&format!("{tag} hits=0"));
        }
        return;
    }
    log(&format!("{tag} hits={}", hits.len()));
    for (i, h) in hits.iter().enumerate().take(12) {
        let mut mbi: Mbi = std::mem::zeroed();
        let mut rbase = 0usize;
        let mut rsize = 0usize;
        let mut rprot = 0u32;
        let mut rty = 0u32;
        if VirtualQuery(*h as *const c_void, &mut mbi, std::mem::size_of::<Mbi>()) != 0 {
            rbase = mbi.base;
            rsize = mbi.region_size;
            rprot = mbi.protect;
            rty = mbi.ty;
        }
        let ctx_addr = h.saturating_sub(0x80);
        let hex = safe_hex(ctx_addr as *const u8, 0x180, 0x180);
        log(&format!(
            "{tag}#{i} VA={h:#x} rbase={rbase:#x} rsize={rsize:#x} rprot={rprot:#x} rty={rty:#x} hex={hex}"
        ));
    }
}

/// Dump VM-stub pointer tables (runtime-resolved by .vmpinit) to disk.
/// Tables: exe RVA 0x24964ce (login-activate stub 0x78762c1, sub 0x386c93fa)
/// and exe RVA 0x266115d (check-button stub 0x787633b, sub 0x527e4cc3).
unsafe fn dump_stub_tables(tag: &str) {
    if STUB_DUMP_DONE.swap(true, Ordering::SeqCst) {
        return;
    }
    let base = EXE_BASE.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    let dir = r"C:\Users\semae\AppData\Local\Temp\opencode";
    // module list for offline resolution of absolute stub targets
    {
        #[repr(C)]
        struct ModEnt32 {
            dw_size: u32,
            mod_id: u32,
            owner_pid: u32,
            glbl_usage: u32,
            proc_usage: u32,
            mod_base: *mut u8,
            mod_size: u32,
            mod_handle: *mut c_void,
            mod_name: [u8; 256],
            exe_path: [u8; 260],
        }
        unsafe extern "system" fn mod_first(snap: isize, e: *mut ModEnt32) -> i32 {
            let f: unsafe extern "system" fn(isize, *mut ModEnt32) -> i32 =
                std::mem::transmute(GetProcAddress(GetModuleHandleA(b"kernel32.dll\0".as_ptr()), b"Module32First\0".as_ptr()));
            f(snap, e)
        }
        unsafe extern "system" fn mod_next(snap: isize, e: *mut ModEnt32) -> i32 {
            let f: unsafe extern "system" fn(isize, *mut ModEnt32) -> i32 =
                std::mem::transmute(GetProcAddress(GetModuleHandleA(b"kernel32.dll\0".as_ptr()), b"Module32Next\0".as_ptr()));
            f(snap, e)
        }
        let snap = CreateToolhelp32Snapshot(0x8 /*MODULE*/, GetCurrentProcessId());
        if snap >= 0 {
            let mut m: ModEnt32 = std::mem::zeroed();
            m.dw_size = std::mem::size_of::<ModEnt32>() as u32;
            if mod_first(snap, &mut m) == 0 {
                log(&format!(
                    "[stubdump] module snap first failed err={}",
                    GetLastError()
                ));
            }
            if mod_first(snap, &mut m) != 0 {
                let mut lines = String::new();
                loop {
                    let name = std::ffi::CStr::from_ptr(m.mod_name.as_ptr() as *const i8);
                    lines.push_str(&format!(
                        "{} {:x} {:x}\n",
                        name.to_string_lossy(),
                        m.mod_base as usize,
                        m.mod_size
                    ));
                    if mod_next(snap, &mut m) == 0 {
                        break;
                    }
                }
                let _ = std::fs::write(format!("{dir}\\modules.txt"), lines);
                log("[stubdump] module list dumped");
            }
            CloseHandle(snap as *mut c_void);
        }
    }
    for (rva, sub, name) in [
        (0x24964ceu64, 0x386c93fau64, "login_activate"),
        (0x266115du64, 0x527e4cc3u64, "check_btn"),
    ] {
        let tp = base + rva as usize;
        if !is_readable(tp, 8) {
            log(&format!("[stubdump] {name} table=+{rva:#x} UNREADABLE"));
            continue;
        }
        let q = (tp as *const u64).read_volatile();
        let tgt = (q as usize).wrapping_sub(sub as usize);
        // which module hosts the target?
        let mut owner = "?".to_string();
        for m in ["ntdll.dll", "kernelbase.dll", "kernel32.dll", "user32.dll"] {
            let mh = GetModuleHandleA(format!("{m}\0").as_ptr() as *const u8);
            if !mh.is_null() {
                let mb = mh as usize;
                let e_lfanew = u32_at(mb + 0x3C) as usize;
                let msz = u32_at(mb + e_lfanew + 24 + 56) as usize;
                if tgt >= mb && tgt < mb + msz {
                    owner = format!("{m} +{:#x}", tgt - mb);
                    break;
                }
            }
        }
        if tgt >= base && tgt < base + u32_at(base + 0x3C as usize + base as usize) as usize * 0 + EXE_SIZE.load(Ordering::Relaxed) {
            owner = format!("exe +{:#x}", tgt - base);
        }
        log(&format!(
            "[stubdump] {name} table=+{rva:#x} qword={q:#x} target={tgt:#x} rva=+{:x} owner={owner}",
            tgt.wrapping_sub(base)
        ));
        if is_readable(tgt, 0x4000) {
            let mut buf = vec![0u8; 0x4000];
            std::ptr::copy_nonoverlapping(tgt as *const u8, buf.as_mut_ptr(), buf.len());
            let path = format!("{dir}\\stubdump_{name}.bin");
            match OpenOptions::new().create(true).write(true).truncate(true).open(&path) {
                Ok(mut f) => {
                    let _ = f.write_all(&buf);
                    log(&format!("[stubdump] {name} dumped 0x4000 bytes -> {path}"));
                }
                Err(e) => log(&format!("[stubdump] {name} write failed: {e}")),
            }
        } else {
            log(&format!("[stubdump] {name} target unreadable"));
        }
    }
    // full initialized image dump (runtime-resolved tables incl. .devirt)
    let sz = EXE_SIZE.load(Ordering::Relaxed);
    if sz > 0 {
        let path = format!("{dir}\\exe_mem.bin");
        match OpenOptions::new().create(true).write(true).truncate(true).open(&path) {
            Ok(mut f) => {
                use std::io::{Seek, SeekFrom};
                let mut off = 0usize;
                let mut dumped = 0usize;
                while off < sz {
                    let mut mbi: Mbi = std::mem::zeroed();
                    if raw_virtual_query((base + off) as *const c_void, &mut mbi, std::mem::size_of::<Mbi>()) == 0 {
                        break;
                    }
                    let reg_len = mbi.region_size.min(sz - off);
                    let readable = mbi.state == 0x1000
                        && (mbi.protect & 0x100) == 0
                        && (mbi.protect & 0xff) != 0
                        && (mbi.protect & 0xff) != 0x01;
                    if readable {
                        let mut roff = 0usize;
                        while roff < reg_len {
                            let n = (reg_len - roff).min(0x100000);
                            if is_readable(base + off + roff, n) {
                                let chunk = std::slice::from_raw_parts((base + off + roff) as *const u8, n);
                                let _ = f.seek(SeekFrom::Start((off + roff) as u64));
                                let _ = f.write_all(chunk);
                                dumped += n;
                            }
                            roff += n;
                        }
                    }
                    off += reg_len;
                }
                log(&format!(
                    "[stubdump] full image dump {path}: dumped {dumped:#x} of {sz:#x} bytes"
                ));
            }
            Err(e) => log(&format!("[stubdump] image dump open failed: {e}")),
        }
    }
    // whole-process memory dump (anon VM buffers included) — opt-in via gate file.
    // Layout: memmap_all.bin = regions written back-to-back (sparse-safe),
    // memmap_all.txt = one "base size file_offset" line per dumped region.
    if std::path::Path::new(r"C:\Users\semae\AppData\Local\Temp\opencode\do_full_dump.txt").exists() {
        let dir_all = r"C:\Users\semae\AppData\Local\Temp\opencode";
        let path = format!("{dir_all}\\memmap_all.bin");
        let idx_path = format!("{dir_all}\\memmap_all.txt");
        if let (Ok(mut f), Ok(mut idx)) = (
            OpenOptions::new().create(true).write(true).truncate(true).open(&path),
            OpenOptions::new().create(true).write(true).truncate(true).open(&idx_path),
        ) {
            use std::io::Seek;
            let mut addr = 0x10000usize;
            let mut regions = 0usize;
            let mut total = 0usize;
            let mut file_off = 0u64;
            while addr < 0x7fff_0000_0000 {
                let mut mbi: Mbi = std::mem::zeroed();
                if raw_virtual_query(addr as *const c_void, &mut mbi, std::mem::size_of::<Mbi>()) == 0 {
                    break;
                }
                let rbase = mbi.base;
                let rlen = mbi.region_size;
                let readable = mbi.state == 0x1000
                    && (mbi.protect & 0x100) == 0
                    && (mbi.protect & 0xff) != 0
                    && (mbi.protect & 0xff) != 0x01;
                if readable && is_readable(rbase, rlen as usize) {
                    let mut roff = 0usize;
                    while roff < rlen as usize {
                        let n = ((rlen as usize) - roff).min(0x100000);
                        let chunk = std::slice::from_raw_parts((rbase + roff) as *const u8, n);
                        if f.write_all(chunk).is_err() {
                            break;
                        }
                        roff += n;
                    }
                    let _ = writeln!(idx, "{rbase:x} {rlen:x} {file_off:x}");
                    file_off += rlen as u64;
                    regions += 1;
                    total += rlen as usize;
                } else {
                    // log skipped regions too (with prot) so nothing disappears
                    let _ = writeln!(idx, "{rbase:x} {rlen:x} -{:x}", mbi.protect);
                }
                addr = rbase.saturating_add(rlen).max(addr + 0x1000);
            }
            log(&format!(
                "[stubdump] whole-process dump {path}: {regions} regions, {total:#x} bytes"
            ));
        }
    }
}

unsafe fn start_watchdog() {
    if WATCHDOG_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(|| {
        let mut n: u64 = 0;
        loop {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            n += 1;
            unsafe {
                wd_scan(b"ZZMARKZZ98765", "WD-MARK", n <= 3);
                wd_scan(b"##secure_password", "WD-LABEL", n <= 3);
                if n == 3 {
                    dump_stub_tables("");
                }
            }
        }
    });
}

static DRIVER_STARTED: AtomicBool = AtomicBool::new(false);

unsafe fn u32_fn(name: &[u8]) -> usize {
    let m = GetModuleHandleA(b"user32.dll\0".as_ptr());
    if m.is_null() {
        return 0;
    }
    GetProcAddress(m, name.as_ptr()) as usize
}

unsafe extern "system" fn enum_win_cb(hwnd: *mut c_void, lparam: isize) -> i32 {
    let gw = u32_fn(b"GetWindowThreadProcessId\0");
    let iv = u32_fn(b"IsWindowVisible\0");
    if gw == 0 || iv == 0 {
        return 0;
    }
    let f_gw: unsafe extern "system" fn(*mut c_void, *mut u32) -> u32 = std::mem::transmute(gw);
    let f_iv: unsafe extern "system" fn(*mut c_void) -> i32 = std::mem::transmute(iv);
    let mut pid = 0u32;
    f_gw(hwnd, &mut pid);
    if pid == std::process::id() && f_iv(hwnd) != 0 {
        *(lparam as *mut *mut c_void) = hwnd;
        return 0;
    }
    1
}

unsafe fn find_main_window() -> *mut c_void {
    let ew = u32_fn(b"EnumWindows\0");
    if ew == 0 {
        return std::ptr::null_mut();
    }
    let f: unsafe extern "system" fn(
        unsafe extern "system" fn(*mut c_void, isize) -> i32,
        isize,
    ) -> i32 = std::mem::transmute(ew);
    let mut out: *mut c_void = std::ptr::null_mut();
    f(enum_win_cb, &mut out as *mut *mut c_void as isize);
    out
}

unsafe fn post_char(hwnd: *mut c_void, ch: u32) {
    let pm = u32_fn(b"PostMessageA\0");
    if pm == 0 {
        return;
    }
    let f: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> i32 = std::mem::transmute(pm);
    f(hwnd, 0x102, ch as usize, 0);
}

unsafe fn post_key_seq(hwnd: *mut c_void, ch: u8) {
    let pm = u32_fn(b"PostMessageA\0");
    if pm == 0 {
        return;
    }
    let f: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> i32 = std::mem::transmute(pm);
    let vk: u32 = if ch.is_ascii_lowercase() {
        (ch - 32) as u32
    } else {
        ch as u32
    };
    f(hwnd, 0x100, vk as usize, 1);
    f(hwnd, 0x102, ch as usize, 1);
    f(hwnd, 0x101, vk as usize, 0xC0000001u32 as isize);
}

unsafe fn send_char_sync(hwnd: *mut c_void, ch: u32) {
    let sm = u32_fn(b"SendMessageW\0");
    if sm == 0 { return; }
    let f: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize = std::mem::transmute(sm);
    f(hwnd, 0x102, ch as usize, 1);
}

unsafe fn send_key_seq_sync(hwnd: *mut c_void, vk: u8) {
    let sm = u32_fn(b"SendMessageW\0");
    if sm == 0 { return; }
    let f: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize = std::mem::transmute(sm);
    f(hwnd, 0x100, vk as usize, 1);
    f(hwnd, 0x102, vk as usize, 1);
    f(hwnd, 0x101, vk as usize, 0xC0000001u32 as isize);
}

unsafe fn win_info(hwnd: *mut c_void, base: usize) -> String {
    let gcn = u32_fn(b"GetClassNameA\0");
    let gwt = u32_fn(b"GetWindowTextA\0");
    let gwl = u32_fn(b"GetWindowLongPtrA\0");
    let mut cls = [0u8; 128];
    let mut txt = [0u8; 128];
    if gcn != 0 {
        let f: unsafe extern "system" fn(*mut c_void, *mut u8, i32) -> i32 =
            std::mem::transmute(gcn);
        f(hwnd, cls.as_mut_ptr(), 128);
    }
    if gwt != 0 {
        let f: unsafe extern "system" fn(*mut c_void, *mut u8, i32) -> i32 =
            std::mem::transmute(gwt);
        f(hwnd, txt.as_mut_ptr(), 128);
    }
    let wp = if gwl != 0 {
        let f: unsafe extern "system" fn(*mut c_void, i32) -> isize = std::mem::transmute(gwl);
        f(hwnd, -4) as usize
    } else {
        0
    };
    format!(
        "hwnd={hwnd:?} cls={:?} title={:?} wndproc={wp:#x} target={:#x} match={}",
        safe_cstr(cls.as_ptr(), 127),
        safe_cstr(txt.as_ptr(), 127),
        base + 0x4f120,
        wp == base + 0x4f120
    )
}

const CMD_PATH: &str = r"C:\Users\semae\AppData\Local\Temp\oc\hijack\run42_vmp\cmd.txt";

/// Per-process command file: <self dir>\cmd_p.txt — avoids CMD_PATH races
/// between multiple crackme instances running different proxy builds.
unsafe fn per_process_cmd_path() -> String {
    static CACHED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            let mut name = [0u16; 512];
            let n = GetModuleFileNameW(std::ptr::null_mut(), name.as_mut_ptr(), 512);
            let path = String::from_utf16_lossy(&name[..n as usize]);
            let dir = std::path::Path::new(&path)
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_default();
            dir.join("cmd_p.txt").to_string_lossy().into_owned()
        })
        .clone()
}

unsafe fn read_u8_g(base: usize, off: usize) -> u8 {
    if base != 0 && is_readable(base + off, 1) {
        *((base + off) as *const u8)
    } else {
        0xFF
    }
}

// Passive command watcher. Polls CMD_PATH; never types on its own.
unsafe fn start_driver() {
    if DRIVER_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(|| {
        let mut hwnd = std::ptr::null_mut();
        for _ in 0..180 {
            hwnd = unsafe { find_main_window() };
            if !hwnd.is_null() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        let base = EXE_BASE.load(Ordering::Relaxed);
        log(&format!("DRV hwnd={hwnd:?}"));
        if hwnd.is_null() {
            log("DRV no window found");
            return;
        }
        // window up => vmpinit done; give it a beat, then dump VM stub tables
        std::thread::sleep(std::time::Duration::from_millis(3000));
        unsafe { dump_stub_tables("") };
        log(&format!("DRV info {}", unsafe { win_info(hwnd, base) }));
        let mut last_cmd = String::new();
        let mut last_plen = u32::MAX;
        let mut last_copy = String::new();
        let mut last_res = String::new();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(250));
            let plen = unsafe { read_u32_g(base, 0xadca0) };
            let copy = unsafe { read_cstr_g(base, 0xadb90, 160) };
            let res = unsafe { read_cstr_g(base, 0xad8a0, 200) };
            if plen != last_plen || copy != last_copy || res != last_res {
                last_plen = plen;
                last_copy = copy.clone();
                last_res = res.clone();
                let fe9 = unsafe { read_u8_g(base, 0xad9e9) };
                let wrong = unsafe { read_u32_g(base, 0xadb80) };
                log(&format!(
                    "STATE plen={plen} fE9={fe9:#x} wrong={wrong:#x} copy90={copy:?} res={res:?}"
                ));
                if plen != 0 && SOLVE_ACTIVE.load(Ordering::SeqCst) == 0 {
                    // LIVE artifact dump while the check state is fresh
                    let rd = |va: usize, n: usize| -> Vec<u8> {
                        if unsafe { is_readable(va, n) } {
                            unsafe { std::slice::from_raw_parts(va as *const u8, n) }.to_vec()
                        } else {
                            Vec::new()
                        }
                    };
                    let objp = {
                        let d = rd(base + 0xadd80, 8);
                        if d.len() == 8 {
                            usize::from_le_bytes(d.try_into().unwrap())
                        } else {
                            0
                        }
                    };
                    let inpa = {
                        let d = rd(base + 0xadca8, 8);
                        if d.len() == 8 {
                            usize::from_le_bytes(d.try_into().unwrap())
                        } else {
                            0
                        }
                    };
                    let blob = rd(0x14009fe11, 0x100);
                    DEBUG_PROBE.store(inpa & !0xfff, Ordering::Relaxed);
                    let instr = safe_hex(inpa as *const u8, 16, 32);
                    let objstr = safe_cstr(objp as *const u8, 0x80);
                    DEBUG_PROBE.store(0, Ordering::Relaxed);
                    log(&format!(
                        "LIVE plen={plen} objp={objp:#x} inpa={inpa:#x} instr={instr} objhead={objstr:?} bloblen={} blob={}",
                        blob.len(),
                        blob.iter().map(|b| format!("{b:02x}")).collect::<String>()
                    ));
                    if objp != 0 {
                        let d = rd(objp, 0x200);
                        log(&format!(
                            "OBJ {}",
                            d.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        ));
                    }
                    if inpa != 0 {
                        let d = rd(inpa.wrapping_sub(0x20), 0x60);
                        log(&format!(
                            "STR {}",
                            d.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        ));
                    }
                    let d2 = rd(inpa, 0x40);
                    log(&format!(
                        "STRAT inpa={inpa:#x} n={} {}",
                        d2.len(),
                        d2.iter().map(|b| format!("{b:02x}")).collect::<String>()
                    ));
                    if objp != 0 {
                        let ob = rd(objp, 0x400);
                        // log every printable run >= 4 chars inside the object
                        let mut run = Vec::new();
                        let mut run_at = 0usize;
                        for (i, &b) in ob.iter().enumerate() {
                            if (32..127).contains(&b) {
                                if run.is_empty() {
                                    run_at = i;
                                }
                                run.push(b);
                            } else {
                                if run.len() >= 4 {
                                    log(&format!(
                                        "OBJSTR +{run_at:#x}: {}",
                                        String::from_utf8_lossy(&run)
                                    ));
                                }
                                run.clear();
                            }
                        }
                        if run.len() >= 4 {
                            log(&format!("OBJSTR +{run_at:#x}: {}", String::from_utf8_lossy(&run)));
                        }
                    }
                    let dd = rd(base + 0xad800, 0x800);
                    log(&format!(
                        "DATA {}",
                        dd.iter().map(|b| format!("{b:02x}")).collect::<String>()
                    ));
                    unsafe { dump_vmpdata(&format!("LIVE plen={plen}")) };
                }
            }
            let cmd = std::fs::read_to_string(per_process_cmd_path())
                .unwrap_or_default()
                .trim()
                .to_string();
            if cmd.is_empty() || cmd == last_cmd {
                continue;
            }
            last_cmd = cmd.clone();
            log(&format!("CMD {cmd:?}"));
            if cmd == "state" {
                let fe9 = unsafe { read_u8_g(base, 0xad9e9) };
                let wrong = unsafe { read_u32_g(base, 0xadb80) };
                let obj = unsafe {
                    if is_readable(base + 0xadd80, 8) {
                        *((base + 0xadd80) as *const usize)
                    } else {
                        0
                    }
                };
                log(&format!(
                    "STATE! plen={plen} fE9={fe9:#x} wrong={wrong:#x} obj={obj:#x} copy90={copy:?} res={res:?}"
                ));
            } else if cmd == "clear" {
                for _ in 0..80 {
                    unsafe { post_key_seq(hwnd, 8) };
                    std::thread::sleep(std::time::Duration::from_millis(12));
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
                log(&format!(
                    "CMD clear -> plen={}",
                    unsafe { read_u32_g(base, 0xadca0) }
                ));
            } else if cmd == "enter" {
                unsafe { post_key_seq(hwnd, 13) };
                log("CMD enter sent");
            } else if let Some(text) = cmd.strip_prefix("chars ") {
                for ch in text.bytes() {
                    unsafe { post_char(hwnd, ch as u32) };
                    std::thread::sleep(std::time::Duration::from_millis(45));
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
                log(&format!(
                    "CMD chars {text:?} -> plen={}",
                    unsafe { read_u32_g(base, 0xadca0) }
                ));
            } else if let Some(text) = cmd.strip_prefix("schars ") {
                let arm = if base != 0 && is_writable(base + 0xadb80, 4) {
                    *((base + 0xadb80) as *mut u32) = 1;
                    true
                } else { false };
                for ch in text.bytes() {
                    unsafe { send_char_sync(hwnd, ch as u32) };
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
                std::thread::sleep(std::time::Duration::from_millis(150));
                log(&format!(
                    "CMD schars {text:?} arm={arm} -> plen={} wrong={:#x} fE9={:#x}",
                    unsafe { read_u32_g(base, 0xadca0) },
                    unsafe { read_u32_g(base, 0xadb80) },
                    unsafe { read_u8_g(base, 0xad9e9) }
                ));
            } else if cmd == "senter" {
                unsafe { send_key_seq_sync(hwnd, 13) };
                log("CMD senter sent");
            } else if cmd == "arm" {
                let ok = if base != 0 && is_writable(base + 0xadb80, 4) {
                    *((base + 0xadb80) as *mut u32) = 1;
                    true
                } else { false };
                log(&format!("CMD arm -> {ok} wrong={:#x}", unsafe { read_u32_g(base, 0xadb80) }));
            } else if let Some(k) = cmd.strip_prefix("key ") {
                if let Ok(vk) = k.trim().parse::<u8>() {
                    unsafe { post_key_seq(hwnd, vk) };
                    log(&format!("CMD key vk={vk} sent"));
                }
            } else if let Some(text) = cmd.strip_prefix("type ") {
                for ch in text.bytes() {
                    unsafe { post_key_seq(hwnd, ch) };
                    std::thread::sleep(std::time::Duration::from_millis(45));
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
                log(&format!(
                    "CMD type {text:?} -> plen={}",
                    unsafe { read_u32_g(base, 0xadca0) }
                ));
            } else if cmd.starts_with("callverify ") {
                let cand = cmd[11..].trim().to_string();
                let base = EXE_BASE.load(Ordering::Relaxed);
                if base == 0 {
                    log("callverify: no base");
                } else {
                    let cb: [u8; 16] = {
                        let mut b = [0u8; 16];
                        for (k, ch) in cand.bytes().take(16).enumerate() {
                            b[k] = ch;
                        }
                        b
                    };
                    let plen = cand.len().min(16) as u32;
                    unsafe {
                        let mut b8 = [0u8; 8];
                        let inptr = if uc_read_q(base + 0xadca8, &mut b8) {
                            u64::from_le_bytes(b8)
                        } else {
                            0
                        };
                        let inptr2 = if uc_read_q(base + 0xadcb0, &mut b8) {
                            u64::from_le_bytes(b8)
                        } else {
                            0
                        };
                        log(&format!("callverify: inptr1={inptr:#x} inptr2={inptr2:#x}"));
                        if inptr != 0 && is_readable(inptr as usize, 16) {
                            std::ptr::copy_nonoverlapping(cb.as_ptr(), inptr as *mut u8, 16);
                        }
                        if inptr2 != 0 && is_readable(inptr2 as usize, 16) {
                            std::ptr::copy_nonoverlapping(cb.as_ptr(), inptr2 as *mut u8, 16);
                        }
                        std::ptr::copy_nonoverlapping(cb.as_ptr(), (base + 0xad880) as *mut u8, 16);
                        std::ptr::copy_nonoverlapping(cb.as_ptr(), (base + 0xadb90) as *mut u8, 16);
                        *((base + 0xadca0) as *mut u32) = plen;
                    }
                    log(&format!("callverify: candidate={cand:?} plen={plen} written, calling +0x86dc0"));
                    let ct: unsafe extern "system" fn(
                        *const c_void,
                        usize,
                        usize,
                        *mut c_void,
                        u32,
                        *mut u32,
                    ) -> *mut c_void = std::mem::transmute(GetProcAddress(
                        GetModuleHandleA(b"kernel32.dll\0".as_ptr()),
                        b"CreateThread\0".as_ptr(),
                    ));
                    let h = ct(std::ptr::null(), 0x40000, base + 0x86dc0, std::ptr::null_mut(), 0, std::ptr::null_mut());
                    log(&format!("callverify: thread={h:?}"));
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    unsafe {
                        if is_readable(base + 0xad8a0, 0x100) {
                            let d = std::slice::from_raw_parts((base + 0xad8a0) as *const u8, 0x100);
                            let mut lines = String::new();
                            for off in (0..0x100).step_by(32) {
                                let sl = &d[off..off + 32];
                                let hex: String = sl.iter().map(|b| format!("{b:02x}")).collect();
                                let asc: String = sl.iter().map(|b| if (0x20..0x7f).contains(b) { *b as char } else { '.' }).collect();
                                lines.push_str(&format!("\nRES +{:x}: {} {}", 0xad8a0 + off, hex, asc));
                            }
                            log(&lines);
                        }
                        let mut b8 = [0u8; 8];
                        let h1 = if uc_read_q(base + 0xad9e0, &mut b8) { u64::from_le_bytes(b8) } else { 0 };
                        let h2 = if uc_read_q(base + 0xada38, &mut b8) { u64::from_le_bytes(b8) } else { 0 };
                        log(&format!(
                            "callverify: inputhash={h1:#018x} expectedhash={h2:#018x} plen_now={} wrong={} fE9={}",
                            u32_at(base + 0xadca0),
                            u32_at(base + 0xadb80),
                            u32_at(base + 0xad9e9),
                        ));
                    }
                }
            } else if cmd == "fulldump" {
                // page-granular dump of ALL committed memory incl. TEBs/TLS arrays
                std::thread::spawn(move || unsafe {
                    let dir = self_dir();
                    let dump_path = format!("{dir}/fulldump.bin");
                    let idx_path = format!("{dir}/fulldump.txt");
                    let tls_path = format!("{dir}/fulldump_tls.txt");
                    let qv: unsafe extern "system" fn(usize, *mut u8, usize) -> usize =
                        std::mem::transmute(GetProcAddress(
                            GetModuleHandleA(b"kernel32.dll\0".as_ptr()),
                            b"VirtualQuery\0".as_ptr(),
                        ));
                    use std::io::Write as IoWrite;
                    let mut out = match std::fs::File::create(&dump_path) {
                        Ok(f) => std::io::BufWriter::new(f),
                        Err(e) => {
                            log(&format!("fulldump: create failed: {e}"));
                            return;
                        }
                    };
                    let mut idx = match std::fs::File::create(&idx_path) {
                        Ok(f) => std::io::BufWriter::new(f),
                        Err(_) => return,
                    };
                    let mut addr = 0x10000usize;
                    let mut buf = [0u8; 48];
                    let mut total_bytes = 0u64;
                    let mut page = vec![0u8; 0x1000];
                    let mut cur_base = 0usize;
                    let mut cur_foff = 0u64;
                    let mut cur_len = 0u64;
                    let mut have_run = false;
                    while qv(addr, buf.as_mut_ptr(), 48) == 48 {
                        let mbase = usize::from_le_bytes(buf[0..8].try_into().unwrap());
                        let msize = usize::from_le_bytes(buf[24..32].try_into().unwrap());
                        let state = u32::from_le_bytes(buf[32..36].try_into().unwrap());
                        if state == 0x1000 {
                            let mut pa = mbase;
                            let end = mbase + msize;
                            while pa < end {
                                let read_ok = is_readable(pa, 0x1000);
                                if read_ok {
                                    if !(have_run && cur_base + cur_len as usize == pa) {
                                        if have_run {
                                            let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");
                                        }
                                        cur_base = pa;
                                        cur_foff = total_bytes;
                                        cur_len = 0;
                                        have_run = true;
                                    }
                                    cur_len += 0x1000;
                                    let src = std::slice::from_raw_parts(pa as *const u8, 0x1000);
                                    page.copy_from_slice(src);
                                    let _ = out.write_all(&page);
                                    total_bytes += 0x1000;
                                } else {
                                    if have_run {
                                        let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");
                                        have_run = false;
                                    }
                                    let _ = writeln!(idx, "{pa:#x} 0x1000 -hole");
                                }
                                pa += 0x1000;
                            }
                        }
                        addr = mbase + msize;
                        if addr < mbase {
                            break;
                        }
                    }
                    if have_run {
                        let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");
                    }
                    let _ = out.flush();
                    let _ = idx.flush();
                    log(&format!("fulldump: written {total_bytes:#x} bytes to {dump_path}"));

                    // TLS: enumerate threads, dump TEB->ThreadLocalStoragePointer
                    let mut tls = match std::fs::File::create(&tls_path) {
                        Ok(f) => std::io::BufWriter::new(f),
                        Err(_) => return,
                    };
                    let snapshot = CreateToolhelp32Snapshot(0x2, 0);
                    if snapshot as isize > 0 {
                        let mut te: ThreadEntry32 = std::mem::zeroed();
                        te.dwsize = std::mem::size_of::<ThreadEntry32>() as u32;
                        let mypid = GetCurrentProcessId();
                        let mut n = Thread32First(snapshot as isize, &mut te);
                        while n != 0 {
                            if te.owner_pid == mypid {
                                let ot: unsafe extern "system" fn(u32, u32, u32) -> isize =
                                    std::mem::transmute(GetProcAddress(
                                        GetModuleHandleA(b"kernel32.dll\0".as_ptr()),
                                        b"OpenThread\0".as_ptr(),
                                    ));
                                let h = ot(0x1F03FF, 0, te.tid);
                                if h as usize > 0 {
                                    let nqit: unsafe extern "system" fn(
                                        isize,
                                        u32,
                                        *mut c_void,
                                        u32,
                                        *mut c_void,
                                    ) -> i32 = std::mem::transmute(GetProcAddress(
                                        GetModuleHandleA(b"ntdll.dll\0".as_ptr()),
                                        b"NtQueryInformationThread\0".as_ptr(),
                                    ));
                                    #[repr(C)]
                                    struct TBI {
                                        exit: *mut c_void,
                                        tebbase: *mut c_void,
                                        cli: *mut c_void,
                                        affin: usize,
                                        pri: isize,
                                        basepri: isize,
                                    }
                                    let mut tbi: TBI = std::mem::zeroed();
                                    let st = nqit(h as isize, 0, &mut tbi as *mut TBI as *mut c_void, std::mem::size_of::<TBI>() as u32, std::ptr::null_mut());
                                    if st == 0 {
                                        let teb = tbi.tebbase as usize;
                                        let _ = writeln!(tls, "tid={:#x} teb={teb:#x}", te.tid);
                                        if is_readable(teb, 0x1000) {
                                            let tlsp = u64_at(teb + 0x58);
                                            let _ = writeln!(tls, "  tlsp={tlsp:#x}");
                                            if tlsp != 0 && is_readable(tlsp as usize, 8 * 64) {
                                                for slot in 0..64usize {
                                                    let p = u64_at(tlsp as usize + slot * 8);
                                                    if p != 0 && is_readable(p as usize, 64) {
                                                        let mut s = [0u8; 64];
                                                        std::ptr::copy_nonoverlapping(p as *const u8, s.as_mut_ptr(), 64);
                                                        let hex: String = s.iter().map(|b| format!("{b:02x}")).collect();
                                                        let _ = writeln!(tls, "  slot[{slot}] = {p:#x} : {hex}");
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    let ch: unsafe extern "system" fn(isize) -> i32 =
                                        std::mem::transmute(GetProcAddress(
                                            GetModuleHandleA(b"ntdll.dll\0".as_ptr()),
                                            b"NtClose\0".as_ptr(),
                                        ));
                                    let _ = ch(h as isize);
                                }
                            }
                            n = Thread32Next(snapshot as isize, &mut te);
                        }
                        let ch2: unsafe extern "system" fn(isize) -> i32 =
                            std::mem::transmute(GetProcAddress(
                                GetModuleHandleA(b"ntdll.dll\0".as_ptr()),
                                b"NtClose\0".as_ptr(),
                            ));
                        let _ = ch2(snapshot as isize);
                    }
                    let _ = tls.flush();
                    log("fulldump: tls dump done");
                });
                log("fulldump started (may take ~30s)");
            } else if cmd == "brute" {
                // hex dump the .data region around the auth globals so we can
                // locate the password buffer the verify function reads
                for (off, n) in [(0xad800usize, 0x800usize)] {
                    if is_readable(base + off, n) {
                        let data = std::slice::from_raw_parts((base + off) as *const u8, n);
                        let mut lines = String::new();
                        for chunk_off in (0..n).step_by(32) {
                            let slice = &data[chunk_off..(chunk_off + 32).min(n)];
                            let hex: String = slice.iter().map(|b| format!("{b:02x}")).collect();
                            let ascii: String = slice
                                .iter()
                                .map(|b| if (0x20..0x7f).contains(b) { *b as char } else { '.' })
                                .collect();
                            lines.push_str(&format!(
                                "DUMPINPUT +{:x}: {} {}\n",
                                off + chunk_off,
                                hex,
                                ascii
                            ));
                        }
                        log(&lines);
                    } else {
                        log(&format!("DUMPINPUT +{off:x} unreadable"));
                    }
                }
            } else if cmd == "solve" {
                solve_run(hwnd, base);
            } else if cmd == "trace on" {
                TRACE_ACTIVE.store(true, Ordering::SeqCst);
                log("CMD trace ON");
            } else if cmd == "trace off" {
                TRACE_ACTIVE.store(false, Ordering::SeqCst);
                log("CMD trace OFF");
            } else {
                log(&format!("CMD unknown {cmd:?}"));
            }
            let _ = std::fs::write(per_process_cmd_path(), "");
        }
    });
}

/// Latin-square per-char brute force using the charchk oracle.
/// The crackme accepts only ONE WM_CHAR per batch, so each character is sent
/// individually and confirmed by watching plen (0xADCA0) increment; retries
/// until it does. Each round types an 8-char candidate where position i gets
/// charset[(r+i)%94]; after 94 rounds every position has been tested with
/// every character. The hook at 0x86BEB records (idx, ch, al) per round.
unsafe fn type_one(hwnd: *mut c_void, base: usize, c: u8) {
    for _ in 0..6 {
        let p0 = unsafe { read_u32_g(base, 0xadca0) };
        if p0 == 0xFFFF_FFFF {
            return;
        }
        unsafe { send_char_sync(hwnd, c as u32) };
        std::thread::sleep(std::time::Duration::from_millis(350));
        if unsafe { read_u32_g(base, 0xadca0) } == p0 + 1 {
            return;
        }
    }
}

unsafe fn clear_field(hwnd: *mut c_void, base: usize) {
    for _ in 0..40 {
        let plen = unsafe { read_u32_g(base, 0xadca0) };
        if plen == 0 || plen >= 0x1000 {
            return;
        }
        unsafe { post_char(hwnd, 8) };
        std::thread::sleep(std::time::Duration::from_millis(120));
    }
}

unsafe fn solve_run(hwnd: *mut c_void, base: usize) {
    SOLVE_ACTIVE.store(1, Ordering::SeqCst);
    const CS: &[u8] = b"!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";
    let rounds = CS.len();
    let mut found = [0u8; 8];
    let mut seen = [false; 8];
    log(&format!("[SOLVE] start rounds={rounds} charset_len={}", CS.len()));
    for r in 0..rounds {
        unsafe { clear_field(hwnd, base) };
        // new round token + reset ring
        CHARCHK_ROUND.store((r + 1) as u64, Ordering::SeqCst);
        for slot in CHARCHK_RING.iter() {
            slot.store(0, Ordering::SeqCst);
        }
        // type candidate one confirmed char at a time
        let mut cand = String::new();
        for i in 0..8usize {
            let c = CS[(r + i) % rounds];
            cand.push(c as char);
            unsafe { type_one(hwnd, base, c) };
        }
        let plen = unsafe { read_u32_g(base, 0xadca0) };
        // submit (retry Enter until the oracle sees the char loop run)
        let mut hits = 0usize;
        for attempt in 0..3 {
            unsafe { send_key_seq_sync(hwnd, 13) };
            std::thread::sleep(std::time::Duration::from_millis(1500));
            hits = 0usize;
            for e in CHARCHK_RING.iter() {
                let v = e.load(Ordering::SeqCst);
                if v != 0 && ((v >> 32) & 0x7FFF_FFFF) == (r as u64 + 1) {
                    hits += 1;
                }
            }
            if hits >= 8 {
                break;
            }
            let _ = attempt;
        }
        // read oracle ring
        let mut line = format!("[SOLVE] r={r} cand={cand:?} plen={plen} att={hits}");
        for (slot, e) in CHARCHK_RING.iter().enumerate() {
            let v = e.load(Ordering::SeqCst);
            if v != 0 {
                let round = (v >> 32) as u64;
                let al = ((v >> 24) & 0xFF) as u8;
                let ch = ((v >> 8) & 0xFF) as u8;
                let idx = (v & 0xFF) as usize;
                if round == (r as u64 + 1) && idx < 8 {
                    line += &format!(" [{idx}={ch:#02x} al={al}]");
                    if al != 0 {
                        found[idx] = ch;
                        seen[idx] = true;
                    }
                } else {
                    line += &format!(" (stale s{slot})");
                }
            }
        }
        let res = unsafe { read_cstr_g(base, 0xad8a0, 120) };
        let fe9 = unsafe { read_u8_g(base, 0xad9e9) };
        let wrong = unsafe { read_u32_g(base, 0xadb80) };
        line += &format!(" res={res:?} fE9={fe9:#x} wrong={wrong:#x}");
        log(&line);
        if !res.is_empty() && res != "Wrong password" {
            log(&format!("[SOLVE] *** SUCCESS STATE r={r} res={res:?} fE9={fe9:#x} ***"));
        }
    }
    let pw: String = found.iter().map(|&c| if c != 0 { c as char } else { '?' }).collect();
    log(&format!("[SOLVE] FINAL found={pw:?} seen={seen:?}"));
    // verification round with the assembled password
    unsafe { clear_field(hwnd, base) };
    CHARCHK_ROUND.store(0xDEAD_0000, Ordering::SeqCst);
    for slot in CHARCHK_RING.iter() {
        slot.store(0, Ordering::SeqCst);
    }
    for &c in found.iter() {
        if c != 0 {
            unsafe { type_one(hwnd, base, c) };
        }
    }
    unsafe { send_key_seq_sync(hwnd, 13) };
    std::thread::sleep(std::time::Duration::from_millis(1800));
    let res = unsafe { read_cstr_g(base, 0xad8a0, 120) };
    let copy = unsafe { read_cstr_g(base, 0xadb90, 120) };
    let fe9 = unsafe { read_u8_g(base, 0xad9e9) };
    let wrong = unsafe { read_u32_g(base, 0xadb80) };
    log(&format!("[SOLVE] VERIFY pw={pw:?} res={res:?} copy={copy:?} fE9={fe9:#x} wrong={wrong:#x}"));
}

unsafe fn read_u32_g(base: usize, off: usize) -> u32 {
    if base != 0 && is_readable(base + off, 4) {
        *((base + off) as *const u32)
    } else {
        0xFFFF_FFFF
    }
}

unsafe fn read_cstr_g(base: usize, off: usize, n: usize) -> String {
    if base != 0 {
        safe_cstr((base + off) as *const u8, n)
    } else {
        String::new()
    }
}

unsafe fn dict_driver(hwnd: *mut c_void, base: usize) {
    post_char(hwnd, 13);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    for _ in 0..32 {
        post_char(hwnd, 8);
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    std::thread::sleep(std::time::Duration::from_millis(400));
    log(&format!(
        "DRV after clear pwd_len={}",
        read_u32_g(base, 0xadca0)
    ));
    for (idx, cand) in DICT.iter().enumerate() {
        let len_before = read_u32_g(base, 0xadca0);
        if len_before != 0 && len_before < 0x1000 {
            for _ in 0..len_before {
                post_char(hwnd, 8);
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        for ch in cand.bytes() {
            post_char(hwnd, ch as u32);
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
        let typed_len = read_u32_g(base, 0xadca0);
        post_char(hwnd, 13);
        std::thread::sleep(std::time::Duration::from_millis(1600));
        let msg = read_cstr_g(base, 0xadb90, 120);
        let res = read_cstr_g(base, 0xad8a0, 120);
        let fe9 = if base != 0 && is_readable(base + 0xad9e9, 1) {
            *((base + 0xad9e9) as *const u8)
        } else {
            0xFF
        };
        log(&format!(
            "DRV[{idx}] cand={cand:?} typed_len={typed_len} copy90={msg:?} res={res:?} fE9={fe9:#x}"
        ));
        if (!msg.is_empty() && msg != "Wrong password.\n") || fe9 == 1 {
            log(&format!("DRV FOUND password={cand:?}"));
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    log("DRV dict exhausted");
}

unsafe fn dump_obj_at(base: usize, tag: &str) {
    if base == 0 || !is_readable(base + 0xADD80, 8) {
        return;
    }
    let objp = *((base + 0xADD80) as *const usize);
    if objp == 0 {
        return;
    }
    let vp_fn: unsafe extern "system" fn(*mut c_void, usize, u32, *mut u32) -> i32 =
        if O_VP != 0 {
            std::mem::transmute(O_VP)
        } else {
            VirtualProtect
        };
    let mut old0 = 0u32;
    let obj_r = is_readable(objp, 0x400);
    if !obj_r {
        let _ = vp_fn(objp as *mut c_void, 0x1000, 0x04, &mut old0);
    }
    if is_readable(objp, 0x400) {
        log(&format!(
            "{tag} obj={objp:#x} hex={}",
            safe_hex(objp as *const u8, 0x400, 0x400)
        ));
    }
    let meta = *(objp as *const usize);
    if meta >= 0x10000 {
        let mut oldp = 0u32;
        let was_r = is_readable(meta, 0x1000);
        if !was_r {
            let _ = vp_fn(meta as *mut c_void, 0x1000, 0x04, &mut oldp);
        }
        if is_readable(meta, 0x1000) {
            log(&format!(
                "{tag} META ptr={meta:#x} asc={:?} hex={}",
                safe_ascii(meta as *const u8, 0x400, 0x400),
                safe_hex(meta as *const u8, 0x100, 0x100)
            ));
        }
        if !was_r {
            let mut tmp = 0u32;
            let _ = vp_fn(meta as *mut c_void, 0x1000, oldp, &mut tmp);
        }
    }
    for i in 0..8 {
        if !is_readable(objp + 8 + i * 8, 8) {
            continue;
        }
        let sp = *((objp + 8 + i * 8) as *const usize);
        if sp < 0x10000 {
            continue;
        }
        let mut oldp = 0u32;
        let was_r = is_readable(sp, 0x1000);
        if !was_r {
            let _ = vp_fn(sp as *mut c_void, 0x1000, 0x04, &mut oldp);
        }
        if is_readable(sp, 0x1000) {
            log(&format!(
                "{tag} SHARD{i} ptr={sp:#x} asc={:?} hex={}",
                safe_ascii(sp as *const u8, 0x400, 0x400),
                safe_hex(sp as *const u8, 0x100, 0x100)
            ));
        }
        if !was_r {
            let mut tmp = 0u32;
            let _ = vp_fn(sp as *mut c_void, 0x1000, oldp, &mut tmp);
        }
    }
    if !obj_r {
        let mut tmp = 0u32;
        let _ = vp_fn(objp as *mut c_void, 0x1000, old0, &mut tmp);
    }
}

extern "system" fn hk_virtual_protect(
    addr: *mut c_void,
    size: usize,
    new_prot: u32,
    old_prot: *mut u32,
) -> i32 {
    unsafe {
        start_driver();
        if TRACE_ACTIVE.load(Ordering::Relaxed) {
            start_watchdog();
        }
        let f: extern "system" fn(*mut c_void, usize, u32, *mut u32) -> i32 =
            std::mem::transmute(O_VP);
        let ret = f(addr, size, new_prot, old_prot);

        if TRACE_ACTIVE.load(Ordering::Relaxed) {
        if let Some(_g) = HookGuard::enter() {
            let base = EXE_BASE.load(Ordering::Relaxed);
            let obj_ptr = if base != 0 && is_readable(base + 0xadd80, 8) {
                *((base + 0xadd80) as *const usize)
            } else {
                0
            };
            let a = addr as usize;
            let page = a & !0xfff;
            let targets_obj = obj_ptr != 0
                && page <= (obj_ptr & !0xfff)
                && (obj_ptr & !0xfff) < a.saturating_add(size.max(1));

            let old_val = if !old_prot.is_null() && is_readable(old_prot as usize, 4) {
                *old_prot
            } else {
                0
            };

            if targets_obj {
                if ret != 0 && new_prot == 0x04 {
                    capture_shard_pages(obj_ptr);
                    {
                        static LAST_SCAN: AtomicUsize = AtomicUsize::new(0);
                        static SCAN_DONE: AtomicBool = AtomicBool::new(false);
                        if false && !SCAN_DONE.load(Ordering::Relaxed)
                            && !SCAN_RUNNING.swap(true, Ordering::Relaxed)
                        {
                            let now = GetTickCount() as usize;
                            let last = LAST_SCAN.load(Ordering::Relaxed);
                            if last == 0 || now.wrapping_sub(last) > 15000 {
                                LAST_SCAN.store(now, Ordering::Relaxed);
                                std::thread::spawn(move || {
                                    let hits = unsafe { find_marker(b"ZZMARKZZ98765") };
                                    for h in &hits {
                                        log(&format!(
                                            "INPUTBUF-IDLE hit VA={h:#x} ctx={:?}",
                                            unsafe { safe_cstr(*h as *const u8, 64) }
                                        ));
                                    }
                                    log(&format!("INPUTBUF-IDLE scan hits={}", hits.len()));
                                    for h in hits.iter().take(8) {
                                        let ctx_addr = h.saturating_sub(0x100);
                                        log(&format!(
                                            "INPUTCTX hit={h:#x} hex={}",
                                            unsafe { safe_hex(ctx_addr as *const u8, 0x300, 0x300) }
                                        ));
                                    }
                                    let mut use_hits = hits;
                                    if use_hits.is_empty() {
                                        let xhits =
                                            unsafe { find_marker_xform(b"ZZMARKZZ98765") };
                                        log(&format!(
                                            "INPUTBUF-IDLE xform hits={}",
                                            xhits.len()
                                        ));
                                        use_hits = xhits;
                                    }
                                    if !use_hits.is_empty() {
                                        let mut pick = use_hits[0];
                                        for h in &use_hits {
                                            if is_readable(*h + 13, 1)
                                                && *(((*h + 13) as *const u8)) == 0
                                            {
                                                pick = *h;
                                                break;
                                            }
                                        }
                                        INPUTBUF_ADDR.store(pick, Ordering::Relaxed);
                                        SCAN_DONE.store(true, Ordering::Relaxed);
                                    }
                                    SCAN_RUNNING.store(false, Ordering::Relaxed);
                                });
                            } else {
                                SCAN_RUNNING.store(false, Ordering::Relaxed);
                            }
                        }
                    }
                }
                if TRACE_ACTIVE.load(Ordering::Relaxed) || new_prot == 0x01 {
                    let callers = caller_rvas(1, 6);
                    let is_submit = callers.contains("+0x86e")
                        || callers.contains("+0x872")
                        || callers.contains("+0x56dd");
                    let should_log =
                        is_submit || VP_OBJ_CNT.fetch_add(1, Ordering::Relaxed) < 10;
                    if should_log {
                        let mut extra = if ret != 0 && new_prot == 0x04 {
                            let hex = safe_hex(obj_ptr as *const u8, 0x100, 0x100);
                            let asc = safe_ascii(obj_ptr as *const u8, 0x100, 0x100);
                            format!(" dump0x100={hex} asc=\"{asc}\"")
                        } else {
                            String::new()
                        };
                        if is_submit && base != 0 {
                            let msg = safe_cstr((base + 0xad8a0) as *const u8, 256);
                            let plen = if is_readable(base + 0xadca0, 4) {
                                *((base + 0xadca0) as *const u32)
                            } else {
                                0
                            };
                            let wflag = if is_readable(base + 0xadb80, 4) {
                                *((base + 0xadb80) as *const u32)
                            } else {
                                0
                            };
                            extra.push_str(&format!(
                                " resMsg=\"{msg}\" pwd_len={plen} wrong_flag={wflag:#x}"
                            ));
                        }
                        if base != 0 {
                            extra.push_str(&format_tamper_state(base));
                        }
                        log(&format!(
                            "VirtualProtect[OBJ] addr={a:#x} size={size:#x} new={new_prot:#x} old={old_val:#x} obj={obj_ptr:#x} ret={ret} caller={callers}{extra}"
                        ));
                        // submit-window close marker: 0x077D80 done, obj re-protected by +0x87288
                        if is_submit
                            && callers.contains("+0x87288")
                            && SUBMIT_TRACE.swap(false, Ordering::SeqCst)
                        {
                            log_checksum_state(base, "POST");
                            if base != 0 {
                                let msgp = if is_readable(base + 0xADEB0, 8) {
                                    *((base + 0xADEB0) as *const usize)
                                } else {
                                    0
                                };
                                let msg = if msgp != 0 && is_readable(msgp, 1) {
                                    safe_cstr(msgp as *const u8, 200)
                                } else {
                                    String::from("<null>")
                                };
                                let f_e9 = if is_readable(base + 0xAD9E9, 1) {
                                    *((base + 0xAD9E9) as *const u8)
                                } else {
                                    0xFF
                                };
                                let f_eb = if is_readable(base + 0xAD9EB, 1) {
                                    *((base + 0xAD9EB) as *const u8)
                                } else {
                                    0xFF
                                };
                                let wrong = if is_readable(base + 0xADB80, 4) {
                                    *((base + 0xADB80) as *const u32)
                                } else {
                                    0xFFFF_FFFF
                                };
                                let plen = if is_readable(base + 0xADCA0, 4) {
                                    *((base + 0xADCA0) as *const u32)
                                } else {
                                    0xFFFF_FFFF
                                };
                                let q80 = if is_readable(base + 0xADE80, 8) {
                                    *((base + 0xADE80) as *const usize)
                                } else {
                                    0
                                };
                                let qe8 = if is_readable(base + 0xADDE8, 8) {
                                    *((base + 0xADDE8) as *const usize)
                                } else {
                                    0
                                };
                                let objhex = if obj_ptr != 0 && is_readable(obj_ptr, 0x80) {
                                    safe_hex(obj_ptr as *const u8, 0x80, 0x80)
                                } else {
                                    String::from("<noobj>")
                                };
                                log(&format!(
                                    "AUTHSTATE resMsg={:?} msgPtr={msgp:#x} msg={msg:?} copy90={:?} flagE9={f_e9:#x} flagEB={f_eb:#x} wrong={wrong:#x} plen={plen} q80={q80:#x} qE8={qe8:#x} obj={objhex}",
                                    safe_cstr((base + 0xAD8A0) as *const u8, 200),
                                    safe_cstr((base + 0xADB90) as *const u8, 100)
                                ));
                            }
                            if base != 0 {
                                let mut hits = find_marker(b"ZZMARKZZ98765");
                                for h in &hits {
                                    log(&format!(
                                        "INPUTBUF-CLOSE hit VA={h:#x} hex={}",
                                        safe_hex(
                                            h.saturating_sub(0x40) as *const u8,
                                            0x100,
                                            0x100
                                        )
                                    ));
                                }
                                log(&format!("INPUTBUF-CLOSE search done hits={}", hits.len()));
                                if hits.is_empty() {
                                    let a = INPUTBUF_ADDR.load(Ordering::Relaxed);
                                    if a != 0 {
                                        hits.push(a);
                                        log(&format!("INPUTBUF-CLOSE using idle-found VA={a:#x}"));
                                    }
                                }
                                if let Some(&buf) = hits.first().filter(|_| false) {
                                    let _ = buf;
                                    let objp3 = if is_readable(base + 0xADD80, 8) {
                                        *((base + 0xADD80) as *const usize)
                                    } else {
                                        0
                                    };
                                    if objp3 != 0 {
                                        let handler = base + 0x77D80;
                                        let outv: usize;
                                        core::arch::asm!(
                                            "push rbp",
                                            "mov rbp, rsp",
                                            "and rsp, -16",
                                            "push rbx",
                                            "push rsi",
                                            "push rdi",
                                            "push r12",
                                            "push r13",
                                            "push r14",
                                            "push r15",
                                            "mov r15, 0",
                                            "call {h}",
                                            "pop r15",
                                            "pop r14",
                                            "pop r13",
                                            "pop r12",
                                            "pop rdi",
                                            "pop rsi",
                                            "pop rbx",
                                            "mov rsp, rbp",
                                            "pop rbp",
                                            h = in(reg) handler,
                                            in("rcx") objp3,
                                            in("rdx") base + 0x7F130,
                                            in("r8") base + 0x86640,
                                            lateout("rax") outv,
                                        );
                                        log(&format!(
                                            "ORACLE trial rax={outv:#x} resMsg={:?}",
                                            safe_cstr((base + 0xAD8A0) as *const u8, 64)
                                        ));
                                    }
                                }
                            }
                            if base != 0 {
                                let c90 = safe_cstr((base + 0xADB90) as *const u8, 100);
                                let found = !c90.is_empty() && c90 != "Wrong password.\n";
                                if found {
                                    log(&format!(
                                        "ORACLE FOUND password={c90:?} idx={}",
                                        DICT_IDX.load(Ordering::Relaxed)
                                    ));
                                } else if false && DICT_IDX.load(Ordering::Relaxed) < DICT.len() {
                                    unsafe {
                                        let u32mod = GetModuleHandleA(b"user32.dll\0".as_ptr());
                                        if !u32mod.is_null() {
                                            let p_find =
                                                GetProcAddress(u32mod, b"FindWindowA\0".as_ptr());
                                            let p_post =
                                                GetProcAddress(u32mod, b"PostMessageA\0".as_ptr());
                                            if !p_find.is_null() && !p_post.is_null() {
                                                let f_find: unsafe extern "system" fn(
                                                    *const u8,
                                                    *const u8,
                                                ) -> *mut c_void =
                                                    std::mem::transmute(p_find);
                                                let f_post: unsafe extern "system" fn(
                                                    *mut c_void,
                                                    u32,
                                                    usize,
                                                    isize,
                                                ) -> i32 = std::mem::transmute(p_post);
                                                let hwnd = f_find(
                                                    b"CrackMeGuiClass\0".as_ptr(),
                                                    std::ptr::null(),
                                                );
                                                if !hwnd.is_null() {
                                                    f_post(hwnd, 0x100, 13, 0);
                                                    f_post(hwnd, 0x101, 13, 0);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if base != 0 {
                                dump_obj_at(base, "POSTOBJ");
                            }
                            if STEP_ON.load(Ordering::Relaxed) {
                                step_dump_tail(4_000_000);
                                STEP_ON.store(false, Ordering::SeqCst);
                            }
                            let tls_after = tls_slot0_op(false);
                            resume_bg_thread();
                            log(&format!(
                                "SUBMIT[WINDOW-CLOSE] VQ={} QPC={} GTICK={} GSAT={} GTC={} SLEEP={} {tls_after}{}",
                                VQ_CNT.load(Ordering::Relaxed),
                                QPC_CNT.load(Ordering::Relaxed),
                                GTICK_CNT.load(Ordering::Relaxed),
                                GSAT_CNT.load(Ordering::Relaxed),
                                GTC_CNT.load(Ordering::Relaxed),
                                SLEEP_CNT.load(Ordering::Relaxed),
                                format_tamper_state(base)
                            ));
                        }
                        // DISABLED (rule: no forcing VM/auth state). Canary reset experiment removed.
                        if false
                            && is_submit
                            && callers.contains("+0x86e62")
                            && new_prot == 0x04
                            && base != 0
                        {
                            log_checksum_state(base, "PRE");
                            let tls_pre = tls_slot0_op(false);
                            log(&format!(
                                "Submit[TLS-PRE] mode={:#x} tid={:#x} {tls_pre}",
                                SUBMIT_MODE.load(Ordering::SeqCst),
                                win_tid()
                            ));
                            let mode = SUBMIT_MODE.load(Ordering::SeqCst);
                            let mut tls_str = String::from("tls-untouched");
                            if mode & 1 != 0 {
                                tls_str = tls_slot0_op(true);
                            }
                            if mode & 2 != 0 {
                                suspend_bg_thread();
                            }
                            for i in 0..6 {
                                let p = base + 0xad0bc + i * 4;
                                if is_writable(p, 4) {
                                    *(p as *mut u32) = 0x7b91_e24c;
                                }
                            }
                            let canary_ptr = if is_readable(base + 0xadec0, 8) {
                                *((base + 0xadec0) as *const usize)
                            } else {
                                0
                            };
                            if canary_ptr != 0 && is_writable(canary_ptr, 4) {
                                *(canary_ptr as *mut u32) = 0x7b91_e24c;
                            }
                            if is_writable(base + 0xae590, 8) {
                                *((base + 0xae590) as *mut u64) = 0;
                            }
                            if is_writable(base + 0xada40, 4) {
                                *((base + 0xada40) as *mut u32) = 0;
                            }
                            if is_writable(base + 0xade50, 10) {
                                core::ptr::write_bytes((base + 0xade50) as *mut u8, 0, 10);
                            }
                            SUBMIT_TRACE.store(true, Ordering::SeqCst);
                            VP_OTHER_CNT.store(0, Ordering::Relaxed);
                            VP_OBJ_CNT.store(0, Ordering::Relaxed);
                            VQ_CNT.store(0, Ordering::Relaxed);
                            QPC_CNT.store(0, Ordering::Relaxed);
                            GTICK_CNT.store(0, Ordering::Relaxed);
                            GSAT_CNT.store(0, Ordering::Relaxed);
                            GTC_CNT.store(0, Ordering::Relaxed);
                            SLEEP_CNT.store(0, Ordering::Relaxed);
                            log(&format!(
                                "Submit[CLEANED mode={mode:#x}] reset canaries/mask/score/env [{tls_str}] before 0x077D80"
                            ));
                            // STEP arm disabled: TF detected by VM anti-debug (crash)
                            {
                                let objp2 = if is_readable(base + 0xADD80, 8) {
                                    *((base + 0xADD80) as *const usize)
                                } else {
                                    0
                                };
                                let meta2 = if objp2 != 0 && is_readable(objp2, 8) {
                                    *(objp2 as *const usize)
                                } else {
                                    0
                                };
                                let mut shard_ptrs = [0usize; 8];
                                for i in 0..8 {
                                    if objp2 != 0 && is_readable(objp2 + 8 + i * 8, 8) {
                                        shard_ptrs[i] = *((objp2 + 8 + i * 8) as *const usize);
                                    }
                                }
                                let mut tls_arr2: usize = 0;
                                core::arch::asm!(
                                    "mov {}, gs:[0x58]",
                                    out(reg) tls_arr2,
                                    options(nostack, readonly, preserves_flags)
                                );
                                let tls0_2 = if tls_arr2 != 0 && is_readable(tls_arr2, 8) {
                                    *(tls_arr2 as *const usize)
                                } else {
                                    0
                                };
                                let peb2 = peb_ptr();
                                let teb2 = teb_ptr();
                                let mut out: Vec<u8> = Vec::new();
                                for v in [base, objp2, meta2, tls_arr2, tls0_2, peb2, teb2] {
                                    out.extend_from_slice(&v.to_le_bytes());
                                }
                                for sp in shard_ptrs {
                                    out.extend_from_slice(&sp.to_le_bytes());
                                }
                                out.extend(snap_read(base + 0xAD000, 0x6000));
                                out.extend(snap_read(objp2, 0x10000));
                                out.extend(snap_read(meta2, 0x1000));
                                for sp in shard_ptrs {
                                    out.extend(snap_read(sp, 0x1000));
                                }
                                out.extend(snap_read(tls0_2, 0x1000));
                                out.extend(snap_read(tls_arr2, 0x1000));
                                out.extend(snap_read(peb2, 0x1000));
                                out.extend(snap_read(teb2, 0x1000));
                                let _ = std::fs::write(
                                    r"C:\Users\semae\AppData\Local\Temp\oc\hijack\run41_clean\oracle_snap.bin",
                                    &out,
                                );
                                log(&format!(
                                    "ORACLE SNAP obj={objp2:#x} tls0={tls0_2:#x} len={}",
                                    out.len()
                                ));
                            }
                            {
                                let marker: &[u8] = b"ZZMARKZZ98765";
                                let mut hits: Vec<usize> = Vec::new();
                                let mut mbi: Mbi = std::mem::zeroed();
                                let mut addr = 0x10000usize;
                                while addr < 0x1_0000_0000 && hits.len() < 20 && INPUTBUF_ADDR.load(Ordering::Relaxed) == 0 {
                                    let r = VirtualQuery(
                                        addr as *const c_void,
                                        &mut mbi,
                                        std::mem::size_of::<Mbi>(),
                                    );
                                    if r == 0 {
                                        break;
                                    }
                                    let region_end = mbi.base.saturating_add(mbi.region_size);
                                    let prot_ok = (mbi.protect & 0xFF) != 0
                                        && (mbi.protect & 0xFF) != 0x01
                                        && (mbi.protect & 0x100) == 0;
                                    if mbi.state == 0x1000 && prot_ok && mbi.ty == 0x20000 {
                                        let mut a = mbi.base;
                                        while a < region_end {
                                            if is_readable(a, 0x1000) {
                                                let slice =
                                                    std::slice::from_raw_parts(a as *const u8, 0x1000);
                                                for w in slice.windows(marker.len()) {
                                                    if w == marker {
                                                        hits.push(w.as_ptr() as usize);
                                                    }
                                                }
                                            }
                                            a = a.saturating_add(0x1000);
                                        }
                                    }
                                    if region_end <= addr {
                                        break;
                                    }
                                    addr = region_end;
                                }
                                for h in &hits {
                                    log(&format!(
                                        "INPUTBUF hit VA={h:#x} hex={}",
                                        safe_hex(
                                            h.saturating_sub(0x40) as *const u8,
                                            0x100,
                                            0x100
                                        )
                                    ));
                                }
                                log(&format!("INPUTBUF search done hits={}", hits.len()));
                            }
                            {
                                let buf = INPUTBUF_ADDR.load(Ordering::Relaxed);
                                let idx = DICT_IDX.load(Ordering::Relaxed);
                                if false && buf != 0 && idx < DICT.len() && is_writable(buf, 64) {
                                    let cand = DICT[idx];
                                    let bytes = cand.as_bytes();
                                    let dst = buf as *mut u8;
                                    for i in 0..64 {
                                        *dst.add(i) = 0;
                                    }
                                    for (i, b) in bytes.iter().enumerate().take(63) {
                                        *dst.add(i) = *b;
                                    }
                                    *dst.add(bytes.len().min(63)) = 0;
                                    DICT_IDX.store(idx + 1, Ordering::Relaxed);
                                    log(&format!(
                                        "ORACLE replay cand={cand:?} buf={buf:#x} idx={idx}"
                                    ));
                                }
                            }
                        }
                    }
                }
            } else if TRACE_ACTIVE.load(Ordering::Relaxed) && ret != 0 && (new_prot == 0x04 || new_prot == 0x02) {
                let mut shard_idx: Option<usize> = None;
                for i in 0..8 {
                    let sp = SHARD_PAGES[i].load(Ordering::Relaxed);
                    if sp != 0 && page == sp {
                        shard_idx = Some(i);
                        break;
                    }
                }
                if let Some(si) = shard_idx {
                    let callers = caller_rvas(1, 6);
                    let is_typing = callers.contains("+0x4f26c")
                        || callers.contains("+0x4f239")
                        || callers.contains("+0x86d53")
                        || callers.contains("+0x87225")
                        || callers.contains("+0x8688e")
                        || callers.contains("+0x8682e");
                    if !is_typing {
                        SHARD_UNLOCK_CNT.fetch_add(1, Ordering::Relaxed);
                        let slog = SHARD_LOG_CNT.fetch_add(1, Ordering::Relaxed);
                        if slog < 200 {
                            let hex = safe_hex(page as *const u8, 0x40, 0x40);
                            let asc = safe_ascii(page as *const u8, 0x40, 0x40);
                            log(&format!(
                                "VirtualProtect[SHARD#{si}] addr={a:#x} size={size:#x} new={new_prot:#x} old={old_val:#x} caller={callers} dump64={hex} asc=\"{asc}\""
                            ));
                        }
                    }
                } else if size <= 0x10000 {
                    let c = VP_OTHER_CNT.fetch_add(1, Ordering::Relaxed);
                    if c < 200 {
                        log(&format!(
                            "VirtualProtect addr={a:#x} size={size:#x} new={new_prot:#x} old={old_val:#x} ret={ret} caller={}",
                            caller_rvas(1, 4)
                        ));
                    }
                }
            } else if size <= 0x10000 {
                let c = VP_OTHER_CNT.fetch_add(1, Ordering::Relaxed);
                if c < 100 {
                    log(&format!(
                        "VirtualProtect addr={a:#x} size={size:#x} new={new_prot:#x} old={old_val:#x} ret={ret} caller={}",
                        caller_rvas(1, 4)
                    ));
                }
            }
        }
        if STEP_ON.load(Ordering::Relaxed) {
            std::arch::asm!(
                "pushfq",
                "or qword ptr [rsp], 0x100",
                "popfq",
                options(nostack)
            );
        }
        }
        ret
    }
}

// ---- submit-window helpers (canary/tls/checksum diagnostics) ----

unsafe fn watchdog_check_and_reset(base: usize, where_: &str) {
    if base == 0 || !is_readable(base + 0xae590, 12) {
        return;
    }
    let mask = u64_at(base + 0xae590);
    let score = u32_at(base + 0xada40);
    if mask != 0 || score != 0 {
        log(&format!(
            "WATCHDOG[{where_}] mask={mask:#x} score={score} -> reset caller={}{}",
            caller_rvas(1, 6),
            format_tamper_state(base)
        ));
        if is_writable(base + 0xae590, 8) {
            *((base + 0xae590) as *mut u64) = 0;
        }
        if is_writable(base + 0xada40, 4) {
            *((base + 0xada40) as *mut u32) = 0;
        }
    }
}

unsafe fn log_checksum_state(base: usize, tag: &str) {
    if base == 0 {
        return;
    }
    let a44 = safe_hex((base + 0xada44) as *const u8, 64, 64);
    let d00 = safe_hex((base + 0xadd00) as *const u8, 256, 256);
    let f0 = safe_hex((base + 0xad9f0) as *const u8, 256, 256);
    let rdu64 = |off: usize| -> u64 {
        if is_readable(base + off, 8) {
            u64_at(base + off)
        } else {
            0
        }
    };
    let rdu32 = |off: usize| -> u32 {
        if is_readable(base + off, 4) {
            u32_at(base + off)
        } else {
            0
        }
    };
    log(&format!(
        "CHK[{tag}] 0xada44[64]={a44}\nCHK[{tag}] 0xadd00[256]={d00}\nCHK[{tag}] 0xad9f0[256]={f0}\nCHK[{tag}] u64: e10={:#x} a60={:#x} eb8={:#x} df4={:#x} | u32: e10={:#x} a60={:#x} eb8={:#x} df4={:#x}",
        rdu64(0xade10),
        rdu64(0xada60),
        rdu64(0xadeb8),
        rdu64(0xaddf4),
        rdu32(0xade10),
        rdu32(0xada60),
        rdu32(0xadeb8),
        rdu32(0xaddf4),
    ));
}

unsafe fn tls_slot0_op(clean: bool) -> String {
    let mut tls_arr: usize = 0;
    core::arch::asm!(
        "mov {}, gs:[0x58]",
        out(reg) tls_arr,
        options(nostack, readonly, preserves_flags)
    );
    if tls_arr < 0x10000 || !is_readable(tls_arr, 8) {
        return String::from("<no-tls-arr>");
    }
    let tls0 = *(tls_arr as *const usize);
    if tls0 < 0x10000 || !is_readable(tls0, 0x88) {
        return String::from("<no-tls0>");
    }
    let snap = format!(
        "tls0={tls0:#x} 1c={:#x} 20={:#x} 48={:#x} 50={:#x} 60={:#x} 68={:#x} 70={:#x} 78={:#x}",
        u32_at(tls0 + 0x1c),
        u32_at(tls0 + 0x20),
        u64_at(tls0 + 0x48),
        u64_at(tls0 + 0x50),
        u64_at(tls0 + 0x60),
        u64_at(tls0 + 0x68),
        u64_at(tls0 + 0x70),
        u64_at(tls0 + 0x78)
    );
    if clean {
        if is_writable(tls0 + 0x1c, 4) {
            *((tls0 + 0x1c) as *mut u32) = 0;
        }
        if is_writable(tls0 + 0x20, 4) {
            *((tls0 + 0x20) as *mut u32) = 0xffff_ffff;
        }
        if is_writable(tls0 + 0x48, 8) {
            *((tls0 + 0x48) as *mut u64) = 0xdead_1337_cafe_0001;
        }
        if is_writable(tls0 + 0x50, 8) {
            *((tls0 + 0x50) as *mut u64) = 0xdead_1337_cafe_0001;
        }
        if is_writable(tls0 + 0x60, 0x20) {
            core::ptr::write_bytes((tls0 + 0x60) as *mut u8, 0, 0x20);
        }
        return format!("{snap} -> CLEANED");
    }
    snap
}

/// Suspend the background tamper-scanner thread (start RVA +0x581c0).
unsafe fn suspend_bg_thread() {
    let base = EXE_BASE.load(Ordering::Relaxed);
    if base == 0 || O_NTQIT == 0 {
        return;
    }
    let h_prev = BG_HANDLE.load(Ordering::SeqCst);
    if h_prev != 0 {
        SuspendThread(h_prev as *mut c_void);
        log("BG thread re-suspended");
        return;
    }
    let cur_tid = win_tid();
    let my_pid = GetCurrentProcessId();
    let qit: extern "system" fn(usize, u32, *mut c_void, u32, *mut u32) -> i32 =
        std::mem::transmute(O_NTQIT);
    let snap = CreateToolhelp32Snapshot(0x4, my_pid);
    if snap == isize::MAX || snap == 0 {
        log("BG scan: snapshot failed");
        return;
    }
    let mut e: ThreadEntry32 = std::mem::zeroed();
    e.dwsize = std::mem::size_of::<ThreadEntry32>() as u32;
    let mut found = 0usize;
    let mut scan_log = String::new();
    if Thread32First(snap, &mut e) != 0 {
        loop {
            if e.owner_pid == my_pid && e.tid != cur_tid {
                let h = OpenThread(0x42, 0, e.tid); // SUSPEND_RESUME | QUERY_INFORMATION
                if !h.is_null() {
                    let mut start: usize = 0;
                    let st = qit(
                        h as usize,
                        9, // ThreadQuerySetWin32StartAddress
                        &mut start as *mut usize as *mut c_void,
                        8,
                        std::ptr::null_mut(),
                    );
                    let rva = if st == 0 && start >= base {
                        start.wrapping_sub(base)
                    } else {
                        usize::MAX
                    };
                    if rva == 0x581c0 {
                        SuspendThread(h);
                        BG_HANDLE.store(h as usize, Ordering::SeqCst);
                        found = h as usize;
                        log(&format!(
                            "BG thread SUSPENDED tid={:#x} start=+{rva:#x}",
                            e.tid
                        ));
                        break;
                    }
                    scan_log.push_str(&format!(
                        " tid={:#x}start={}",
                        e.tid,
                        if rva == usize::MAX {
                            format!("bad({st:#x})").to_string()
                        } else {
                            format!("+{rva:#x}")
                        }
                    ));
                    CloseHandle(h);
                }
            }
            if Thread32Next(snap, &mut e) == 0 {
                break;
            }
        }
    }
    CloseHandle(snap as *mut c_void);
    if found == 0 {
        log(&format!("BG thread +0x581c0 NOT found; threads:{scan_log}"));
    }
}

unsafe fn resume_bg_thread() {
    let h = BG_HANDLE.swap(0, Ordering::SeqCst);
    if h != 0 {
        let c = ResumeThread(h as *mut c_void);
        CloseHandle(h as *mut c_void);
        log(&format!("BG thread RESUMED (prev_suspend_count={c})"));
    }
}

// ---- submit-window API tracers (kernelbase trampolines) ----

extern "system" fn hk_bte(
    attr: *mut c_void,
    stack: usize,
    start: usize,
    param: *mut c_void,
    flags: u32,
    tid_out: *mut u32,
) -> isize {
    unsafe {
        let base = EXE_BASE.load(Ordering::Relaxed);
        let sz = EXE_SIZE.load(Ordering::Relaxed);
        let start_rva = if base != 0 && start >= base && start < base + sz {
            Some(start - base)
        } else {
            None
        };
        let new_stack = if stack != 0 && stack < 0x8000000 {
            0x8000000 // 128MB
        } else {
            stack
        };
        if let Some(rva) = start_rva {
            if let Some(_g) = HookGuard::enter() {
                log(&format!(
                    "_beginthreadex start=+{rva:#x} stack={stack:#x}->{new_stack:#x}"
                ));
            }
        }
        let f: extern "system" fn(
            *mut c_void,
            usize,
            usize,
            *mut c_void,
            u32,
            *mut u32,
        ) -> isize = std::mem::transmute(O_BTE);
        f(attr, new_stack, start, param, flags, tid_out)
    }
}

extern "system" fn hk_vq(addr: *const c_void, mbi: *mut Mbi, len: usize) -> usize {
    unsafe {
        let f: extern "system" fn(*const c_void, *mut Mbi, usize) -> usize =
            std::mem::transmute(O_VQ);
        let r = f(addr, mbi, len);
        let base = EXE_BASE.load(Ordering::Relaxed);
        if SUBMIT_TRACE.load(Ordering::Relaxed) && base != 0 {
            if let Some(_g) = HookGuard::enter() {
                watchdog_check_and_reset(base, "vq");
                if r != 0 && !mbi.is_null() {
                    let n = VQ_CNT.fetch_add(1, Ordering::Relaxed);
                    if n < 120 {
                        log(&format!(
                            "VQ#{n} addr={:#x} base={:#x} size={:#x} state={:#x} prot={:#x} ty={:#x} caller={}",
                            addr as usize,
                            (*mbi).base,
                            (*mbi).region_size,
                            (*mbi).state,
                            (*mbi).protect,
                            (*mbi).ty,
                            caller_rvas(1, 6)
                        ));
                    }
                }
            }
        }
        r
    }
}

extern "system" fn hk_gtc(h: *mut c_void, ctx: *mut u8) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut c_void, *mut u8) -> i32 = std::mem::transmute(O_GTC);
        let r = f(h, ctx);
        let base = EXE_BASE.load(Ordering::Relaxed);
        if SUBMIT_TRACE.load(Ordering::Relaxed) && base != 0 {
            if let Some(_g) = HookGuard::enter() {
                watchdog_check_and_reset(base, "gtc");
                let n = GTC_CNT.fetch_add(1, Ordering::Relaxed);
                if n < 40 {
                    let flags = if !ctx.is_null() && is_readable(ctx as usize, 4) {
                        u32_at(ctx as usize)
                    } else {
                        0
                    };
                    log(&format!(
                        "GetThreadContext#{n} h={:#x} ctxflags={flags:#x} ret={r} caller={}",
                        h as usize,
                        caller_rvas(1, 6)
                    ));
                }
            }
        }
        r
    }
}

extern "system" fn hk_sleep(ms: u32) {
    unsafe {
        let base = EXE_BASE.load(Ordering::Relaxed);
        if SUBMIT_TRACE.load(Ordering::Relaxed) {
            if let Some(_g) = HookGuard::enter() {
                let n = SLEEP_CNT.fetch_add(1, Ordering::Relaxed);
                if n < 40 {
                    log(&format!("Sleep#{n} ms={ms} caller={}", caller_rvas(1, 6)));
                }
            }
        }
        let f: extern "system" fn(u32) = std::mem::transmute(O_SLEEP);
        f(ms);
        if SUBMIT_TRACE.load(Ordering::Relaxed) && base != 0 {
            if let Some(_g) = HookGuard::enter() {
                watchdog_check_and_reset(base, "sleep-after");
            }
        }
    }
}

extern "system" fn hk_qpc(out: *mut i64) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut i64) -> i32 = std::mem::transmute(O_QPC);
        let r = f(out);
        if SUBMIT_TRACE.load(Ordering::Relaxed) && IN_HOOK.with(|c| c.get()) == 0 {
            QPC_CNT.fetch_add(1, Ordering::Relaxed);
        }
        r
    }
}

extern "system" fn hk_gtick() -> u64 {
    unsafe {
        let f: extern "system" fn() -> u64 = std::mem::transmute(O_GTICK);
        let r = f();
        if SUBMIT_TRACE.load(Ordering::Relaxed) && IN_HOOK.with(|c| c.get()) == 0 {
            GTICK_CNT.fetch_add(1, Ordering::Relaxed);
        }
        r
    }
}

extern "system" fn hk_gsat(out: *mut i64) {
    unsafe {
        let f: extern "system" fn(*mut i64) = std::mem::transmute(O_GSAT);
        f(out);
        if SUBMIT_TRACE.load(Ordering::Relaxed) && IN_HOOK.with(|c| c.get()) == 0 {
            GSAT_CNT.fetch_add(1, Ordering::Relaxed);
        }
    }
}

static mut O_GSFTA: usize = 0;
static mut O_GSFTW: usize = 0;
static mut O_REGQVW: usize = 0;
static mut O_REGQVA: usize = 0;
static mut O_COCREATE: usize = 0;

// ---- single-step tracer (IOMMU check window) ----
const STEP_RING_N: usize = 4 * 1024 * 1024;
static STEP_ON: AtomicBool = AtomicBool::new(false);
static STEP_IDX: AtomicUsize = AtomicUsize::new(0);
static mut STEP_RING: [u32; STEP_RING_N] = [0; STEP_RING_N];
static mut STEP_DUMPING: bool = false;

const STEP_DUMP_PATH: &str = "C:\\Users\\semae\\AppData\\Local\\Temp\\oc\\hijack\\run41\\steps.bin";

unsafe fn step_dump_tail(want: usize) {
    if STEP_DUMPING {
        return;
    }
    STEP_DUMPING = true;
    let total = STEP_IDX.load(Ordering::Relaxed);
    let n = want.min(total).min(STEP_RING_N);
    let mut out = Vec::with_capacity(n * 4);
    for k in (total - n)..total {
        out.extend_from_slice(&STEP_RING[k % STEP_RING_N].to_le_bytes());
    }
    if let Ok(mut f) = std::fs::File::create(STEP_DUMP_PATH) {
        use std::io::Write;
        let _ = f.write_all(&(total as u64).to_le_bytes());
        let _ = f.write_all(&out);
    }
    STEP_MODE_OFF.store(true, Ordering::SeqCst);
    log(&format!("STEP dump done: {total} steps collected, dumped last {n}"));
}

static STEP_MODE_OFF: AtomicBool = AtomicBool::new(false);

extern "system" fn hk_gsfta(provider: u32, table_id: u32, buf: *mut c_void, len: u32) -> u32 {
    unsafe {
        let f: extern "system" fn(u32, u32, *mut c_void, u32) -> u32 = std::mem::transmute(O_GSFTA);
        let r = f(provider, table_id, buf, len);
        let pid = [
            (table_id & 0xff) as u8,
            ((table_id >> 8) & 0xff) as u8,
            ((table_id >> 16) & 0xff) as u8,
            ((table_id >> 24) & 0xff) as u8,
        ];
        if let Some(_g) = HookGuard::enter() {
            log(&format!(
                "HIT GetSystemFirmwareTableA(prov={:#x}, table={:?}) -> {r}",
                provider, std::str::from_utf8(&pid).unwrap_or("?"),
            ));
        }
        r
    }
}

extern "system" fn hk_gsftw(provider: u32, table_id: u32, buf: *mut c_void, len: u32) -> u32 {
    unsafe {
        let f: extern "system" fn(u32, u32, *mut c_void, u32) -> u32 = std::mem::transmute(O_GSFTW);
        let r = f(provider, table_id, buf, len);
        let pid = [
            (table_id & 0xff) as u8,
            ((table_id >> 8) & 0xff) as u8,
            ((table_id >> 16) & 0xff) as u8,
            ((table_id >> 24) & 0xff) as u8,
        ];
        if let Some(_g) = HookGuard::enter() {
            log(&format!(
                "HIT GetSystemFirmwareTableW(prov={:#x}, table={:?}) -> {r}",
                provider, std::str::from_utf8(&pid).unwrap_or("?"),
            ));
        }
        r
    }
}

extern "system" fn hk_regqva(
    key: usize,
    name: *const u8,
    _opt: u32,
    _flags: u32,
    data: *mut c_void,
    dlen: *mut u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(usize, *const u8, u32, u32, *mut c_void, *mut u32) -> i32 =
            std::mem::transmute(O_REGQVA);
        let r = f(key, name, _opt, _flags, data, dlen);
        let nm = if name.is_null() { "<def>".to_string() } else { safe_cstr(name, 200) };
        if let Some(_g) = HookGuard::enter() {
            log(&format!("HIT RegGetValueA({nm}) -> {r}"));
        }
        r
    }
}

extern "system" fn hk_regqvw(
    key: usize,
    name: *const u16,
    _opt: u32,
    _flags: u32,
    data: *mut c_void,
    dlen: *mut u32,
) -> i32 {
    unsafe {
        let f: extern "system" fn(usize, *const u16, u32, u32, *mut c_void, *mut u32) -> i32 =
            std::mem::transmute(O_REGQVW);
        let r = f(key, name, _opt, _flags, data, dlen);
        let mut w = Vec::new();
        if !name.is_null() {
            let mut i = 0usize;
            while i < 100 {
                let c = std::ptr::read_volatile(name.add(i));
                if c == 0 { break; }
                w.push(c);
                i += 1;
            }
        }
        let nm = if name.is_null() { "<def>".to_string() } else { String::from_utf16_lossy(&w) };
        if let Some(_g) = HookGuard::enter() {
            log(&format!("HIT RegGetValueW({nm}) -> {r}"));
        }
        r
    }
}

extern "system" fn hk_cocreate(
    clsid: *const u16,
    outer: *mut c_void,
    ctx: u32,
    iid: *const u16,
    out: *mut *mut c_void,
) -> i32 {
    unsafe {
        let f: extern "system" fn(*const u16, *mut c_void, u32, *const u16, *mut *mut c_void) -> i32 =
            std::mem::transmute(O_COCREATE);
        let r = f(clsid, outer, ctx, iid, out);
        if let Some(_g) = HookGuard::enter() {
            log(&format!("HIT CoCreateInstance(ctx={ctx:#x}) -> {r}"));
        }
        r
    }
}

extern "system" fn hk_mb(hwnd: *mut c_void, text: *const u8, cap: *const u8, ty: u32) -> i32 {
    unsafe {
        // safety: if the submit window is still open when a MessageBox pops,
        // close it and resume the background thread before anything else.
        let mb_base = EXE_BASE.load(Ordering::Relaxed);
        if SUBMIT_TRACE.swap(false, Ordering::SeqCst) {
            if mb_base != 0 {
                log_checksum_state(mb_base, "MB");
            }
            resume_bg_thread();
            log(&format!(
                "SUBMIT[WINDOW-CLOSE@MB] text=\"{}\" {}",
                safe_cstr(text, 128),
                if mb_base != 0 { format_tamper_state(mb_base) } else { String::new() }
            ));
        }
        let f: extern "system" fn(*mut c_void, *const u8, *const u8, u32) -> i32 =
            std::mem::transmute(O_MB);
        let t = safe_cstr(text, 512);
        let c = safe_cstr(cap, 128);
        if let Some(_g) = HookGuard::enter() {
            log(&format!(
                "MessageBoxA cap=\"{c}\" text=\"{t}\" ty={ty:#x} caller={}",
                caller_rvas(1, 8)
            ));
            if t.starts_with("Code ") || t.contains("Code ") {
                step_dump_tail(300_000);
                TAMPER.store(true, Ordering::SeqCst);
                log("TAMPER check-suppressed (Code msg) -> returning IDOK");
                return 1;
            }
            if t.contains("is currently open") {
                TAMPER.store(true, Ordering::SeqCst);
                log("TAMPER browser-check suppressed -> returning IDOK (exit will be suppressed)");
                return 1;
            }
            if AUTO.load(Ordering::SeqCst) {
                return 1;
            }
        }
        f(hwnd, text, cap, ty)
    }
}

extern "system" fn hk_exit(code: u32) {
    unsafe {
        if let Some(_g) = HookGuard::enter() {
            log(&format!("ExitProcess code={code} caller={}", caller_rvas(1, 6)));
            if TAMPER.load(Ordering::SeqCst) {
                log("ExitProcess suppressed -> terminating caller thread only");
                let tid = win_tid();
                log(&format!("killing thread tid={tid:#x}"));
                // Never return: end this thread so the rest of the process lives on.
                let th = GetCurrentThread();
                let tt: extern "system" fn(*mut c_void, u32) -> i32 =
                    std::mem::transmute(GetProcAddress(
                        GetModuleHandleA(b"KERNEL32.dll\0".as_ptr()),
                        b"TerminateThread\0".as_ptr(),
                    ));
                tt(th as *mut c_void, 0);
                return;
            }
        }
        let f: extern "system" fn(u32) = std::mem::transmute(O_EXIT);
        f(code);
    }
}

extern "system" fn hk_term(h: *mut c_void, code: u32) -> i32 {
    unsafe {
        if let Some(_g) = HookGuard::enter() {
            log(&format!(
                "TerminateProcess h={:#x} code={code} caller={}",
                h as usize,
                caller_rvas(1, 6)
            ));
            if TAMPER.load(Ordering::SeqCst) {
                log("TerminateProcess suppressed due to TAMPER");
                return 1;
            }
        }
        let f: extern "system" fn(*mut c_void, u32) -> i32 = std::mem::transmute(O_TERM);
        f(h, code)
    }
}

unsafe fn add_readable_page(regions: &mut BTreeMap<usize, Vec<u8>>, page_addr: usize) {
    let page = page_addr & !0xfff;
    if page < 0x10000 || regions.contains_key(&page) {
        return;
    }
    if is_readable(page, 0x1000) {
        let slice = std::slice::from_raw_parts(page as *const u8, 0x1000);
        regions.insert(page, slice.to_vec());
    }
}

extern "system" fn veh(ep: *mut ExceptionPointers) -> i32 {
    unsafe {
        if ep.is_null() {
            return 0;
        }
        let rec_ptr = (*ep).record;
        let ctx_ptr = (*ep).context;
        if rec_ptr.is_null() || ctx_ptr.is_null() {
            return 0;
        }
        let rec = &*rec_ptr;
        // single-step tracer
        if rec.code == 0x8000_0004 && !STEP_ON.load(Ordering::Relaxed) {
            let efl = (ctx_ptr as usize + 0x44) as *mut u32;
            *efl &= !0x100;
            return -1;
        }
        if rec.code == 0xc000_001d {
            let c = ctx_ptr as usize;
            let rip = *((c + 0xf8) as *const usize);
            let base = EXE_BASE.load(Ordering::Relaxed);
            if base != 0 && rip == base + 0x654D0 {
                log("VEH: illegal instr at verify anti-debug trap +0x654D0 -> passing to SEH");
                return 0;
            }
        }
        if rec.code == 0x8000_0004 && STEP_ON.load(Ordering::Relaxed) {
            let c = ctx_ptr as usize;
            let rip = *((c + 0xf8) as *const usize);
            let efl = (c + 0x44) as *mut u32;
            // always clear TF first so our own handling doesn't nest
            *efl &= !0x100;
            let base = EXE_BASE.load(Ordering::Relaxed);
            let sz = EXE_SIZE.load(Ordering::Relaxed);
            let in_exe = base != 0 && rip >= base && rip < base + sz;
            let in_self = {
                let sb = SELF_BASE.load(Ordering::Relaxed);
                let ss = SELF_SIZE.load(Ordering::Relaxed);
                sb != 0 && rip >= sb && rip < sb + ss
            };
            if in_exe && !in_self && !STEP_DUMPING {
                let i = STEP_IDX.fetch_add(1, Ordering::Relaxed);
                STEP_RING[i % STEP_RING_N] = (rip - base) as u32;
            }
            // keep tracing everywhere (including our own module) by re-arming TF
            *efl |= 0x100;
            return -1; // EXCEPTION_CONTINUE_EXECUTION
        }
        // stack-overflow forensics: identify recursion loop and faulting region
        if rec.code == 0xc000_00fd {
            if let Some(_g) = HookGuard::enter() {
                let c = ctx_ptr as usize;
                let rsp = *((c + 0x98) as *const usize);
                let rip = *((c + 0xf8) as *const usize);
                let teb = teb_ptr();
                let sb = if is_readable(teb + 0x08, 8) { *((teb + 0x08) as *const usize) } else { 0 };
                let sl = if is_readable(teb + 0x10, 8) { *((teb + 0x10) as *const usize) } else { 0 };
                let base = EXE_BASE.load(Ordering::Relaxed);
                let sz = EXE_SIZE.load(Ordering::Relaxed);
                let mut mbi: Mbi = std::mem::zeroed();
                let vq_ok = raw_virtual_query(rip as *const c_void, &mut mbi, std::mem::size_of::<Mbi>()) != 0;
                let reg = if vq_ok {
                    format!(
                        "ripregion base={:#x} size={:#x} state={:#x} prot={:#x} ty={:#x}",
                        mbi.base, mbi.region_size, mbi.state, mbi.protect, mbi.ty
                    )
                } else {
                    String::from("ripregion <vq-fail>")
                };
                let mut rets = String::new();
                let mut cnt = 0usize;
                let mut a = rsp;
                let scan_end = rsp.saturating_add(0x8000);
                while a < scan_end && (sb == 0 || a < sb) {
                    if (a & 7) == 0 && is_readable(a, 8) {
                        let v = u64_at(a);
                        if v >= base as u64 && v < (base + sz) as u64 {
                            rets.push_str(&format!(" +{:#x}", v.wrapping_sub(base as u64)));
                            cnt += 1;
                            if cnt > 300 {
                                break;
                            }
                        }
                    }
                    a += 8;
                }
                let code_hex = safe_hex(rip as *const u8, 32, 32);
                log(&format!(
                    "STACKOVF tid={:#x} rsp={rsp:#x} stackbase={sb:#x} stacklimit={sl:#x} used={:#x} {reg} faultrip=+{:#x} bytes={code_hex}",
                    win_tid(),
                    if sb > rsp { sb - rsp } else { 0 },
                    if base != 0 && rip >= base { rip - base } else { rip }
                ));
                // resolve module names for faulting rip and the IAT call target
                for (tag, probe) in [("fault", rip), ("iat", rip + 0x2b882 + 6)] {
                    let mut mh: *mut c_void = std::ptr::null_mut();
                    if GetModuleHandleExW(0x4, probe as *const u16, &mut mh) != 0 && !mh.is_null() {
                        let mut name = [0u16; 512];
                        let n = GetModuleFileNameW(mh, name.as_mut_ptr(), 512);
                        log(&format!(
                            "STACKOVF {}-module rip={probe:#x} -> {}",
                            tag,
                            String::from_utf16_lossy(&name[..n as usize])
                        ));
                    } else {
                        log(&format!("STACKOVF {tag}-module rip={probe:#x} -> <unknown>"));
                    }
                }
                log(&format!("STACKOVF rets[{cnt}]={rets}"));
            }
        }
        if rec.code != 0x8000_0001
            && rec.code != 0x8000_0004
            && rec.code != 0x4001_0006
            && rec.code != 0x406d1388
        {
            if let Some(_g) = HookGuard::enter() {
                let rip = *((ctx_ptr as usize + 0xf8) as *const usize);
                let base = EXE_BASE.load(Ordering::Relaxed);
                let rva = if base != 0 && rip >= base { rip - base } else { rip };
                if rec.code == 0xe0cf_1337 {
                    if EXC_ACTIVE.swap(true, Ordering::SeqCst) {
                        // re-entrant fault inside our own VEH work: bail out
                        return 0; // EXCEPTION_CONTINUE_SEARCH
                    }
                }
                let tamper = if rec.code == 0xe0cf_1337 {
                    format_tamper_state(base)
                } else {
                    String::new()
                };
                log(&format!(
                    "EXC code={:#010x} rip={rip:#x} (+{rva:#x}) addr={:#x} nparams={} info0={:#x} info1={:#x} caller={}{}",
                    rec.code,
                    rec.address as usize,
                    rec.num_params,
                    rec.info[0],
                    rec.info[1],
                    caller_rvas(0, 12),
                    tamper
                ));
                if rec.code == 0xe0cf_1337 {
                    let c = ctx_ptr as usize;
                    let g = |o: usize| { *( (c + o) as *const usize) };
                    log(&format!(
                        "REGS rax={:#x} rcx={:#x} rdx={:#x} rbx={:#x} rsp={:#x} rbp={:#x} rsi={:#x} rdi={:#x} r8={:#x} r9={:#x} r10={:#x} r11={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x}",
                        g(0x78), g(0x80), g(0x88), g(0x90), g(0x98), g(0xa0), g(0xb0), g(0xb8),
                        g(0xc0), g(0xc8), g(0xd0), g(0xd8), g(0xe0), g(0xe8), g(0xf0), g(0xf8)
                    ));
                    // scan stack FIRST: only the check-window verify (has +0x5466b)
                    let base = EXE_BASE.load(Ordering::Relaxed);
                    if base != 0 {
                        let rsp0 = g(0x98);
                        let mut found = false;
                        let mut a = rsp0 & !0x7;
                        let end = rsp0.saturating_add(0x30000);
                        while a < end {
                            if is_readable(a, 8) && u64_at(a) == (base + 0x5466b) as u64 {
                                found = true;
                                break;
                            }
                            a += 8;
                        }
                        if found {
                            log("VEH: check-window verify confirmed");
                            if std::env::var("VC_LIVEDUMP").is_ok() {
                                log("VEH: FAST LIVE DUMP enabled");
                                if is_writable(base + 0xae590, 8) {
                                    *((base + 0xae590) as *mut u64) = 0;
                                }
                                if is_writable(base + 0xada40, 4) {
                                    *((base + 0xada40) as *mut u32) = 0;
                                }
                                dump_arena_suspended(&self_dir(), "live", base);
                                if is_writable(base + 0xae590, 8) {
                                    *((base + 0xae590) as *mut u64) = 0;
                                }
                                if is_writable(base + 0xada40, 4) {
                                    *((base + 0xada40) as *mut u32) = 0;
                                }
                                log("VEH: live dump done, threads resumed");
                            }
                        }
                    }
                    EXC_ACTIVE.store(false, Ordering::SeqCst);
                }
                if rec.code == 0xe0cf_1337 {
                    let c = ctx_ptr as usize;
                    let rsp0 = *((c + 0x98) as *const usize);
                    let teb = teb_ptr();
                    let sb = if is_readable(teb + 0x08, 8) {
                        *((teb + 0x08) as *const usize)
                    } else {
                        rsp0.saturating_add(0x40000)
                    };
                    let end = sb.min(rsp0.saturating_add(0x40000));
                    let mut found: Vec<String> = Vec::new();
                    let mut a = rsp0 & !0xfff;
                    while a < end && found.len() < 200 {
                        if is_readable(a, 0x1000) {
                            let slice = std::slice::from_raw_parts(a as *const u8, 0x1000);
                            let mut run: Vec<u8> = Vec::new();
                            for &bb in slice.iter().chain(std::iter::once(&0u8)) {
                                if (0x20..0x7f).contains(&bb) {
                                    run.push(bb);
                                } else {
                                    if run.len() >= 5 {
                                        let s = String::from_utf8_lossy(&run).into_owned();
                                        if !found.contains(&s) {
                                            found.push(s);
                                        }
                                    }
                                    run.clear();
                                }
                            }
                            let mut wrun: Vec<u16> = Vec::new();
                            let mut i = 0usize;
                            while i + 1 < slice.len() {
                                let w = u16::from_le_bytes([slice[i], slice[i + 1]]);
                                if (0x20..0x7f).contains(&w) {
                                    wrun.push(w);
                                } else {
                                    if wrun.len() >= 5 {
                                        let s = String::from_utf16_lossy(&wrun);
                                        if !found.contains(&s) {
                                            found.push(s);
                                        }
                                    }
                                    wrun.clear();
                                }
                                i += 2;
                            }
                        }
                        a = a.saturating_add(0x1000);
                    }
                    for s in &found {
                        log(&format!("STACKSTR rsp={rsp0:#x} {s:?}"));
                    }
                }
                if rec.code == 0xe0cf_1337 {
                    let base2 = EXE_BASE.load(Ordering::Relaxed);
                    let objp = if base2 != 0 && is_readable(base2 + 0xADD80, 8) {
                        *((base2 + 0xADD80) as *const usize)
                    } else {
                        0
                    };
                    if objp != 0 && is_readable(objp, 0x400) {
                        let exc_n = VMP_EXC_CNT.fetch_add(1, Ordering::Relaxed);
                        dump_vmpdata(&format!("EXC{exc_n}"));
                        log(&format!(
                            "OBJDUMP obj={objp:#x} hex={}",
                            safe_hex(objp as *const u8, 0x400, 0x400)
                        ));
                        log(&format!(
                            "OBJDUMP asc={:?}",
                            safe_ascii(objp as *const u8, 0x400, 0x400)
                        ));
                        let vp_fn: unsafe extern "system" fn(
                            *mut c_void,
                            usize,
                            u32,
                            *mut u32,
                        ) -> i32 = if O_VP != 0 {
                            std::mem::transmute(O_VP)
                        } else {
                            VirtualProtect
                        };
                        let meta = *(objp as *const usize);
                        if meta >= 0x10000 {
                            let mut oldp = 0u32;
                            let was_r = is_readable(meta, 0x1000);
                            if !was_r {
                                let _ = vp_fn(meta as *mut c_void, 0x1000, 0x04, &mut oldp);
                            }
                            if is_readable(meta, 0x1000) {
                                log(&format!(
                                    "META ptr={meta:#x} asc={:?} hex={}",
                                    safe_ascii(meta as *const u8, 0x400, 0x400),
                                    safe_hex(meta as *const u8, 0x100, 0x100)
                                ));
                            }
                            if !was_r {
                                let mut tmp = 0u32;
                                let _ = vp_fn(meta as *mut c_void, 0x1000, oldp, &mut tmp);
                            }
                        }
                        for i in 0..8 {
                            if !is_readable(objp + 8 + i * 8, 8) {
                                continue;
                            }
                            let sp = *((objp + 8 + i * 8) as *const usize);
                            if sp < 0x10000 {
                                continue;
                            }
                            let mut oldp = 0u32;
                            let was_r = is_readable(sp, 0x1000);
                            if !was_r {
                                let _ = vp_fn(sp as *mut c_void, 0x1000, 0x04, &mut oldp);
                            }
                            if is_readable(sp, 0x1000) {
                                log(&format!(
                                    "SHARD{i} ptr={sp:#x} asc={:?} hex={}",
                                    safe_ascii(sp as *const u8, 0x400, 0x400),
                                    safe_hex(sp as *const u8, 0x100, 0x100)
                                ));
                            }
                            if !was_r {
                                let mut tmp = 0u32;
                                let _ = vp_fn(sp as *mut c_void, 0x1000, oldp, &mut tmp);
                            }
                        }
                    }
                }
            }
        }
        if rec.code == 0xc000_0005 {
            if let Some(_g) = HookGuard::enter() {
                let rip = *((ctx_ptr as usize + 0xf8) as *const usize);
                let base = EXE_BASE.load(Ordering::Relaxed);
                let rva = if base != 0 && rip >= base { rip - base } else { rip };
                let code_hex = safe_hex(rip as *const u8, 16, 16);
                let c = ctx_ptr as usize;
                let rax = *((c + 0x78) as *const usize);
                let rcx = *((c + 0x80) as *const usize);
                let rdx = *((c + 0x88) as *const usize);
                let rbx = *((c + 0x90) as *const usize);
                let rsp = *((c + 0x98) as *const usize);
                let rbp = *((c + 0xa0) as *const usize);
                let rsi = *((c + 0xa8) as *const usize);
                let rdi = *((c + 0xb0) as *const usize);
                let r8  = *((c + 0xb8) as *const usize);
                let r9  = *((c + 0xc0) as *const usize);
                let r10 = *((c + 0xc8) as *const usize);
                let r11 = *((c + 0xd0) as *const usize);
                log(&format!(
                    "CRASH rip={rip:#x}(+{rva:#x}) bytes={code_hex}\n  rax={rax:#x} rcx={rcx:#x} rdx={rdx:#x} rbx={rbx:#x}\n  rsp={rsp:#x} rbp={rbp:#x} rsi={rsi:#x} rdi={rdi:#x}\n  r8={r8:#x} r9={r9:#x} r10={r10:#x} r11={r11:#x}"
                ));
            }
        }
        if rec.code != 0x8000_0001 {
            return 0;
        }
        let fault = rec.info[1] as usize;
        let obj = SNAP_OBJ.load(Ordering::SeqCst);
        if obj == 0 || (fault & !0xfff) != (obj & !0xfff) || SNAP_DONE.load(Ordering::SeqCst) {
            return 0;
        }

        let vp_fn: unsafe extern "system" fn(*mut c_void, usize, u32, *mut u32) -> i32 =
            if O_VP != 0 {
                std::mem::transmute(O_VP)
            } else {
                VirtualProtect
            };

        let cur_tid = win_tid() as usize;
        if cur_tid != SNAP_TID.load(Ordering::Relaxed) {
            let mut old = 0u32;
            let _ = vp_fn((obj & !0xfff) as *mut c_void, 0x1000, 0x104, &mut old);
            return -1;
        }

        let _guard = match HookGuard::enter() {
            Some(g) => g,
            None => return 0,
        };
        if SNAP_DONE.swap(true, Ordering::SeqCst) {
            return 0;
        }

        let exe_base = EXE_BASE.load(Ordering::Relaxed);
        let exe_size = EXE_SIZE.load(Ordering::Relaxed);
        let teb = teb_ptr();
        let peb = peb_ptr();
        let rsp = *((ctx_ptr as usize + 0x98) as *const usize);
        let rip = *((ctx_ptr as usize + 0xf8) as *const usize);

        let mut regions: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

        // 1. Stack pages: from (rsp & !0xfff) - 0x4000 up to stack_base, capped at 64 pages
        let stack_base = if is_readable(teb + 0x08, 8) {
            *((teb + 0x08) as *const usize)
        } else {
            rsp.saturating_add(0x10000)
        };
        let stack_lo = (rsp & !0xfff).saturating_sub(0x4000);
        let mut sp_page = stack_lo;
        let mut stack_pages = 0usize;
        while sp_page < stack_base && stack_pages < 64 {
            add_readable_page(&mut regions, sp_page);
            sp_page = sp_page.saturating_add(0x1000);
            stack_pages += 1;
        }

        // 2. PE mutable sections: .data (3 pages), L3G1 (1 page), .vmpdata (1 page)
        if exe_base != 0 {
            for off in [0x3f000usize, 0x40000, 0x41000, 0x22db000, 0x4e06000] {
                add_readable_page(&mut regions, exe_base + off);
            }
        }

        // 3. obj page, metadata page *(obj+0), and 8 shard pages *(obj+8+i*8)
        add_readable_page(&mut regions, obj);
        if is_readable(obj, 0x48) {
            let meta = *(obj as *const usize);
            add_readable_page(&mut regions, meta);
            for i in 0..8 {
                let sp = *((obj + 8 + i * 8) as *const usize) & !0xfff;
                if sp >= 0x10000 && !regions.contains_key(&sp) {
                    let mut old = 0u32;
                    if vp_fn(sp as *mut c_void, 0x1000, 0x04, &mut old) != 0 {
                        add_readable_page(&mut regions, sp);
                        let mut tmp = 0u32;
                        let _ = vp_fn(sp as *mut c_void, 0x1000, old, &mut tmp);
                    }
                }
            }
        }

        // 4. TEB (2 pages), PEB (1 page), TLS array & TLS slot 0
        add_readable_page(&mut regions, teb);
        add_readable_page(&mut regions, (teb & !0xfff).saturating_add(0x1000));
        add_readable_page(&mut regions, peb);
        let mut tls_ptr = 0usize;
        if is_readable(teb + 0x58, 8) {
            let tls_arr = *((teb + 0x58) as *const usize);
            add_readable_page(&mut regions, tls_arr);
            if is_readable(tls_arr, 8) {
                tls_ptr = *(tls_arr as *const usize);
                add_readable_page(&mut regions, tls_ptr);
            }
        }

        // 5. Extra referenced private heap pages from GPRs and stack [rsp..rsp+0x2000]
        let mut candidates: Vec<usize> = Vec::with_capacity(16 + 1024);
        for off in (0x78usize..=0xf0).step_by(8) {
            candidates.push(*((ctx_ptr as usize + off) as *const usize));
        }
        let mut scan_addr = rsp;
        let scan_end = rsp.saturating_add(0x2000);
        while scan_addr < scan_end {
            if is_readable(scan_addr, 8) {
                candidates.push(*(scan_addr as *const usize));
            }
            scan_addr += 8;
        }

        let mut extra_cnt = 0usize;
        for v in candidates {
            if extra_cnt >= 64 {
                break;
            }
            if v < 0x10000 || v >= 0x7fff_ffff_ffff {
                continue;
            }
            if exe_base != 0 && v >= exe_base && v < exe_base.saturating_add(exe_size) {
                continue;
            }
            let page = v & !0xfff;
            if regions.contains_key(&page) {
                continue;
            }
            let mut mbi: Mbi = std::mem::zeroed();
            if VirtualQuery(v as *const c_void, &mut mbi, std::mem::size_of::<Mbi>()) != 0
                && mbi.state == 0x1000
                && mbi.ty == 0x20000
                && (mbi.protect & 0x100) == 0
                && (mbi.protect & 0xff) != 0
                && (mbi.protect & 0x01) == 0
            {
                add_readable_page(&mut regions, page);
                extra_cnt += 1;
            }
        }

        let mut out: Vec<u8> = Vec::with_capacity(8 + 7 * 8 + 0x4d0 + 8 + regions.len() * 4112);
        out.extend_from_slice(b"HDSNAP01");
        out.extend_from_slice(&(exe_base as u64).to_le_bytes());
        out.extend_from_slice(&(obj as u64).to_le_bytes());
        out.extend_from_slice(&(fault as u64).to_le_bytes());
        out.extend_from_slice(&(teb as u64).to_le_bytes());
        out.extend_from_slice(&(peb as u64).to_le_bytes());
        out.extend_from_slice(&(tls_ptr as u64).to_le_bytes());
        out.extend_from_slice(&(0x4d0u64).to_le_bytes());
        out.extend_from_slice(std::slice::from_raw_parts(ctx_ptr, 0x4d0));
        out.extend_from_slice(&(regions.len() as u64).to_le_bytes());
        let mut total_bytes = 0usize;
        for (&addr, data) in &regions {
            out.extend_from_slice(&(addr as u64).to_le_bytes());
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(data);
            total_bytes += data.len();
        }

        match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(SNAP_PATH)
        {
            Ok(mut f) => {
                let _ = f.write_all(&out);
                let _ = f.flush();
                log(&format!(
                    "SNAP saved path={SNAP_PATH} rip={rip:#x} fault={fault:#x} (+{:#x}) rsp={rsp:#x} regions={} bytes={total_bytes}",
                    fault.wrapping_sub(obj),
                    regions.len()
                ));
            }
            Err(e) => {
                log(&format!("SNAP write failed: {e}"));
            }
        }

        -1
    }
}

extern "system" fn hk_getch() -> i32 {
    unsafe {
        let ch = if AUTO.load(Ordering::SeqCst) {
            if GUESS_POS < GUESS.len() {
                let c = GUESS[GUESS_POS];
                GUESS_POS += 1;
                c as i32
            } else {
                if let Some(_g) = HookGuard::enter() {
                    log(&format!(
                        "_getch exhausted after CRACKME_PW -> exiting cleanly caller={}",
                        caller_rvas(1, 4)
                    ));
                }
                if O_EXIT != 0 {
                    let f: extern "system" fn(u32) = std::mem::transmute(O_EXIT);
                    f(0);
                }
                ExitProcess(0);
            }
        } else {
            let f: extern "system" fn() -> i32 = std::mem::transmute(O_GETCH);
            f()
        };

        if ch == 0x0d {
            let tid = win_tid() as usize;
            ENTER_TID.store(tid, Ordering::SeqCst);
            TRACE_ACTIVE.store(true, Ordering::SeqCst);
            if let Some(_g) = HookGuard::enter() {
                log(&format!("_getch Enter submitted tid={tid}"));
            }
            // re-dump process memory at the exact moment Enter fires: the
            // verify function jumps into a transient VM buffer that is freed
            // right after the check, so a login-screen-time dump misses it.
            unsafe {
                STUB_DUMP_DONE.store(false, Ordering::SeqCst);
                dump_stub_tables("_enter");
            }
        }
        ch
    }
}

extern "system" fn hk_stricmp(a: *const u8, b: *const u8) -> i32 {
    unsafe {
        let f: extern "system" fn(*const u8, *const u8) -> i32 = std::mem::transmute(O_STRICMP);
        let r = f(a, b);
        if let Some(_g) = HookGuard::enter() {
            let sa = safe_cstr(a, 128);
            let sb = safe_cstr(b, 128);
            if !sb.eq_ignore_ascii_case("csrss.exe") {
                log(&format!(
                    "_stricmp a=\"{sa}\" b=\"{sb}\" ret={r} caller={}",
                    caller_rvas(1, 4)
                ));
            }
        }
        r
    }
}

extern "system" fn hk_strncpy_s(dst: *mut u8, dstsz: usize, src: *const u8, cnt: usize) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut u8, usize, *const u8, usize) -> i32 =
            std::mem::transmute(O_STRNCPY);
        let r = f(dst, dstsz, src, cnt);
        if let Some(_g) = HookGuard::enter() {
            log(&format!(
                "strncpy_s dst={:#x} dstsz={dstsz} cnt={cnt} src=\"{}\" ret={r} caller={}",
                dst as usize,
                safe_cstr(src, 128),
                caller_rvas(1, 4)
            ));
        }
        r
    }
}

extern "system" fn hk_strncat_s(dst: *mut u8, dstsz: usize, src: *const u8, cnt: usize) -> i32 {
    unsafe {
        let f: extern "system" fn(*mut u8, usize, *const u8, usize) -> i32 =
            std::mem::transmute(O_STRNCAT);
        let r = f(dst, dstsz, src, cnt);
        if let Some(_g) = HookGuard::enter() {
            log(&format!(
                "strncat_s dst={:#x} dstsz={dstsz} cnt={cnt} src=\"{}\" ret={r} caller={}",
                dst as usize,
                safe_cstr(src, 128),
                caller_rvas(1, 4)
            ));
        }
        r
    }
}

/// Hide this DLL from the PEB loader lists (module-enumeration based checks).
unsafe fn unlink_self_from_ldr() {
    let peb: usize;
    std::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    if peb == 0 {
        return;
    }
    let ldr = core::ptr::read_volatile((peb + 0x18) as *const usize);
    if ldr == 0 {
        return;
    }
    let self_base = SELF_BASE.load(Ordering::Relaxed);
    if self_base == 0 {
        return;
    }
    // walk InLoadOrderModuleList (Ldr+0x10)
    let head = ldr + 0x10;
    let mut cur = core::ptr::read_volatile(head as *const usize);
    let mut steps = 0;
    while cur != head && cur != 0 && steps < 512 {
        let entry = cur; // entry+0 = InLoadOrderLinks
        let dll_base = core::ptr::read_volatile((entry + 0x30) as *const usize);
        let next = *(cur as *const usize);
        if dll_base == self_base {
            // unlink from all three lists
            let lists = [0usize, 0x10, 0x20];
            for off in lists {
                let node = entry + off;
                let flink = core::ptr::read_volatile(node as *const usize);
                let blink = core::ptr::read_volatile((node + 8) as *const usize);
                if flink == 0 || blink == 0 {
                    continue;
                }
                core::ptr::write_volatile((flink + 8) as *mut usize, blink); // flink->Blink = blink
                core::ptr::write_volatile(blink as *mut usize, flink); // blink->Flink = flink
                // self-point the node
                *(node as *mut usize) = node;
                *((node + 8) as *mut usize) = node;
            }
            // FullDllName at entry+0x48, BaseDllName at entry+0x58:
            // rewrite buffers to the System32 originals
            let sys_full = "C:\\Windows\\System32\\vcruntime140.dll";
            let mut w: Vec<u16> = sys_full.encode_utf16().collect();
            w.push(0);
            let full_us = entry + 0x48;
            let full_len = core::ptr::read_volatile(full_us as *const u16) as usize;
            let full_cap = core::ptr::read_volatile((full_us + 2) as *const u16) as usize;
            let full_ptr = core::ptr::read_volatile((full_us + 8) as *const usize);
            if full_cap >= w.len() && full_ptr != 0 {
                for (i, c) in w.iter().enumerate() {
                    core::ptr::write_volatile((full_ptr + i * 2) as *mut u16, *c);
                }
                core::ptr::write_volatile(full_us as *mut u16, ((w.len() - 1) * 2) as u16);
            }
            let _ = full_len;
            let base_us = entry + 0x58;
            let base_cap = core::ptr::read_volatile((base_us + 2) as *const u16) as usize;
            let base_ptr = core::ptr::read_volatile((base_us + 8) as *const usize);
            let sys_base = "vcruntime140.dll";
            let mut bw: Vec<u16> = sys_base.encode_utf16().collect();
            bw.push(0);
            if base_cap >= bw.len() && base_ptr != 0 {
                for (i, c) in bw.iter().enumerate() {
                    core::ptr::write_volatile((base_ptr + i * 2) as *mut u16, *c);
                }
                core::ptr::write_volatile(base_us as *mut u16, ((bw.len() - 1) * 2) as u16);
            }
            log("PEB Ldr: vcruntime140.dll entry unlinked + paths spoofed");
            break;
        }
        cur = next;
        steps += 1;
    }
}

unsafe fn init_once() {
    if INIT_DONE.load(Ordering::Acquire) {
        return;
    }
    if INIT_ACTIVE.swap(true, Ordering::SeqCst) {
        return;
    }
    IN_HOOK.with(|c| c.set(unsafe { GetTickCount() } as u64));

    let mut self_mbi: Mbi = std::mem::zeroed();
    if VirtualQuery(
        init_once as *const c_void,
        &mut self_mbi,
        std::mem::size_of::<Mbi>(),
    ) != 0
        && self_mbi.alloc_base != 0
    {
        let sb = self_mbi.alloc_base;
        let slf = u32_at(sb + 0x3C) as usize;
        let ssz = u32_at(sb + slf + 24 + 56) as usize;
        SELF_BASE.store(sb, Ordering::Relaxed);
        SELF_SIZE.store(ssz, Ordering::Relaxed);
    }

    unlink_self_from_ldr();

    let orig_mod = GetModuleHandleA(b"VCRUNTIME140_orig.dll\0".as_ptr());
    if !orig_mod.is_null() {
        let p = GetProcAddress(orig_mod, b"memcmp\0".as_ptr());
        if !p.is_null() {
            O_MEMCMP.store(p as usize, Ordering::Relaxed);
        }
    }

    // Optional DLL injection: VC_LOAD_DLL=<path> -> LoadLibraryW at init.
    if let Ok(dll_path) = std::env::var("VC_LOAD_DLL") {
        let mut w: Vec<u16> = dll_path.encode_utf16().collect();
        w.push(0);
        let h = LoadLibraryW(w.as_ptr());
        if let Some(_g) = HookGuard::enter() {
            log(&format!(
                "VC_LOAD_DLL {dll_path} -> {}",
                if h.is_null() { "FAILED" } else { "loaded" }
            ));
        }
    }

    if let Ok(m) = std::env::var("VC_SUBMIT_MODE") {
        if let Ok(v) = m.trim().parse::<usize>() {
            SUBMIT_MODE.store(v, Ordering::SeqCst);
        }
    }

    let module = GetModuleHandleA(std::ptr::null()) as usize;
    if module != 0 {
        EXE_BASE.store(module, Ordering::Relaxed);
        let e_lfanew = u32_at(module + 0x3C) as usize;
        let img_sz = u32_at(module + e_lfanew + 24 + 56) as usize;
        EXE_SIZE.store(img_sz, Ordering::Relaxed);

        AddVectoredExceptionHandler(1, veh as *const () as *mut c_void);

        // IAT hooks DISABLED: Code 67 is an IAT-hook detector (fires exactly when
        // the exe IAT points into a non-system module). Only inline hooks remain.
        log("[IAT hooks disabled (anti Code 67)]");

        crate::dmaspoof::install();
        let mut bc_ok = 0usize;
        for (name, hook, out_ptr) in [
            ("BCryptOpenAlgorithmProvider", hk_bcrypt_open_alg as *const () as u64, std::ptr::addr_of_mut!(O_BCRYPT_OPEN_ALG)),
            ("BCryptSetProperty", hk_bcrypt_set_prop as *const () as u64, std::ptr::addr_of_mut!(O_BCRYPT_SET_PROP)),
            ("BCryptCreateHash", hk_bcrypt_create_hash as *const () as u64, std::ptr::addr_of_mut!(O_BCRYPT_CREATE_HASH)),
            ("BCryptHashData", hk_bcrypt_hash_data as *const () as u64, std::ptr::addr_of_mut!(O_BCRYPT_HASH_DATA)),
            ("BCryptFinishHash", hk_bcrypt_finish_hash as *const () as u64, std::ptr::addr_of_mut!(O_BCRYPT_FINISH_HASH)),
            ("BCryptGenerateSymmetricKey", hk_bcrypt_gen_sym_key as *const () as u64, std::ptr::addr_of_mut!(O_BCRYPT_GEN_KEY)),
            ("BCryptDecrypt", hk_bcrypt_decrypt as *const () as u64, std::ptr::addr_of_mut!(O_BCRYPT_DECRYPT)),
        ] {
            if crate::dmaspoof::install_trampoline_into(b"bcrypt.dll\0", name, hook, out_ptr) {
                bc_ok += 1;
            }
        }
        log(&format!("BCrypt trampoline hooks armed: {bc_ok}/7"));
        let shell_ok = crate::dmaspoof::install_trampoline_into(
            b"shell32.dll\0",
            "ShellExecuteW",
            hk_shell_execute_w as *const () as u64,
            std::ptr::addr_of_mut!(O_SHELL_EXECUTE_W),
        );
        log(&format!("ShellExecuteW trampoline armed: {shell_ok}"));
        let sex_a_ok = crate::dmaspoof::install_trampoline_into(
            b"shell32.dll\0",
            "ShellExecuteExA",
            hk_shell_exec_ex_a as *const () as u64,
            std::ptr::addr_of_mut!(O_SHELL_EXEC_EX_A),
        );
        let sex_w_ok = crate::dmaspoof::install_trampoline_into(
            b"shell32.dll\0",
            "ShellExecuteExW",
            hk_shell_exec_ex_w as *const () as u64,
            std::ptr::addr_of_mut!(O_SHELL_EXEC_EX_W),
        );
        log(&format!("ShellExecuteExA armed: {sex_a_ok}, ShellExecuteExW armed: {sex_w_ok}"));
        let gti_ok = crate::dmaspoof::install_trampoline_into(
            b"advapi32.dll\0",
            "GetTokenInformation",
            hk_get_token_information as *const () as u64,
            std::ptr::addr_of_mut!(O_GET_TOKEN_INFO),
        );
        let pc_ok = crate::dmaspoof::install_trampoline_into(
            b"advapi32.dll\0",
            "PrivilegeCheck",
            hk_privilege_check as *const () as u64,
            std::ptr::addr_of_mut!(O_PRIVILEGE_CHECK),
        );
        let atp_ok = crate::dmaspoof::install_trampoline_into(
            b"advapi32.dll\0",
            "AdjustTokenPrivileges",
            hk_adjust_token_privileges as *const () as u64,
            std::ptr::addr_of_mut!(O_ADJUST_TOKEN_PRIV),
        );
        let ewx_ok = crate::dmaspoof::install_trampoline_into(
            b"user32.dll\0",
            "ExitWindowsEx",
            hk_exit_windows_ex as *const () as u64,
            std::ptr::addr_of_mut!(O_EXIT_WINDOWS_EX),
        );
        let exit_ok = crate::dmaspoof::install_trampoline_into(
            b"kernel32.dll\0",
            "ExitProcess",
            hk_exit as *const () as u64,
            std::ptr::addr_of_mut!(O_EXIT),
        );
        let term_ok = crate::dmaspoof::install_trampoline_into(
            b"kernel32.dll\0",
            "TerminateProcess",
            hk_term as *const () as u64,
            std::ptr::addr_of_mut!(O_TERM),
        );
        log(&format!("Token/Exit hooks armed: gti={gti_ok} pc={pc_ok} atp={atp_ok} ewx={ewx_ok} exit={exit_ok} term={term_ok}"));
        let cw_ok = crate::dmaspoof::install_trampoline_into(
            b"user32.dll\0",
            "CreateWindowExW",
            hk_create_window_ex_w as *const () as u64,
            std::ptr::addr_of_mut!(O_CREATE_WINDOW_EX_W),
        );
        let sw_ok = crate::dmaspoof::install_trampoline_into(
            b"user32.dll\0",
            "ShowWindow",
            hk_show_window as *const () as u64,
            std::ptr::addr_of_mut!(O_SHOW_WINDOW),
        );
        let cp_ok = crate::dmaspoof::install_trampoline_into(
            b"kernel32.dll\0",
            "CreateProcessA",
            hk_create_process_a as *const () as u64,
            std::ptr::addr_of_mut!(O_CREATE_PROCESS_A),
        );
        log(&format!("UI/Process hooks armed: cw={cw_ok} sw={sw_ok} cp={cp_ok}"));
        let vp_ok = crate::dmaspoof::install_trampoline_into(
            b"kernelbase.dll\0",
            "VirtualProtect",
            hk_virtual_protect as *const () as u64,
            std::ptr::addr_of_mut!(O_VP),
        );
        log(&format!("VirtualProtect trampoline armed: {vp_ok}"));
        // submit-window API tracers (diagnostic, SUBMIT_TRACE-gated)
        let mut tracer_ok = 0usize;
        for (name, hook, out_ptr) in [
            ("VirtualQuery", hk_vq as *const () as u64, std::ptr::addr_of_mut!(O_VQ)),
            ("GetThreadContext", hk_gtc as *const () as u64, std::ptr::addr_of_mut!(O_GTC)),
            ("Sleep", hk_sleep as *const () as u64, std::ptr::addr_of_mut!(O_SLEEP)),
            ("QueryPerformanceCounter", hk_qpc as *const () as u64, std::ptr::addr_of_mut!(O_QPC)),
            ("GetTickCount64", hk_gtick as *const () as u64, std::ptr::addr_of_mut!(O_GTICK)),
            ("GetSystemTimeAsFileTime", hk_gsat as *const () as u64, std::ptr::addr_of_mut!(O_GSAT)),
        ] {
            if crate::dmaspoof::install_trampoline_into(b"kernelbase.dll\0", name, hook, out_ptr) {
                tracer_ok += 1;
            }
        }
        log(&format!("Submit-window API tracers armed: {tracer_ok}/6"));
        // snapshot original VirtualQuery for VEH-context use
        if O_VQ != 0 {
            VQ_SNAP.store(O_VQ, Ordering::SeqCst);
        }
        let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if !ntdll.is_null() {
            let p = GetProcAddress(ntdll, b"NtQueryInformationThread\0".as_ptr());
            if !p.is_null() {
                O_NTQIT = p as usize;
            }
        }
        log(&format!("NtQueryInformationThread resolved: {}", O_NTQIT != 0));
        crate::dmaspoof::install_memcmp_inline();

        // ALL exe code patches DISABLED (VM tamper check kills process on any patch)
        let exe_base = EXE_BASE.load(Ordering::Relaxed);
        let _ = hk_verify_ret as u64;
        let _ = hk_charchk as u64;
        let _ = exe_base;
    }

    IN_HOOK.with(|c| c.set(0));
    TRACE_ACTIVE.store(false, Ordering::SeqCst);
    INIT_DONE.store(true, Ordering::Release);
}

#[no_mangle]
unsafe extern "system" fn DllMain(_h: *mut u8, reason: u32, _r: *mut u8) -> i32 {
    const DLL_THREAD_ATTACH: u32 = 2;
    if reason == DLL_THREAD_ATTACH {
        // DR0 approach retired
    }
    1
}

#[used]
#[link_section = ".CRT$XCU"]
static INIT_HOOK: extern "C" fn() = init_ctor;

extern "C" fn init_ctor() {
    unsafe {
        init_once();
    }
}

#[no_mangle]
pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let om = O_MEMCMP.load(Ordering::Relaxed);
    let r = if om != 0 {
        let f: unsafe extern "C" fn(*const u8, *const u8, usize) -> i32 = std::mem::transmute(om);
        f(a, b, n)
    } else {
        let mut i = 0usize;
        let mut res = 0i32;
        while i < n {
            let x = std::ptr::read_volatile(a.add(i));
            let y = std::ptr::read_volatile(b.add(i));
            if x != y {
                res = x as i32 - y as i32;
                break;
            }
            i += 1;
        }
        res
    };

    if TRACE_ACTIVE.load(Ordering::Relaxed) && INIT_DONE.load(Ordering::Relaxed) {
        if let Some(_g) = HookGuard::enter() {
            if let Some(caller_rva) = first_exe_caller_rva() {
                if caller_rva >= 0x4d000 {
                    let count = MEMCMP_POST_CNT.fetch_add(1, Ordering::Relaxed);
                    if count < 500 {
                        let ah = safe_hex(a, n, 64);
                        let bh = safe_hex(b, n, 64);
                        let aa = safe_ascii(a, n, 64);
                        let ba = safe_ascii(b, n, 64);
                        log(&format!(
                            "memcmp[POST] caller=+{caller_rva:#x} n={n} ret={r} a={ah}(\"{aa}\") b={bh}(\"{ba}\")"
                        ));
                    }
                }
            }
        }
    }
    r
}
