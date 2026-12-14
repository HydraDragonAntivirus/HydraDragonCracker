use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Mutex;

static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn log(msg: &str) {
    let _g = LOG_LOCK.lock();
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(r"C:\Users\semae\AppData\Local\Temp\opencode\hook.log")
    {
        let _ = writeln!(f, "{}", msg);
    }
}

fn hex(buf: *const u8, n: usize) -> String {
    let mut s = String::new();
    let n = n.min(128);
    unsafe {
        for i in 0..n {
            s.push_str(&format!("{:02X}", *buf.add(i)));
        }
    }
    s
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(m: *mut c_void, name: *const u8) -> *mut c_void;
    fn LoadLibraryA(name: *const u8) -> *mut c_void;
    fn AddVectoredExceptionHandler(first: u32, handler: usize) -> *mut c_void;
}

#[repr(C)]
struct ExcRecord {
    code: u32,
    flags: u32,
    record: *mut c_void,
    address: *mut c_void,
    num_params: u32,
    _pad: u32,
    info: [u64; 15],
}

#[repr(C)]
struct ExcPointers {
    rec: *mut ExcRecord,
    ctx: *mut u8,
}

unsafe extern "system" fn veh(info: *mut ExcPointers) -> i32 {
    static mut LAST: (u32, usize) = (0, 0);
    let p = &*info;
    let code = (*p.rec).code;
    let addr = (*p.rec).address as usize;
    if LAST.0 == code && LAST.1 == addr {
        return -1;
    }
    LAST = (code, addr);
    let rip = if p.ctx.is_null() {
        0
    } else {
        *(p.ctx.add(0xF8) as *const u64) as usize
    };
    let rsp = if p.ctx.is_null() {
        0
    } else {
        *(p.ctx.add(0x98) as *const u64) as usize
    };
    log(&format!(
        "[veh] code={code:#x} addr={addr:#x} rip={rip:#x} rsp={rsp:#x}"
    ));
    let n = (*p.rec).num_params.min(4) as usize;
    let mut s = String::new();
    for i in 0..n {
        s.push_str(&format!(" p{i}={:#x}", (*p.rec).info[i]));
    }
    log(&format!("[veh] params{s}"));
    -1
}

static mut SLOTS: [(usize, [u8; 12]); 8] = [(0, [0; 12]); 8];

unsafe fn patch(addr: usize, handler: usize) {
    let mut saved = [0u8; 12];
    std::ptr::copy_nonoverlapping(addr as *const u8, saved.as_mut_ptr(), 12);
    for i in 0..8 {
        if SLOTS[i].0 == 0 {
            SLOTS[i] = (addr, saved);
            break;
        }
    }
    write_jmp(addr, handler);
}

unsafe fn write_jmp(addr: usize, handler: usize) {
    let mut code = [0u8; 12];
    code[0] = 0x48;
    code[1] = 0xB8;
    std::ptr::copy_nonoverlapping(&handler.to_le_bytes() as *const u8, code.as_mut_ptr().add(2), 8);
    code[10] = 0xFF;
    code[11] = 0xE0;
    let mut old = 0u32;
    let _ = VirtualProtect(addr as *mut c_void, 12, 0x40, &mut old);
    std::ptr::copy_nonoverlapping(code.as_ptr(), addr as *mut u8, 12);
    let _ = VirtualProtect(addr as *mut c_void, 12, old, &mut old);
}

unsafe fn restore(addr: usize) -> [u8; 12] {
    let mut saved = [0u8; 12];
    for i in 0..8 {
        if SLOTS[i].0 == addr {
            saved = SLOTS[i].1;
            break;
        }
    }
    let mut old = 0u32;
    let _ = VirtualProtect(addr as *mut c_void, 12, 0x40, &mut old);
    std::ptr::copy_nonoverlapping(saved.as_ptr(), addr as *mut u8, 12);
    let _ = VirtualProtect(addr as *mut c_void, 12, old, &mut old);
    saved
}

#[link(name = "kernel32")]
extern "system" {
    fn VirtualProtect(addr: *mut c_void, size: usize, new: u32, old: *mut u32) -> i32;
}

static mut MEMCMP: usize = 0;
static mut STRCMP: usize = 0;
static mut FINISH: usize = 0;
static mut MB_A: usize = 0;
static mut ZWQSI: usize = 0;
static mut ZWQIP: usize = 0;
static mut GSFTW: usize = 0;
static mut GSFTA: usize = 0;

extern "system" fn hook_zwqsi(
    class: u32,
    buf: *mut c_void,
    len: u32,
    retlen: *mut u32,
) -> i32 {
    unsafe {
        let addr = ZWQSI;
        if addr != 0 {
            restore(addr);
            let f: extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32 =
                std::mem::transmute(addr);
            let pre_hex = if class == 0xb6 && !buf.is_null() && len >= 16 {
                hex(buf as *const u8, 16)
            } else {
                String::new()
            };
            let retaddr = if !buf.is_null() {
                let sp: usize;
                std::arch::asm!("mov {}, rsp", out(reg) sp, options(nostack));
                *(sp as *const usize)
            } else { 0 };
            let r = f(class, buf, len, retlen);
            write_jmp(addr, hook_zwqsi as usize);
            if class == 0xb6 {
                // SYSTEM_DMA_GUARD_INFORMATION: spoof DmaGuard* = enabled
                if r == 0 && !buf.is_null() && len >= 8 {
                    let b = buf as *mut u8;
                    *b.add(0) = 1;
                    *b.add(1) = 1;
                    *b.add(2) = 1;
                    *b.add(3) = 1;
                }
                let post_hex = if !buf.is_null() && len >= 56 {
                    hex(buf as *const u8, 56)
                } else {
                    String::new()
                };
                log(&format!(
                    "[fwtable] SPOOFED ret={r:#x} post={post_hex}"
                ));
            } else {
                log(&format!("[zwqsi] class={class:#x} len={len:#x} ret={r:#x}"));
            }
            return r;
        }
    }
    0
}

extern "system" fn hook_zwqip(
    h: usize,
    class: u32,
    buf: *mut c_void,
    len: u32,
    retlen: *mut u32,
) -> i32 {
    unsafe {
        let addr = ZWQIP;
        if addr != 0 {
            restore(addr);
            let f: extern "system" fn(usize, u32, *mut c_void, u32, *mut u32) -> i32 =
                std::mem::transmute(addr);
            let r = f(h, class, buf, len, retlen);
            write_jmp(addr, hook_zwqip as usize);
            log(&format!("[zwqip] class={class:#x} ret={r:#x}"));
            return r;
        }
    }
    0
}

extern "system" fn hook_gsftw(provider: u32, table_id: u32, buf: *mut c_void, len: u32) -> u32 {
    unsafe {
        let addr = GSFTW;
        if addr != 0 {
            restore(addr);
            let f: extern "system" fn(u32, u32, *mut c_void, u32) -> u32 =
                std::mem::transmute(addr);
            let r = f(provider, table_id, buf, len);
            write_jmp(addr, hook_gsftw as usize);
            log(&format!(
                "[gsftw] prov={provider:#x} tbl={:#x} ret={r}",
                table_id
            ));
            return r;
        }
    }
    0
}

extern "system" fn hook_gsfta(provider: u32, table_id: u32, buf: *mut c_void, len: u32) -> u32 {
    unsafe {
        let addr = GSFTA;
        if addr != 0 {
            restore(addr);
            let f: extern "system" fn(u32, u32, *mut c_void, u32) -> u32 =
                std::mem::transmute(addr);
            let r = f(provider, table_id, buf, len);
            write_jmp(addr, hook_gsfta as usize);
            log(&format!(
                "[gsfta] prov={provider:#x} tbl={:#x} ret={r}",
                table_id
            ));
            return r;
        }
    }
    0
}

extern "system" fn hook_memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    unsafe {
        let addr = MEMCMP;
        if addr != 0 {
            restore(addr);
            let f: extern "system" fn(*const u8, *const u8, usize) -> i32 = std::mem::transmute(addr);
            let r = f(a, b, n);
            write_jmp(addr, hook_memcmp as usize);
            if n >= 4 && n <= 128 {
                log(&format!("memcmp n={} a={} b={} ret={}", n, hex(a, n), hex(b, n), r));
            }
            return r;
        }
    }
    0
}

extern "system" fn hook_strcmp(a: *const u8, b: *const u8) -> i32 {
    unsafe {
        let addr = STRCMP;
        if addr != 0 {
            restore(addr);
            let f: extern "system" fn(*const u8, *const u8) -> i32 = std::mem::transmute(addr);
            let r = f(a, b);
            write_jmp(addr, hook_strcmp as usize);
            log(&format!("strcmp a={:?} b={:?} ret={}", cstr(a), cstr(b), r));
            return r;
        }
    }
    0
}

unsafe fn cstr(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut s = Vec::new();
    for i in 0..64 {
        let c = *p.add(i);
        if c == 0 {
            break;
        }
        s.push(c);
    }
    String::from_utf8_lossy(&s).to_string()
}

extern "system" fn hook_finish(h: *mut c_void, out: *mut u8, len: u32, flags: u32) -> i32 {
    unsafe {
        let addr = FINISH;
        if addr != 0 {
            restore(addr);
            let f: extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32 = std::mem::transmute(addr);
            let r = f(h, out, len, flags);
            write_jmp(addr, hook_finish as usize);
            log(&format!("BCryptFinishHash len={} out={} ret={}", len, hex(out, len as usize), r));
            return r;
        }
    }
    0
}

extern "system" fn hook_mb_a(hwnd: *mut c_void, text: *const u8, cap: *const u8, ty: u32) -> i32 {
    unsafe {
        let addr = MB_A;
        if addr != 0 {
            restore(addr);
            let f: extern "system" fn(*mut c_void, *const u8, *const u8, u32) -> i32 = std::mem::transmute(addr);
            let r = f(hwnd, text, cap, ty);
            write_jmp(addr, hook_mb_a as usize);
            log(&format!("MessageBoxA cap={:?} text={:?}", cstr(cap), cstr(text)));
            return r;
        }
    }
    0
}

unsafe fn resolve(dll: &[u8], name: &[u8]) -> usize {
    let mut m = GetModuleHandleA(dll.as_ptr());
    if m.is_null() {
        m = LoadLibraryA(dll.as_ptr());
    }
    if m.is_null() {
        return 0;
    }
    GetProcAddress(m, name.as_ptr()) as usize
}

#[no_mangle]
pub extern "system" fn LntInit() -> i32 {
    1
}

#[no_mangle]
pub extern "system" fn DllMain(_inst: *mut c_void, reason: u32, _r: *mut c_void) -> i32 {
    if reason == 1 {
        log("[hookrs] loaded");
        unsafe {
            AddVectoredExceptionHandler(1, veh as usize);
            MEMCMP = resolve(b"ucrtbase.dll\0", b"memcmp\0");
            STRCMP = resolve(b"ucrtbase.dll\0", b"strcmp\0");
            FINISH = resolve(b"bcrypt.dll\0", b"BCryptFinishHash\0");
            MB_A = resolve(b"user32.dll\0", b"MessageBoxA\0");
            log(&format!("targets memcmp={:#x} strcmp={:#x} finish={:#x} mbA={:#x}", MEMCMP, STRCMP, FINISH, MB_A));
            if MEMCMP != 0 {
                patch(MEMCMP, hook_memcmp as usize);
            }
            if STRCMP != 0 {
                patch(STRCMP, hook_strcmp as usize);
            }
            if FINISH != 0 {
                patch(FINISH, hook_finish as usize);
            }
            if MB_A != 0 {
                patch(MB_A, hook_mb_a as usize);
            }
            ZWQSI = resolve(b"ntdll.dll\0", b"ZwQuerySystemInformation\0");
            if ZWQSI == 0 {
                ZWQSI = resolve(b"ntdll.dll\0", b"NtQuerySystemInformation\0");
            }
            if ZWQSI != 0 {
                patch(ZWQSI, hook_zwqsi as usize);
            }
            ZWQIP = resolve(b"ntdll.dll\0", b"ZwQueryInformationProcess\0");
            if ZWQIP == 0 {
                ZWQIP = resolve(b"ntdll.dll\0", b"NtQueryInformationProcess\0");
            }
            if ZWQIP != 0 {
                patch(ZWQIP, hook_zwqip as usize);
            }
            GSFTW = resolve(b"kernel32.dll\0", b"GetSystemFirmwareTableW\0");
            if GSFTW != 0 {
                patch(GSFTW, hook_gsftw as usize);
            }
            GSFTA = resolve(b"kernel32.dll\0", b"GetSystemFirmwareTableA\0");
            if GSFTA != 0 {
                patch(GSFTA, hook_gsfta as usize);
            }
            log(&format!(
                "targets zwqsi={:#x} zwqip={:#x} gsftw={:#x} gsfta={:#x}",
                ZWQSI, ZWQIP, GSFTW, GSFTA
            ));
        }
    }
    1
}
