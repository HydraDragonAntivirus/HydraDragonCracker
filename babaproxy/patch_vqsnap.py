NL = chr(10)
data = open('src/lib.rs','rb').read().decode('utf-8', errors='replace')

# Snapshot ORIGINAL VirtualQuery addresses at init (before any trampoline hook),
# store in static; dump uses that snapshot.
old = 'static mut O_VQ: usize = 0;'
new = ('static mut O_VQ: usize = 0;' + NL +
       'static VQ_SNAP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);' + NL +
       'static INIT_HOOKS_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);')
assert old in data
data = data.replace(old, new, 1)

# In hk setup, after install trampoline for VirtualQuery, snapshot original into VQ_SNAP.
# We can read the original from O_VQ right after install_trampoline_into (it stores orig).
old = '''            ("VirtualQuery", hk_vq as *const () as u64, std::ptr::addr_of_mut!(O_VQ)),
            ("GetThreadContext", hk_gtc as *const () as u64, std::ptr::addr_of_mut!(O_GTC)),
            ("Sleep", hk_sleep as *const () as u64, std::ptr::addr_of_mut!(O_SLEEP)),
            ("QueryPerformanceCounter", hk_qpc as *const () as u64, std::ptr::addr_of_mut!(O_QPC)),
            ("GetTickCount64", hk_gtick as *const () as u64, std::ptr::addr_of_mut!(O_GTICK)),
            ("GetSystemTimeAsFileTime", hk_gsat as *const () as u64, std::ptr::addr_of_mut!(O_GSAT)),
        ] {
            if crate::dmaspoof::install_trampoline_into(b"kernelbase.dll\\0", name, hook, out_ptr) {
                tracer_ok += 1;
            }
        }
        log(&format!("Submit-window API tracers armed: {tracer_ok}/6"));'''
new = '''            ("VirtualQuery", hk_vq as *const () as u64, std::ptr::addr_of_mut!(O_VQ)),
            ("GetThreadContext", hk_gtc as *const () as u64, std::ptr::addr_of_mut!(O_GTC)),
            ("Sleep", hk_sleep as *const () as u64, std::ptr::addr_of_mut!(O_SLEEP)),
            ("QueryPerformanceCounter", hk_qpc as *const () as u64, std::ptr::addr_of_mut!(O_QPC)),
            ("GetTickCount64", hk_gtick as *const () as u64, std::ptr::addr_of_mut!(O_GTICK)),
            ("GetSystemTimeAsFileTime", hk_gsat as *const () as u64, std::ptr::addr_of_mut!(O_GSAT)),
        ] {
            if crate::dmaspoof::install_trampoline_into(b"kernelbase.dll\\0", name, hook, out_ptr) {
                tracer_ok += 1;
            }
        }
        log(&format!("Submit-window API tracers armed: {tracer_ok}/6"));
        // snapshot original VirtualQuery for VEH-context use (bypasses hk_vq hook)
        let k32q = GetModuleHandleA(b"kernel32.dll\\0".as_ptr());
        if !k32q.is_null() {
            let pq = GetProcAddress(k32q, b"VirtualQueryEx\\0".as_ptr());
            if !pq.is_null() {
                // kernelbase VirtualQueryEx is hooked too but VirtualQueryEx itself is exported
                // by kernel32 as a forward -> same target. Use trampoline orig instead:
                let orig = O_VQ;
                if orig != 0 {
                    VQ_SNAP.store(orig, Ordering::SeqCst);
                }
            }
        }
        INIT_HOOKS_DONE.store(true, Ordering::SeqCst);'''
assert old in data, 'tracer arm block missing'
data = data.replace(old, new, 1)

# In dump_arena_suspended: prefer VQ_SNAP, fall back to raw ntdll NtQueryVirtualMemory via
# direct syscalls not possible; use snapshot else raw kernelbase address before hooks.
old = '''    let qv: unsafe extern "system" fn(usize, *mut u8, usize) -> usize =
        std::mem::transmute(GetProcAddress(
            GetModuleHandleA(b"kernel32.dll\\0".as_ptr()),
            b"VirtualQuery\\0".as_ptr(),
        ));'''
new = '''    // Use the ORIGINAL VirtualQuery captured before hook install; the hooked
    // trampoline (hk_vq) logs and faults when called from our exception context.
    let snap = VQ_SNAP.load(Ordering::SeqCst);
    let qv: unsafe extern "system" fn(usize, *mut u8, usize) -> usize =
        if snap != 0 {
            std::mem::transmute(snap)
        } else {
            std::mem::transmute(GetProcAddress(
                GetModuleHandleA(b"kernel32.dll\\0".as_ptr()),
                b"VirtualQuery\\0".as_ptr(),
            ))
        };'''
assert old in data, 'dump qv anchor missing'
data = data.replace(old, new, 1)

open('src/lib.rs','wb').write(data.encode('utf-8'))
print('ok')
