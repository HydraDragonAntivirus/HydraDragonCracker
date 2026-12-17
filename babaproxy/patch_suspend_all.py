NL = chr(10)
data = open('src/lib.rs','rb').read().decode('utf-8', errors='replace')

# 1) static re-entrancy guard next to EXE_BASE
old = 'static EXE_BASE: AtomicUsize = AtomicUsize::new(0);'
new = ('static EXE_BASE: AtomicUsize = AtomicUsize::new(0);' + NL +
       'static EXC_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);')
if 'EXC_ACTIVE' not in data:
    assert old in data
    data = data.replace(old, new, 1)

# 2) re-entrancy check at entry of 0xe0cf1337 handling (before tamper format)
old = '''                let tamper = if rec.code == 0xe0cf_1337 {
                    format_tamper_state(base)'''
new = '''                if rec.code == 0xe0cf_1337 {
                    if EXC_ACTIVE.swap(true, Ordering::SeqCst) {
                        // re-entrant fault inside our own VEH work: bail out
                        return EXCEPTION_CONTINUE_SEARCH;
                    }
                }
                let tamper = if rec.code == 0xe0cf_1337 {
                    format_tamper_state(base)'''
if 'EXC_ACTIVE.swap' not in data:
    assert old in data
    data = data.replace(old, new, 1)

# 3) replace found-block body: suspend ALL, dump_arena_suspended, resume
old = '''                            log("VEH: check-window verify confirmed -> suspend bg, live dump");
                            suspend_bg_thread();
                            if is_writable(base + 0xae590, 8) {
                                *((base + 0xae590) as *mut u64) = 0;
                            }
                            if is_writable(base + 0xada40, 4) {
                                *((base + 0xada40) as *mut u32) = 0;
                            }
                            dump_filtered_to(&self_dir(), "live", base);
                            if is_writable(base + 0xae590, 8) {
                                *((base + 0xae590) as *mut u64) = 0;
                            }
                            if is_writable(base + 0xada40, 4) {
                                *((base + 0xada40) as *mut u32) = 0;
                            }
                            log("VEH: live dump done, bg left suspended");
                            if is_writable(base + 0xae590, 8) {
                                *((base + 0xae590) as *mut u64) = 0;
                            }
                            if is_writable(base + 0xada40, 4) {
                                *((base + 0xada40) as *mut u32) = 0;
                            }
                            log("VEH: live dump done, tamper reset");
                        }'''
new = '''                            log("VEH: check-window verify confirmed -> SUSPEND ALL, live dump");
                            if is_writable(base + 0xae590, 8) {
                                *((base + 0xae590) as *mut u64) = 0;
                            }
                            if is_writable(base + 0xada40, 4) {
                                *((base + 0xada40) as *mut u32) = 0;
                            }
                            let my_tid = win_tid();
                            let my_pid = GetCurrentProcessId();
                            let snap = CreateToolhelp32Snapshot(0x4, my_pid);
                            let mut handles = [0usize; 64];
                            let mut nh = 0usize;
                            if snap != isize::MAX && snap != 0 {
                                let mut e: ThreadEntry32 = std::mem::zeroed();
                                e.dwsize = std::mem::size_of::<ThreadEntry32>() as u32;
                                let mut ok = Thread32First(snap, &mut e) != 0;
                                while ok {
                                    if e.owner_pid == my_pid && e.tid != my_tid && nh < 64 {
                                        let h = OpenThread(0x0002, 0, e.tid);
                                        if !h.is_null() {
                                            SuspendThread(h);
                                            handles[nh] = h as usize;
                                            nh += 1;
                                        }
                                    }
                                    ok = Thread32Next(snap, &mut e) != 0;
                                }
                            }
                            log("VEH: all other threads suspended");
                            dump_arena_suspended(&self_dir(), "live", base);
                            let mut i = 0usize;
                            while i < nh {
                                ResumeThread(handles[i] as *mut c_void);
                                i += 1;
                            }
                            if is_writable(base + 0xae590, 8) {
                                *((base + 0xae590) as *mut u64) = 0;
                            }
                            if is_writable(base + 0xada40, 4) {
                                *((base + 0xada40) as *mut u32) = 0;
                            }
                            log("VEH: live dump done, threads resumed");
                        }'''
assert old in data, 'found-block anchor missing'
data = data.replace(old, new, 1)

# 4) EXC_ACTIVE reset: insert before the second 0xe0cf1337 block (teb one)
old = '''                            log("VEH: live dump done, threads resumed");
                        }
                    }
                }
                if rec.code == 0xe0cf_1337 {
                    let c = ctx_ptr as usize;
                    let rsp0 = *((c + 0x98) as *const usize);'''
new = '''                            log("VEH: live dump done, threads resumed");
                        }
                    }
                    EXC_ACTIVE.store(false, Ordering::SeqCst);
                }
                if rec.code == 0xe0cf_1337 {
                    let c = ctx_ptr as usize;
                    let rsp0 = *((c + 0x98) as *const usize);'''
assert old in data, 'reset anchor missing'
data = data.replace(old, new, 1)

# 5) add dump_arena_suspended before fn self_dir
if 'dump_arena_suspended' not in data:
    Q = chr(92)
    fn_code = (
    'unsafe fn dump_arena_suspended(dir: &str, tag: &str, base: usize) {' + NL +
    '    let dump_path = format!("{dir}/fulldump_{tag}.bin");' + NL +
    '    let idx_path = format!("{dir}/fulldump_{tag}.txt");' + NL +
    '    let qv: unsafe extern "system" fn(usize, *mut u8, usize) -> usize =' + NL +
    '        std::mem::transmute(GetProcAddress(' + NL +
    '            GetModuleHandleA(b"kernel32.dll' + Q + Q + '0".as_ptr()),' + NL +
    '            b"VirtualQuery' + Q + Q + '0".as_ptr(),' + NL +
    '        ));' + NL +
    '    use std::io::Write as IoWrite;' + NL +
    '    let mut out = match std::fs::File::create(&dump_path) {' + NL +
    '        Ok(f) => std::io::BufWriter::with_capacity(1 << 20, f),' + NL +
    '        Err(_) => return,' + NL +
    '    };' + NL +
    '    let mut addr = 0x10000usize;' + NL +
    '    let mut buf = [0u8; 48];' + NL +
    '    let mut total_bytes = 0u64;' + NL +
    '    let mut page = vec![0u8; 0x1000];' + NL +
    '    let mut regions: [(u64; 3); 512] = [[0; 3]; 512];' + NL +
    '    let mut nreg = 0usize;' + NL +
    '    let mut cur_base = 0usize;' + NL +
    '    let mut cur_foff = 0u64;' + NL +
    '    let mut cur_len = 0u64;' + NL +
    '    let mut have_run = false;' + NL +
    '    let want = |va: usize| -> bool {' + NL +
    '        (va >= 0x7000_0000_0000 && va < 0x8000_0000_0000)' + NL +
    '            || (0x1000_0000..=0x1400_0000).contains(&va)' + NL +
    '            || (0x10_0000..=0x40_0000).contains(&va)' + NL +
    '            || ((va >= base + 0xac0000) && (va < base + 0xb00000))' + NL +
    '    };' + NL +
    '    while qv(addr, buf.as_mut_ptr(), 48) == 48 {' + NL +
    '        let mbase = usize::from_le_bytes(buf[0..8].try_into().unwrap());' + NL +
    '        let msize = usize::from_le_bytes(buf[24..32].try_into().unwrap());' + NL +
    '        let state = u32::from_le_bytes(buf[32..36].try_into().unwrap());' + NL +
    '        if state == 0x1000 && want(mbase) {' + NL +
    '            let mut pa = mbase;' + NL +
    '            let end = mbase + msize;' + NL +
    '            while pa < end {' + NL +
    '                let read_ok = is_readable(pa, 0x1000);' + NL +
    '                if read_ok {' + NL +
    '                    if !(have_run && cur_base + cur_len as usize == pa) {' + NL +
    '                        if have_run && nreg < 512 {' + NL +
    '                            regions[nreg] = [cur_base as u64, cur_len, cur_foff];' + NL +
    '                            nreg += 1;' + NL +
    '                        }' + NL +
    '                        cur_base = pa;' + NL +
    '                        cur_foff = total_bytes;' + NL +
    '                        cur_len = 0;' + NL +
    '                        have_run = true;' + NL +
    '                    }' + NL +
    '                    cur_len += 0x1000;' + NL +
    '                    let src = std::slice::from_raw_parts(pa as *const u8, 0x1000);' + NL +
    '                    page.copy_from_slice(src);' + NL +
    '                    let _ = out.write_all(&page);' + NL +
    '                    total_bytes += 0x1000;' + NL +
    '                } else {' + NL +
    '                    if have_run && nreg < 512 {' + NL +
    '                        regions[nreg] = [cur_base as u64, cur_len, cur_foff];' + NL +
    '                        nreg += 1;' + NL +
    '                        have_run = false;' + NL +
    '                    }' + NL +
    '                    if nreg < 512 {' + NL +
    '                        regions[nreg] = [pa as u64, 0x1000, u64::MAX];' + NL +
    '                        nreg += 1;' + NL +
    '                    }' + NL +
    '                }' + NL +
    '                pa += 0x1000;' + NL +
    '            }' + NL +
    '        }' + NL +
    '        addr = mbase + msize;' + NL +
    '        if addr < mbase {' + NL +
    '            break;' + NL +
    '        }' + NL +
    '    }' + NL +
    '    let _ = out.flush();' + NL +
    '    if have_run && nreg < 512 {' + NL +
    '        regions[nreg] = [cur_base as u64, cur_len, cur_foff];' + NL +
    '        nreg += 1;' + NL +
    '    }' + NL +
    '    let mut idx = match std::fs::File::create(&idx_path) {' + NL +
    '        Ok(f) => f,' + NL +
    '        Err(_) => return,' + NL +
    '    };' + NL +
    '    let mut r = 0usize;' + NL +
    '    while r < nreg {' + NL +
    '        let (b, l, f) = (regions[r][0], regions[r][1], regions[r][2]);' + NL +
    '        if f == u64::MAX {' + NL +
    '            let _ = writeln!(idx, "{b:#x} {l:#x} -hole");' + NL +
    '        } else {' + NL +
    '            let _ = writeln!(idx, "{b:#x} {l:#x} {f:#x}");' + NL +
    '        }' + NL +
    '        r += 1;' + NL +
    '    }' + NL +
    '    log(&format!("fulldump[{tag}]: suspended dump {total_bytes:#x} bytes, {nreg} regions"));' + NL +
    '}' + NL + NL
    )
    i = data.find('fn self_dir()')
    assert i != -1
    data = data[:i] + fn_code + data[i:]

open('src/lib.rs','wb').write(data.encode('utf-8'))
print('ok')
