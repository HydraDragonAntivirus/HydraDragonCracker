import io

data = open('src/lib.rs', 'rb').read().decode('utf-8', errors='replace')

anchor = '            } else if cmd == "dumpinput" {'

cmd_code = '''            } else if cmd == "fulldump" {
                // page-granular dump of ALL committed memory incl. TEBs/TLS arrays
                std::thread::spawn(move || unsafe {
                    let dir = self_dir();
                    let dump_path = format!("{dir}/fulldump.bin");
                    let idx_path = format!("{dir}/fulldump.txt");
                    let tls_path = format!("{dir}/fulldump_tls.txt");
                    let qv: unsafe extern "system" fn(usize, *mut u8, usize) -> usize =
                        std::mem::transmute(GetProcAddress(
                            GetModuleHandleA(b"kernel32.dll\\0".as_ptr()),
                            b"VirtualQuery\\0".as_ptr(),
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
                        #[repr(C)]
                        struct ThreadEntry {
                            dwsize: u32,
                            cntusage: u32,
                            thridownerpid: u32,
                            tpbasepri: i32,
                            tppri: i32,
                            teb: u32,
                            thrid: u32,
                        }
                        let mut te: ThreadEntry = std::mem::zeroed();
                        te.dwsize = std::mem::size_of::<ThreadEntry>() as u32;
                        let mypid = win_pid();
                        let mut n = Thread32First(snapshot, &mut te as *mut ThreadEntry as *mut c_void);
                        while n != 0 {
                            if te.thridownerpid == mypid {
                                let ot: unsafe extern "system" fn(u32, u32, u32) -> isize =
                                    std::mem::transmute(GetProcAddress(
                                        GetModuleHandleA(b"kernel32.dll\\0".as_ptr()),
                                        b"OpenThread\\0".as_ptr(),
                                    ));
                                let h = ot(0x1F03FF, 0, te.thrid);
                                if h as usize > 0 {
                                    let nqit: unsafe extern "system" fn(
                                        isize,
                                        u32,
                                        *mut c_void,
                                        u32,
                                        *mut c_void,
                                    ) -> i32 = std::mem::transmute(GetProcAddress(
                                        GetModuleHandleA(b"ntdll.dll\\0".as_ptr()),
                                        b"NtQueryInformationThread\\0".as_ptr(),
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
                                        let _ = writeln!(tls, "tid={:#x} teb={teb:#x}", te.thrid);
                                        if is_readable(teb, 0x1000) {
                                            let tlsp = u64_at(teb + 0x58);
                                            let _ = writeln!(tls, "  tlsp={tlsp:#x}");
                                            if tlsp != 0 && is_readable(tlsp, 8 * 64) {
                                                for slot in 0..64usize {
                                                    let p = u64_at(tlsp + slot * 8);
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
                                            GetModuleHandleA(b"ntdll.dll\\0".as_ptr()),
                                            b"NtClose\\0".as_ptr(),
                                        ));
                                    let _ = ch(h as isize);
                                }
                            }
                            n = Thread32Next(snapshot, &mut te as *mut ThreadEntry as *mut c_void);
                        }
                        let ch2: unsafe extern "system" fn(isize) -> i32 =
                            std::mem::transmute(GetProcAddress(
                                GetModuleHandleA(b"ntdll.dll\\0".as_ptr()),
                                b"NtClose\\0".as_ptr(),
                            ));
                        let _ = ch2(snapshot as isize);
                    }
                    let _ = tls.flush();
                    log("fulldump: tls dump done");
                });
                log("fulldump started (may take ~30s)");
            } else if cmd == "brute" {'''

assert anchor in data
data = data.replace(anchor, cmd_code, 1)
open('src/lib.rs', 'w', encoding='utf-8', newline='').write(data)
print('ok')
