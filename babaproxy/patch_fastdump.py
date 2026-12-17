bs = chr(92)
NL = chr(10)
data = open('src/lib.rs','rb').read().decode('utf-8', errors='replace')

# replace the live-dump trigger with: unconditional reset + fast filtered dump
old = '''                    // check-window verify? (0x5466b on stack) -> LIVE full dump
                    let base = EXE_BASE.load(Ordering::Relaxed);
                    if base != 0 {
                        let rsp0 = g(0x98);
                        let mut found = false;
                        let mut a = rsp0 & !0x7;
                        let end = rsp0.saturating_add(0x20000);
                        while a < end {
                            if is_readable(a, 8) && u64_at(a) == (base + 0x5466b) as u64 {
                                found = true;
                                break;
                            }
                            a += 8;
                        }
                        if found {
                            log("VEH: check-window verify confirmed -> LIVE DUMP");
                            dump_full_to(&self_dir(), "live");
                            if is_writable(base + 0xae590, 8) {
                                *((base + 0xae590) as *mut u64) = 0;
                            }
                            if is_writable(base + 0xada40, 4) {
                                *((base + 0xada40) as *mut u32) = 0;
                            }
                            log("VEH: live dump done, tamper reset");
                        }
                    }
                }'''
new = '''                    // reset tamper scores FIRST (the stall trips watchdogs)
                    let base = EXE_BASE.load(Ordering::Relaxed);
                    if base != 0 {
                        if is_writable(base + 0xae590, 8) {
                            *((base + 0xae590) as *mut u64) = 0;
                        }
                        if is_writable(base + 0xada40, 4) {
                            *((base + 0xada40) as *mut u32) = 0;
                        }
                    }
                    // dump ONLY: VM arena (high addrs), input heap, stacks, .data
                    let base = EXE_BASE.load(Ordering::Relaxed);
                    if base != 0 {
                        dump_filtered_to(&self_dir(), "live", base);
                    }
                }'''
assert old in data, 'live-dump block not found'
data = data.replace(old, new, 1)

# add dump_filtered_to before fn self_dir
fn_code = (
'unsafe fn dump_filtered_to(dir: &str, tag: &str, base: usize) {' + NL +
'    let dump_path = format!("{dir}/fulldump_{tag}.bin");' + NL +
'    let idx_path = format!("{dir}/fulldump_{tag}.txt");' + NL +
'    let qv: unsafe extern "system" fn(usize, *mut u8, usize) -> usize =' + NL +
'        std::mem::transmute(GetProcAddress(' + NL +
'            GetModuleHandleA(b"kernel32.dll' + bs + bs + '0".as_ptr()),' + NL +
'            b"VirtualQuery' + bs + bs + '0".as_ptr(),' + NL +
'        ));' + NL +
'    use std::io::Write as IoWrite;' + NL +
'    let mut out = match std::fs::File::create(&dump_path) {' + NL +
'        Ok(f) => std::io::BufWriter::new(f),' + NL +
'        Err(_) => return,' + NL +
'    };' + NL +
'    let mut idx = match std::fs::File::create(&idx_path) {' + NL +
'        Ok(f) => std::io::BufWriter::new(f),' + NL +
'        Err(_) => return,' + NL +
'    };' + NL +
'    let want = |va: usize| -> bool {' + NL +
'        // VM arena (very high), input heap, stacks/low heap, exe .data window' + NL +
'        (va >= 0x7000_0000_0000 && va < 0x8000_0000_0000)' + NL +
'            || (0x1000_0000..=0x1400_0000).contains(&va)' + NL +
'            || (0x10_0000..=0x40_0000).contains(&va)' + NL +
'            || ((base + 0xad0_0000) & 0).0 == 1' + NL +
'            || ((va >= base + 0xac0000) && (va < base + 0xb00000))' + NL +
'    };' + NL +
'    let mut addr = 0x10000usize;' + NL +
'    let mut buf = [0u8; 48];' + NL +
'    let mut total_bytes = 0u64;' + NL +
'    let mut page = vec![0u8; 0x1000];' + NL +
'    let mut cur_base = 0usize;' + NL +
'    let mut cur_foff = 0u64;' + NL +
'    let mut cur_len = 0u64;' + NL +
'    let mut have_run = false;' + NL +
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
'                        if have_run {' + NL +
'                            let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");' + NL +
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
'                    if have_run {' + NL +
'                        let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");' + NL +
'                        have_run = false;' + NL +
'                    }' + NL +
'                    let _ = writeln!(idx, "{pa:#x} 0x1000 -hole");' + NL +
'                }' + NL +
'                pa += 0x1000;' + NL +
'            }' + NL +
'        }' + NL +
'        addr = mbase + msize;' + NL +
'        if addr < mbase {' + NL +
'            break;' + NL +
'        }' + NL +
'    }' + NL +
'    if have_run {' + NL +
'        let _ = writeln!(idx, "{cur_base:#x} {cur_len:#x} {cur_foff:#x}");' + NL +
'    }' + NL +
'    let _ = out.flush();' + NL +
'    let _ = idx.flush();' + NL +
'    log(&format!("fulldump[{tag}]: fast dump {total_bytes:#x} bytes"));' + NL +
'}' + NL + NL
)
i = data.find('fn self_dir()')
assert i != -1
data = data[:i] + fn_code + data[i:]
open('src/lib.rs','wb').write(data.encode('utf-8'))
print('ok')
