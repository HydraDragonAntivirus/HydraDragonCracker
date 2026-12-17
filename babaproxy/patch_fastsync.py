NL = chr(10)
data = open('src/lib.rs','rb').read().decode('utf-8', errors='replace')

# replace dump_arena_suspended with fast no-suspend filtered dump
i = data.find('unsafe fn dump_arena_suspended')
assert i != -1
j = data.find('fn self_dir()')
assert j != -1 and j > i

fn = (
'unsafe fn dump_arena_suspended(dir: &str, tag: &str, base: usize) {' + NL +
'    use std::io::Write as IoWrite;' + NL +
'    let dump_path = format!("{dir}/fulldump_{tag}.bin");' + NL +
'    let idx_path = format!("{dir}/fulldump_{tag}.txt");' + NL +
'    let qv: unsafe extern "system" fn(usize, *mut u8, usize) -> usize =' + NL +
'        std::mem::transmute(GetProcAddress(' + NL +
'            GetModuleHandleA(b"kernel32.dll' + chr(92) + chr(92) + '0".as_ptr()),' + NL +
'            b"VirtualQuery' + chr(92) + chr(92) + '0".as_ptr(),' + NL +
'        ));' + NL +
'    let out_file = match std::fs::File::create(&dump_path) {' + NL +
'        Ok(f) => f,' + NL +
'        Err(_) => return,' + NL +
'    };' + NL +
'    let mut out = std::io::BufWriter::with_capacity(1 << 18, out_file);' + NL +
'    let mut page = vec![0u8; 0x1000];' + NL +
'    let want = |va: usize| -> bool {' + NL +
'        (0x10_0000..=0x40_0000).contains(&va)' + NL +
'            || (0x250_0000..=0x280_0000).contains(&va)' + NL +
'            || (0x13e0_0000..=0x1400_0000).contains(&va)' + NL +
'            || ((va >= base + 0xac0000) && (va < base + 0xb00000))' + NL +
'    };' + NL +
'    let mut addr = 0x10000usize;' + NL +
'    let mut buf = [0u8; 48];' + NL +
'    let mut total_bytes = 0u64;' + NL +
'    let mut regions: [(u64, u64, u64); 512] = [(0, 0, 0); 512];' + NL +
'    let mut nreg = 0usize;' + NL +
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
'                if is_readable(pa, 0x1000) {' + NL +
'                    if !(have_run && cur_base + cur_len as usize == pa) {' + NL +
'                        if have_run && nreg < 512 {' + NL +
'                            regions[nreg] = (cur_base as u64, cur_len, cur_foff);' + NL +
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
'                        regions[nreg] = (cur_base as u64, cur_len, cur_foff);' + NL +
'                        nreg += 1;' + NL +
'                        have_run = false;' + NL +
'                    }' + NL +
'                    if nreg < 512 {' + NL +
'                        regions[nreg] = (pa as u64, 0x1000, u64::MAX);' + NL +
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
'        regions[nreg] = (cur_base as u64, cur_len, cur_foff);' + NL +
'        nreg += 1;' + NL +
'    }' + NL +
'    let mut idx = match std::fs::File::create(&idx_path) {' + NL +
'        Ok(f) => f,' + NL +
'        Err(_) => return,' + NL +
'    };' + NL +
'    let mut r = 0usize;' + NL +
'    while r < nreg {' + NL +
'        let (b, l, f) = regions[r];' + NL +
'        if f == u64::MAX {' + NL +
'            let _ = writeln!(idx, "{b:#x} {l:#x} -hole");' + NL +
'        } else {' + NL +
'            let _ = writeln!(idx, "{b:#x} {l:#x} {f:#x}");' + NL +
'        }' + NL +
'        r += 1;' + NL +
'    }' + NL +
'    log(&format!("fulldump[{tag}]: FAST dump {total_bytes:#x} bytes, {nreg} regions"));' + NL +
'}' + NL + NL
)
data = data[:i] + fn + data[j:]

# caller: remove suspend/resume lines if any remain around the call
old = '''                            log("VEH: check-window verify confirmed -> SUSPEND ALL, live dump");'''
new = '''                            log("VEH: check-window verify confirmed -> FAST LIVE DUMP");'''
assert old in data
data = data.replace(old, new, 1)
open('src/lib.rs','wb').write(data.encode('utf-8'))
print('ok')
