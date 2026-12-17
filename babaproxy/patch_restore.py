bs = chr(92)
NL = chr(10)

data = open('src/lib.rs', 'rb').read().decode('utf-8', errors='replace')

# 1) self_dir helper after is_readable fn
i = data.find('unsafe fn is_readable(')
assert i != -1
helper = 'fn self_dir() -> String {' + NL + '    unsafe {' + NL + '        let mut name = [0u16; 512];' + NL + '        let n = GetModuleFileNameW(std::ptr::null_mut(), name.as_mut_ptr(), 512) as usize;' + NL + '        let s = String::from_utf16_lossy(&name[..n.min(512)]);' + NL + '        match s.rfind(char::from(92)) {' + NL + '            Some(p) => s[..p].to_string(),' + NL + '            None => ".".to_string(),' + NL + '        }' + NL + '    }' + NL + '}' + NL + NL
data = data[:i] + helper + data[i:]

# 2) callverify + fulldump commands before dumpinput
anchor = '            } else if cmd == "dumpinput" {'
assert anchor in data

callverify = '''            } else if cmd.starts_with("callverify ") {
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
                        if inptr != 0 && is_readable(inptr, 16) {
                            std::ptr::copy_nonoverlapping(cb.as_ptr(), inptr as *mut u8, 16);
                        }
                        if inptr2 != 0 && is_readable(inptr2, 16) {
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
                        GetModuleHandleA(b"kernel32.dll\\0".as_ptr()),
                        b"CreateThread\\0".as_ptr(),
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
                                lines.push_str(&format!("\\nRES +{:x}: {} {}", 0xad8a0 + off, hex, asc));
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
'''
fulldump = open('fulldump_cmd.txt', 'r', encoding='utf-8').read() if False else ''

data = data.replace(anchor, callverify + anchor, 1)
open('src/lib.rs', 'wb').write(data.encode('utf-8'))
print('callverify inserted')

# 3) uc_read_q helper (u64_at exists but may panic-free already; reuse it via is_readable)
add = '''fn uc_read_q(addr: usize, out: &mut [u8; 8]) -> bool {
    unsafe {
        if is_readable(addr, 8) {
            out.copy_from_slice(std::slice::from_raw_parts(addr as *const u8, 8));
            true
        } else {
            false
        }
    }
}

'''
i = data.find('fn self_dir()')
data = open('src/lib.rs', 'rb').read().decode('utf-8', errors='replace')
data = data[:i] + add + data[i:]
open('src/lib.rs', 'wb').write(data.encode('utf-8'))
print('helper added')
