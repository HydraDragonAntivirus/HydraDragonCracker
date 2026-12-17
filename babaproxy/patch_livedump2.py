NL = chr(10)
data = open('src/lib.rs','rb').read().decode('utf-8', errors='replace')

old = '''                log(&format!(
                    "STATE plen={plen} fE9={fe9:#x} wrong={wrong:#x} copy90={copy:?} res={res:?}"
                ));
            }'''
new = '''                log(&format!(
                    "STATE plen={plen} fE9={fe9:#x} wrong={wrong:#x} copy90={copy:?} res={res:?}"
                ));
                if plen != 0 {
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
                    log(&format!(
                        "LIVE plen={plen} objp={objp:#x} inpa={inpa:#x} bloblen={} blob={}",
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
                    let dd = rd(base + 0xad800, 0x800);
                    log(&format!(
                        "DATA {}",
                        dd.iter().map(|b| format!("{b:02x}")).collect::<String>()
                    ));
                }
            }'''
assert old in data, 'STATE anchor missing'
data = data.replace(old, new, 1)
open('src/lib.rs','wb').write(data.encode('utf-8'))
print('ok')
