NL = chr(10)
data = open('src/lib.rs','rb').read().decode('utf-8', errors='replace')

# widen want() filter: include low heap 0x2000000-0x3000000
old = '''    let want = |va: usize| -> bool {
        (va >= 0x7000_0000_0000 && va < 0x8000_0000_0000)
            || (0x1000_0000..=0x1400_0000).contains(&va)
            || (0x10_0000..=0x40_0000).contains(&va)
            || ((va >= base + 0xac0000) && (va < base + 0xb00000))
    };'''
new = '''    let want = |va: usize| -> bool {
        (va >= 0x7000_0000_0000 && va < 0x8000_0000_0000)
            || (0x1000_0000..=0x1400_0000).contains(&va)
            || (0x10_0000..=0x40_0000).contains(&va)
            || (0x200_0000..=0x300_0000).contains(&va)
            || ((va >= base + 0xac0000) && (va < base + 0xb00000))
    };'''
assert old in data, 'want filter missing'
data = data.replace(old, new, 1)

# stage logs + periodic flush inside dump_arena_suspended
old = '''    let mut addr = 0x10000usize;
    let mut buf = [0u8; 48];
    let mut total_bytes = 0u64;
    let mut regions: [(u64, u64, u64); 512] = [(0, 0, 0); 512];'''
new = '''    log("D2 suspending done, walk start");
    let mut addr = 0x10000usize;
    let mut buf = [0u8; 48];
    let mut total_bytes = 0u64;
    let mut regions: [(u64, u64, u64); 512] = [(0, 0, 0); 512];'''
assert old in data
data = data.replace(old, new, 1)

old = '''                    page.copy_from_slice(src);
                    let _ = out.write_all(&page);
                    total_bytes += 0x1000;'''
new = '''                    page.copy_from_slice(src);
                    let _ = out.write_all(&page);
                    total_bytes += 0x1000;
                    if total_bytes & 0xffffff == 0 {
                        let _ = out.flush();
                        log("D4 progress flush");
                    }'''
assert old in data
data = data.replace(old, new, 1)

old = '''    let _ = out.flush();
    let mut k = 0usize;'''
new = '''    let _ = out.flush();
    log("D5 walk done, resuming");
    let mut k = 0usize;'''
assert old in data
data = data.replace(old, new, 1)

old = '''    log(&format!("fulldump[{tag}]: suspended dump {total_bytes:#x} bytes, {nreg} regions"));'''
new = '''    log(&format!("fulldump[{tag}]: suspended dump {total_bytes:#x} bytes, {nreg} regions"));
    log("D6 idx written");'''
assert old in data
data = data.replace(old, new, 1)
open('src/lib.rs','wb').write(data.encode('utf-8'))
print('ok')
