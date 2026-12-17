NL = chr(10)
data = open('src/lib.rs','rb').read().decode('utf-8', errors='replace')

# FS1 after setup, before walk
old = '''    let mut addr = 0x10000usize;
    let mut buf = [0u8; 48];
    let mut total_bytes = 0u64;
    let mut regions: [(u64, u64, u64); 512] = [(0, 0, 0); 512];'''
new = '''    log("FS1 setup done");
    let mut addr = 0x10000usize;
    let mut buf = [0u8; 48];
    let mut total_bytes = 0u64;
    let mut regions: [(u64, u64, u64); 512] = [(0, 0, 0); 512];'''
assert old in data
data = data.replace(old, new, 1)

# FS2 after each qv + FS3 on each want-region
old = '''    while qv(addr, buf.as_mut_ptr(), 48) == 48 {
        let mbase = usize::from_le_bytes(buf[0..8].try_into().unwrap());
        let msize = usize::from_le_bytes(buf[24..32].try_into().unwrap());
        let state = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        if state == 0x1000 && want(mbase) {'''
new = '''    let mut qvn = 0u32;
    while qv(addr, buf.as_mut_ptr(), 48) == 48 {
        let mbase = usize::from_le_bytes(buf[0..8].try_into().unwrap());
        let msize = usize::from_le_bytes(buf[24..32].try_into().unwrap());
        let state = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        qvn += 1;
        if qvn <= 3 || (state == 0x1000 && want(mbase)) {
            log(&format!("FS2 qv{n:3} base={mbase:#x} size={msize:#x} st={state:#x}"));
        }
        if state == 0x1000 && want(mbase) {'''
assert old in data
data = data.replace(old, new, 1)
open('src/lib.rs','wb').write(data.encode('utf-8'))
print('ok')
