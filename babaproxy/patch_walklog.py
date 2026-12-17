NL = chr(10)
data = open('src/lib.rs','rb').read().decode('utf-8', errors='replace')

# per-region diagnostics in the walk
old = '''    while qv(addr, buf.as_mut_ptr(), 48) == 48 {
        let mbase = usize::from_le_bytes(buf[0..8].try_into().unwrap());
        let msize = usize::from_le_bytes(buf[24..32].try_into().unwrap());
        let state = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        if state == 0x1000 && want(mbase) {'''
new = '''    let mut dbg_n = 0u32;
    while qv(addr, buf.as_mut_ptr(), 48) == 48 {
        let mbase = usize::from_le_bytes(buf[0..8].try_into().unwrap());
        let msize = usize::from_le_bytes(buf[24..32].try_into().unwrap());
        let state = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        dbg_n += 1;
        if dbg_n < 40 || want(mbase) {
            log(&format!("D3 walk region base={mbase:#x} size={msize:#x} state={state:#x}"));
        }
        if state == 0x1000 && want(mbase) {'''
assert old in data, 'walk anchor missing'
data = data.replace(old, new, 1)
open('src/lib.rs','wb').write(data.encode('utf-8'))
print('ok')
