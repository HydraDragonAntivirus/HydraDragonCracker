use std::env;
use std::fs;
use std::path::PathBuf;

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn cstr_at(b: &[u8], o: usize) -> String {
    let mut s = Vec::new();
    let mut i = o;
    while i < b.len() && b[i] != 0 {
        s.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&s).to_string()
}

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let def = out.join("vcproxy.def");

    let real = fs::read(r"C:\Windows\System32\VCRUNTIME140.dll").unwrap();
    let e_lfanew = u32_at(&real, 0x3C) as usize;
    let opt = e_lfanew + 24;
    let num_sec = u16_at(&real, e_lfanew + 6) as usize;
    let opt_size = u16_at(&real, e_lfanew + 20) as usize;
    let sec_tab = opt + opt_size;
    let export_rva = u32_at(&real, opt + 112) as usize;

    let rva_to_off = |rva: usize| -> usize {
        for i in 0..num_sec {
            let s = sec_tab + i * 40;
            let va = u32_at(&real, s + 12) as usize;
            let vsize = u32_at(&real, s + 8) as usize;
            let raw_size = u32_at(&real, s + 16) as usize;
            let raw_ptr = u32_at(&real, s + 20) as usize;
            if rva >= va && rva < va + vsize.max(raw_size) {
                return raw_ptr + (rva - va);
            }
        }
        0
    };

    let ed = rva_to_off(export_rva);
    let num_names = u32_at(&real, ed + 24) as usize;
    let names_off = rva_to_off(u32_at(&real, ed + 32) as usize);

    let mut names = Vec::new();
    for i in 0..num_names {
        let nrva = u32_at(&real, names_off + i * 4) as usize;
        let n = cstr_at(&real, rva_to_off(nrva));
        if n != "memcmp" {
            names.push(n);
        }
    }
    names.sort();
    names.dedup();

    let mut s = String::from("LIBRARY VCRUNTIME140\nEXPORTS\n");
    for n in &names {
        s.push_str(&format!("{n}=VCRUNTIME140_orig.{n}\n"));
    }
    s.push_str("memcmp\n");
    fs::write(&def, s).unwrap();
    println!("cargo:rustc-link-arg=/DEF:{}", def.display());
    println!("cargo:rerun-if-changed=build.rs");
}
