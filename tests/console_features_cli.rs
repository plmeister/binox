//! Console integration tests for completeness/PLT/NOBITS fixes and the new
//! inspection commands (`sections`, `strings`, `xrefs`, `functions`).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binox-features-{}-{}-{tag}",
        std::process::id(),
        std::thread::current()
            .name()
            .unwrap_or("t")
            .replace("::", "-")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_json(script: &str) -> Vec<Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_binox"))
        .arg("--console")
        .arg("--json")
        .arg("--exec")
        .arg(script)
        .output()
        .expect("run binox console");
    assert!(
        output.status.success(),
        "binox failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("NDJSON output"))
        .collect()
}

/// Minimal ELF64 with `.text` referencing `.rodata`, plus a NOBITS `.bss`.
fn elf64_fixture() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x300];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    let shoff = 0x100u64;
    bytes[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
    bytes[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
    bytes[0x3C..0x3E].copy_from_slice(&5u16.to_le_bytes());
    bytes[0x3E..0x40].copy_from_slice(&4u16.to_le_bytes());
    let names = b"\0.text\0.rodata\0.bss\0.shstrtab\0";
    bytes[0x40..0x40 + names.len()].copy_from_slice(names);
    let write_section = |bytes: &mut Vec<u8>,
                         index: usize,
                         name: u32,
                         kind: u32,
                         flags: u64,
                         addr: u64,
                         off: u64,
                         size: u64| {
        let at = 0x100 + index * 64;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
        bytes[at + 16..at + 24].copy_from_slice(&addr.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&off.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
    };
    // \0=0, .text=1, .rodata=7, .bss=15, .shstrtab=20
    write_section(&mut bytes, 1, 1, 1, 0x6, 0x1000, 0x60, 8);
    write_section(&mut bytes, 2, 7, 1, 0x2, 0x2000, 0x70, 12);
    write_section(&mut bytes, 3, 15, 8, 0x3, 0x2020, 0xDEAD, 16);
    write_section(&mut bytes, 4, 20, 3, 0, 0, 0x40, names.len() as u64);
    // lea rdi, [rip + 0xff9] -> 0x2000 (.rodata); ret
    bytes[0x60..0x68].copy_from_slice(&[0x48, 0x8D, 0x3D, 0xF9, 0x0F, 0x00, 0x00, 0xC3]);
    bytes[0x70..0x7C].copy_from_slice(b"hello world\0");
    bytes
}

#[test]
fn console_exposes_sections_strings_xrefs_functions_and_truncation() {
    let dir = temp_dir("commands");
    let path = dir.join("fixture.elf");
    std::fs::write(&path, elf64_fixture()).unwrap();

    let events = run_json(&format!(
        "open {}; sections .bss; strings hello; xrefs hello; functions; analyze x86-64 1",
        path.display()
    ));
    let bss = &events[1];
    assert_eq!(bss["command"], "sections");
    assert_eq!(bss["sections"][0]["name"], ".bss");
    assert_eq!(bss["sections"][0]["nobits"], true);
    assert_eq!(bss["sections"][0]["offset"], 0);

    let strings = &events[2];
    assert_eq!(strings["command"], "strings");
    assert!(
        strings["strings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["value"] == "hello world")
    );

    let xrefs = &events[3];
    assert_eq!(xrefs["command"], "xrefs");
    assert!(
        xrefs["references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reference| reference["from"] == 0x1000 && reference["section"] == ".text"),
        "{xrefs:#?}"
    );

    let functions = &events[4];
    assert_eq!(functions["command"], "functions");
    assert_eq!(functions["truncated"], false);
    assert!(functions["functions"].as_array().unwrap().len() >= 1);

    let analysis = &events[5];
    assert_eq!(analysis["command"], "analyze");
    assert_eq!(analysis["discovery"]["truncated"], true);
    assert_eq!(analysis["discovery"]["max_instructions"], 1);

    let _ = std::fs::remove_dir_all(dir);
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Minimal stored-only ZIP writer for APK fixture tests.
fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in files {
        let offset = out.len() as u32;
        let crc = crc32(data);
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn console_apk_dex_manifest_and_extract_commands() {
    let manifest = include_bytes!("fixtures/AndroidManifest.xml");
    let dex = include_bytes!("fixtures/classes28.dex");
    let apk = stored_zip(&[
        ("AndroidManifest.xml", manifest),
        ("classes.dex", dex),
        ("assets/note.txt", b"hello from apk"),
    ]);
    let dir = temp_dir("apk");
    let apk_path = dir.join("termux.apk");
    std::fs::write(&apk_path, &apk).unwrap();
    let dex_path = dir.join("classes.dex");
    std::fs::write(&dex_path, dex).unwrap();
    let extracted = dir.join("out").join("classes.dex");

    let events = run_json(&format!(
        "open {}; info; apk entries classes; apk manifest; apk dexs; apk classes BuildConfig; apk methods BuildConfig; functions dex BuildConfig; analyze dalvik 60 BuildConfig; extract classes.dex {}",
        apk_path.display(),
        extracted.display()
    ));
    let info = &events[1];
    assert_eq!(info["apk"]["manifest"]["package"], "com.termux");
    assert_eq!(info["apk"]["manifest"]["version_name"], "0.118.3");
    assert_eq!(info["apk"]["manifest"]["min_sdk"], 24);
    assert_eq!(info["apk"]["manifest"]["target_sdk"], 28);
    assert!(
        info["apk"]["manifest"]["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|permission| permission == "android.permission.INTERNET")
    );

    let entries = &events[2];
    assert_eq!(entries["view"], "entries");
    assert_eq!(entries["matched"], 1);
    assert_eq!(entries["entries"][0]["name"], "classes.dex");

    let manifest_event = &events[3];
    assert_eq!(manifest_event["view"], "manifest");
    assert_eq!(manifest_event["manifest"]["package"], "com.termux");
    assert_eq!(manifest_event["manifest"]["version_code"], 1002);
    assert!(
        manifest_event["manifest"]["activities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|activity| activity == "com.termux.app.TermuxActivity")
    );

    let dexs = &events[4];
    assert_eq!(dexs["view"], "dexs");
    assert_eq!(dexs["total"], 1);
    assert_eq!(dexs["dexs"][0]["name"], "classes.dex");
    assert_eq!(dexs["dexs"][0]["classes"], 1);
    assert_eq!(dexs["dexs"][0]["methods"], 2);

    let classes = &events[5];
    assert_eq!(classes["view"], "classes");
    assert_eq!(classes["matched"], 1);
    assert_eq!(classes["classes"][0]["name"], "Lcom/termux/BuildConfig;");

    let methods = &events[6];
    assert_eq!(methods["view"], "methods");
    assert_eq!(methods["matched"], 2);
    assert_eq!(methods["methods"].as_array().unwrap().len(), 2);

    let functions = &events[7];
    assert_eq!(functions["command"], "functions");
    assert_eq!(functions["source"], "dex_metadata");
    assert_eq!(functions["total"], 2);
    assert_eq!(functions["matched"], 2);
    assert!(functions["elapsed_ms"].is_number());
    assert_eq!(functions["functions"].as_array().unwrap().len(), 2);

    let analysis = &events[8];
    assert_eq!(analysis["command"], "analyze");
    assert_eq!(analysis["filter"], "BuildConfig");
    assert_eq!(analysis["matched_methods"], 2);
    assert_eq!(analysis["analyzed_methods"], 2);
    assert_eq!(analysis["methods"].as_array().unwrap().len(), 2);
    assert!(analysis["elapsed_ms"].is_number());

    let extract = &events[9];
    assert_eq!(extract["command"], "extract");
    assert_eq!(extract["ok"], true);
    assert_eq!(extract["size"], dex.len());
    assert_eq!(std::fs::read(&extracted).unwrap(), dex.as_slice());

    let dex_events = run_json(&format!(
        "open {}; dex classes BuildConfig; dex methods BuildConfig; dex strings BuildConfig",
        dex_path.display()
    ));
    assert_eq!(dex_events[1]["view"], "classes");
    assert_eq!(dex_events[1]["matched"], 1);
    assert_eq!(dex_events[2]["view"], "methods");
    assert_eq!(dex_events[2]["matched"], 2);
    assert_eq!(dex_events[3]["view"], "strings");
    assert!(
        dex_events[3]["strings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == "Lcom/termux/BuildConfig;")
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn console_functions_accepts_max_argument_and_reports_elapsed() {
    let dir = temp_dir("functions-max");
    let path = dir.join("fixture.elf");
    std::fs::write(&path, elf64_fixture()).unwrap();
    let events = run_json(&format!(
        "open {}; functions x86-64 1; functions x86-64 1000 nomatch",
        path.display()
    ));
    let limited = &events[1];
    assert_eq!(limited["command"], "functions");
    assert_eq!(limited["source"], "discovery");
    assert_eq!(limited["max_instructions"], 1);
    assert_eq!(limited["truncated"], true);
    assert!(limited["elapsed_ms"].is_number());
    let filtered = &events[2];
    assert_eq!(filtered["filter"], "nomatch");
    assert_eq!(filtered["shown"], 0);
    assert!(filtered["total"].as_u64().unwrap() >= 1);

    let _ = std::fs::remove_dir_all(dir);
}
