//! Console integration tests for binary comparison (BIN-012).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binox-compare-{}-{}-{tag}",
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

/// Minimal little-endian ELF64 with `.text` (executable) and `.data` sections.
fn elf64_with_text(text: [u8; 16], data: [u8; 16]) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x300];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // 64-bit
    bytes[5] = 1; // little-endian
    bytes[6] = 1;
    let shoff = 0x100u64;
    bytes[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
    bytes[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
    bytes[0x3C..0x3E].copy_from_slice(&4u16.to_le_bytes()); // shnum
    bytes[0x3E..0x40].copy_from_slice(&3u16.to_le_bytes()); // shstrndx
    // \0.text\0.data\0.shstrtab\0
    let names = b"\0.text\0.data\0.shstrtab\0";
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
    // 0 null; 1 .text; 2 .data; 3 .shstrtab
    write_section(&mut bytes, 1, 1, 1, 0x6, 0x1000, 0x60, 16);
    write_section(&mut bytes, 2, 7, 1, 0x3, 0x2000, 0x70, 16);
    write_section(&mut bytes, 3, 13, 3, 0, 0, 0x40, names.len() as u64);
    bytes[0x60..0x70].copy_from_slice(&text);
    bytes[0x70..0x80].copy_from_slice(&data);
    bytes
}

#[test]
fn console_compare_identical_and_different_sized_files() {
    let dir = temp_dir("identical");
    let first = dir.join("first.bin");
    let same = dir.join("same.bin");
    let large = dir.join("large.bin");
    let small_bytes = b"prefix-MATCH-suffix".to_vec();
    std::fs::write(&first, &small_bytes).unwrap();
    std::fs::write(&same, &small_bytes).unwrap();
    let mut large_bytes = b"prefix-".to_vec();
    large_bytes.extend(std::iter::repeat_n(b'Z', 200_000));
    large_bytes.extend_from_slice(b"-MATCH-suffix");
    std::fs::write(&large, &large_bytes).unwrap();

    let events = run_json(&format!(
        "open {}; compare {}; compare {}",
        first.display(),
        same.display(),
        large.display()
    ));
    let identical = &events[1];
    assert_eq!(identical["command"], "compare");
    assert_eq!(identical["ok"], true);
    assert_eq!(identical["identical"], true);
    assert_eq!(identical["changes"].as_array().unwrap().len(), 0);
    assert_eq!(identical["first"]["size"], small_bytes.len() as u64);
    assert_eq!(identical["second"]["size"], small_bytes.len() as u64);
    assert_eq!(identical["sections"][0]["name"], "(raw file)");
    assert_eq!(identical["sections"][0]["status"], "identical");

    let different = &events[2];
    assert_eq!(different["command"], "compare");
    assert_eq!(different["ok"], true);
    assert_eq!(different["identical"], false);
    assert_eq!(different["first"]["size"], small_bytes.len() as u64);
    assert_eq!(different["second"]["size"], large_bytes.len() as u64);
    let changes = different["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1, "{different:#?}");
    assert_eq!(changes[0]["first_start"], 7);
    assert!(changes[0]["second_len"].as_u64().unwrap() > 200_000);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn console_compare_reports_inserted_and_deleted_regions() {
    let dir = temp_dir("insert-delete");
    let first = dir.join("first.bin");
    let second = dir.join("second.bin");
    std::fs::write(&first, b"ABCDEFGHIJ").unwrap();
    std::fs::write(&second, b"ABCDEINSERTEDFGHIJ").unwrap();

    let events = run_json(&format!(
        "open {}; compare {}; open {}; compare {}",
        first.display(),
        second.display(),
        second.display(),
        first.display()
    ));
    let inserted = &events[1];
    assert_eq!(inserted["ok"], true);
    let change = &inserted["changes"][0];
    assert_eq!(inserted["changes"].as_array().unwrap().len(), 1);
    assert_eq!(change["kind"], "insert");
    assert_eq!(change["first_start"], 5);
    assert_eq!(change["first_len"], 0);
    assert_eq!(change["second_start"], 5);
    assert_eq!(change["second_len"], 8);

    let deleted = &events[3];
    assert_eq!(deleted["ok"], true);
    let change = &deleted["changes"][0];
    assert_eq!(deleted["changes"].as_array().unwrap().len(), 1);
    assert_eq!(change["kind"], "delete");
    assert_eq!(change["first_start"], 5);
    assert_eq!(change["first_len"], 8);
    assert_eq!(change["second_start"], 5);
    assert_eq!(change["second_len"], 0);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn console_compare_matches_sections_and_modified_executable_code() {
    let dir = temp_dir("elf");
    let first = dir.join("old.elf");
    let second = dir.join("new.elf");
    let old_text = [0x90u8; 16];
    let mut new_text = old_text;
    new_text[0] = 0xC3;
    let mut data = [0u8; 16];
    data[0] = 0x42;
    std::fs::write(&first, elf64_with_text(old_text, data)).unwrap();
    std::fs::write(&second, elf64_with_text(new_text, data)).unwrap();

    let events = run_json(&format!(
        "open {}; compare {}",
        first.display(),
        second.display()
    ));
    let comparison = &events[1];
    assert_eq!(comparison["ok"], true, "{comparison:#?}");
    assert_eq!(comparison["identical"], false);
    let sections = comparison["sections"].as_array().unwrap();
    assert_eq!(sections.len(), 3, "{comparison:#?}");
    let text = sections
        .iter()
        .find(|section| section["name"] == ".text")
        .expect(".text comparison");
    assert_eq!(text["status"], "modified");
    assert_eq!(text["executable"], true);
    assert_eq!(text["first_offset"], 0x60);
    assert_eq!(text["second_offset"], 0x60);
    assert_eq!(text["changes"].as_array().unwrap().len(), 1);
    assert_eq!(text["changes"][0]["kind"], "replace");
    assert_eq!(text["changes"][0]["first_start"], 0x60);
    assert_eq!(text["changes"][0]["first_len"], 1);
    let data_section = sections
        .iter()
        .find(|section| section["name"] == ".data")
        .expect(".data comparison");
    assert_eq!(data_section["status"], "identical");
    assert_eq!(comparison["summary"]["modified_sections"], 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn console_compare_reports_bad_requests() {
    let dir = temp_dir("errors");
    let first = dir.join("first.bin");
    std::fs::write(&first, b"abc").unwrap();
    let missing = dir.join("missing.bin");
    let events = run_json(&format!(
        "compare {}; open {}; compare; compare {}; compare {}",
        missing.display(),
        first.display(),
        missing.display(),
        first.display()
    ));
    assert_eq!(events[0]["ok"], false);
    assert_eq!(events[0]["command"], "compare");
    assert_eq!(events[2]["ok"], false);
    assert_eq!(events[2]["command"], "compare");
    assert_eq!(events[3]["ok"], false);
    assert_eq!(events[3]["command"], "compare");
    assert_eq!(events[4]["ok"], true);
    assert_eq!(events[4]["identical"], true);
    let _ = std::fs::remove_dir_all(dir);
}
