//! Console integration tests for register dependency navigation (BIN-011).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binox-deps-{}-{}-{tag}",
        std::process::id(),
        std::thread::current().name().unwrap_or("t").replace("::", "-")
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

#[test]
fn console_deps_traces_basic_block_aliases_and_overwrites() {
    let dir = temp_dir("x86");
    let binary = dir.join("code.bin");
    // mov rax, 1 ; add rax, 2 ; mov rbx, rax ; ret
    let bytes = [
        0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC0, 0x02, 0x48, 0x89, 0xC3,
        0xC3,
    ];
    std::fs::write(&binary, bytes).unwrap();

    let events = run_json(&format!(
        "open {}; deps x86-64 0x7 eax; deps x86-64 0x0; deps x86-64 0x7 nosuch",
        binary.display()
    ));
    assert!(events.iter().all(|event| event["ok"] == true), "{events:#?}");

    let add = &events[1];
    assert_eq!(add["command"], "deps");
    assert_eq!(add["address"], 0x7);
    assert_eq!(add["section"], "(raw file)");
    assert_eq!(add["backward"].as_array().unwrap().len(), 1, "{add:#?}");
    assert_eq!(add["backward"][0]["address"], 0);
    assert_eq!(add["backward"][0]["register"], "rax");
    assert_eq!(add["forward"].as_array().unwrap().len(), 1, "{add:#?}");
    assert_eq!(add["forward"][0]["address"], 0xB);
    assert_eq!(add["forward"][0]["register"], "rax");
    assert_eq!(add["overwritten"][0]["address"], 0, "{add:#?}");

    let first = &events[2];
    assert_eq!(first["forward"][0]["address"], 0x7);
    assert!(first["backward"].as_array().unwrap().is_empty());

    let unmatched = &events[3];
    assert_eq!(unmatched["filter"], "nosuch");
    assert_eq!(unmatched["filter_matched"], false);
    assert!(unmatched["backward"].as_array().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn console_deps_represents_branch_merges_and_architecture_widths() {
    let dir = temp_dir("merge");
    let x86 = dir.join("merge.bin");
    // 0x00 mov eax, 1 ; 0x05 test eax, eax ; 0x07 jz 0x0e
    // 0x09 mov eax, 2 ; 0x0e add eax, 3 ; 0x11 ret
    let bytes = [
        0xB8, 0x01, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x74, 0x05, 0xB8, 0x02, 0x00, 0x00, 0x00,
        0x83, 0xC0, 0x03, 0xC3,
    ];
    std::fs::write(&x86, bytes).unwrap();
    std::fs::write(
        dir.join("aarch64.bin"),
        [
            0x20, 0x00, 0x80, 0xD2, // mov x0, #1
            0x40, 0x00, 0x80, 0x52, // mov w0, #2
            0x01, 0x0C, 0x00, 0x91, // add x1, x0, #3
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ],
    )
    .unwrap();

    let events = run_json(&format!(
        "open {}; deps x86-64 0x0e rax; deps x86-64 0x09; open {}; deps arm64 0x8 w0",
        x86.display(),
        dir.join("aarch64.bin").display()
    ));
    assert!(events.iter().all(|event| event["ok"] == true), "{events:#?}");

    let merge = &events[1];
    let backward = merge["backward"].as_array().unwrap();
    let addresses: Vec<u64> = backward
        .iter()
        .map(|link| link["address"].as_u64().unwrap())
        .collect();
    assert_eq!(addresses, vec![0x0, 0x9], "{merge:#?}");
    assert!(backward.iter().all(|link| link["branch_merge"] == true));
    // The read/write add overwrites both merged definitions.
    let overwritten: Vec<u64> = merge["overwritten"]
        .as_array()
        .unwrap()
        .iter()
        .map(|link| link["address"].as_u64().unwrap())
        .collect();
    assert_eq!(overwritten, vec![0x0, 0x9], "{merge:#?}");

    let overwrite = &events[2];
    assert_eq!(overwrite["overwritten"][0]["address"], 0x0);

    let arm = &events[4];
    assert_eq!(arm["filter"], "w0");
    assert_eq!(arm["filter_matched"], true);
    assert_eq!(arm["backward"].as_array().unwrap().len(), 1, "{arm:#?}");
    assert_eq!(arm["backward"][0]["address"], 0x4);
    assert_eq!(arm["backward"][0]["register"], "w0");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn console_deps_reports_bad_requests() {
    let dir = temp_dir("errors");
    let binary = dir.join("code.bin");
    std::fs::write(&binary, [0xC3]).unwrap();
    let events = run_json(&format!(
        "deps x86-64 0x0; open {}; deps x86-64 0xfff; deps x86-64 nope",
        binary.display()
    ));
    assert_eq!(events[0]["ok"], false);
    assert_eq!(events[0]["command"], "deps");
    assert_eq!(events[1]["ok"], true);
    assert_eq!(events[2]["ok"], false);
    assert_eq!(events[2]["command"], "deps");
    assert_eq!(events[3]["ok"], false);
    assert_eq!(events[3]["command"], "deps");
    let _ = std::fs::remove_dir_all(dir);
}
