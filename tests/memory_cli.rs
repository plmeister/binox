//! Console integration tests for memory/pointer analysis (BIN-016).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binox-memory-{}-{}-{tag}",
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
fn console_analyze_exposes_pointer_and_memory_facts() {
    let dir = temp_dir("x86");
    let binary = dir.join("code.bin");
    // lea rax, [rip + 0x10]; add rax, 4; mov rdx, [rax + 8]; ret
    let bytes = [
        0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC0, 0x04, 0x48, 0x8B, 0x50,
        0x08, 0xC3,
    ];
    std::fs::write(&binary, bytes).unwrap();

    let events = run_json(&format!("open {}; analyze x86-64", binary.display()));
    assert_eq!(events.len(), 2, "{events:#?}");
    let section = &events[1]["sections"][0];
    let memory = &section["memory"];
    let pointers = memory["pointers"].as_array().unwrap();
    assert!(pointers.iter().any(|fact| {
        fact["register"] == "rax"
            && fact["operation"] == "AddressOf"
            && fact["confidence"] == "proven"
            && fact["target"]["kind"] == "global"
            && fact["target"]["address"] == 7 + 0x10
    }), "{pointers:#?}");
    let references = memory["references"].as_array().unwrap();
    assert!(references.iter().any(|reference| {
        reference["access"] == "read"
            && reference["confidence"] == "proven"
            && reference["region"] == serde_json::json!({
                "kind": "global",
                "address": 7 + 0x10 + 4 + 8,
            })
    }), "{references:#?}");
    assert!(memory["arithmetic"].as_array().unwrap().iter().any(|pattern| {
        pattern["operation"] == "Add"
            && pattern["confidence"] == "proven"
            && pattern["offset"] == 4
            && pattern["result"]["address"] == 7 + 0x10 + 4
    }));

    let _ = std::fs::remove_dir_all(dir);
}
