//! Console integration tests for execution-state reporting (BIN-015).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binox-state-{}-{}-{tag}",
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
fn console_disasm_reports_execution_state_and_it_state() {
    let dir = temp_dir("arm");
    let binary = dir.join("state.bin");
    // ARM bx lr at 0x1000; Thumb it eq ; movs r0, #1 at 0x1004.
    let bytes = [
        0x1E, 0xFF, 0x2F, 0xE1, 0x08, 0xBF, 0x01, 0x20,
    ];
    std::fs::write(&binary, bytes).unwrap();

    let events = run_json(&format!(
        "open {}; disasm arm 0 8; disasm thumb 4 4",
        binary.display()
    ));
    assert!(events.iter().skip(1).all(|event| event["command"] == "disasm"), "{events:#?}");
    assert!(events.iter().skip(1).all(|event| event.get("error").is_none()), "{events:#?}");
    let arm = &events[1];
    assert_eq!(arm["instructions"][0]["execution_state"], "Arm");
    assert!(arm["instructions"][0]["it_state"].is_null());

    let thumb = &events[2];
    let it = &thumb["instructions"][0];
    assert_eq!(it["execution_state"], "Thumb");
    // The IT instruction establishes the block; it is not itself inside it.
    assert!(it["it_state"].is_null());
    let conditional = &thumb["instructions"][1];
    assert_eq!(conditional["execution_state"], "Thumb");
    assert_eq!(conditional["it_state"]["condition"], "Eq");
    assert_eq!(conditional["it_state"]["mask"], 8);
    let _ = std::fs::remove_dir_all(dir);
}
