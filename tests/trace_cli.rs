//! Console integration tests for dynamic execution trace import (BIN-017).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binox-trace-{}-{}-{tag}",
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
fn console_trace_maps_relocated_modules_and_overlays_disassembly_and_cfg() {
    let dir = temp_dir("mapped");
    let binary = dir.join("code.bin");
    // test rax, rax ; je ret ; mov rax, 1 ; ret
    let bytes = [
        0x48, 0x85, 0xC0, 0x74, 0x07, 0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, 0xC3,
    ];
    std::fs::write(&binary, bytes).unwrap();
    let trace = dir.join("trace.json");
    // Raw pseudo-section maps image-relative offsets directly to file offsets.
    // The module is loaded at 0x7ff600000000, so runtime address = base + offset.
    std::fs::write(
        &trace,
        r#"{
            "version": 1,
            "modules": [{"name": "app", "base": "0x7ff600000000", "size": "0x1000"}],
            "instructions": [
                {"address": "0x7ff600000000", "count": 4},
                {"module": "app", "offset": "0x5", "count": 2},
                {"address": "0x7ff60000dead", "count": 9}
            ],
            "blocks": [
                {"module": "app", "start_offset": "0x0", "end_offset": "0x5", "count": 4},
                {"start": "0x7ff600000005", "end": "0x7ff60000000c", "count": 2}
            ]
        }"#,
    )
    .unwrap();

    let events = run_json(&format!(
        "open {}; trace import {}; disasm x86-64 0 13; analyze x86-64",
        binary.display(),
        trace.display()
    ));
    assert_eq!(events.len(), 4, "{events:#?}");

    let import = &events[1];
    assert_eq!(import["command"], "trace");
    assert_eq!(import["action"], "import");
    assert_eq!(import["incomplete"], true);
    assert_eq!(import["summary"]["mapped_instruction_events"], 2);
    assert_eq!(import["summary"]["mapped_block_events"], 2);
    assert_eq!(import["summary"]["unmapped_events"], 1);
    assert_eq!(import["summary"]["unmapped_addresses"][0], 0x7ff60000dead_u64);
    assert_eq!(import["summary"]["modules"][0]["name"], "app");

    let disasm = &events[2];
    let instructions = disasm["instructions"].as_array().unwrap();
    assert_eq!(instructions[0]["execution_count"], 4);
    assert_eq!(instructions[0]["executed"], true);
    // The branch row inherits the block count; the mov has its own explicit
    // block and instruction count; the ret block is unexecuted.
    assert_eq!(instructions[1]["execution_count"], 4);
    assert_eq!(instructions[2]["execution_count"], 2);
    assert_eq!(instructions[3]["execution_count"], 0);
    assert_eq!(instructions[3]["executed"], false);
    assert_eq!(disasm["trace"]["total_instructions"], 4);
    assert_eq!(disasm["trace"]["executed_instructions"], 3);

    let analysis = &events[3]["sections"][0];
    let coverage = &analysis["trace"];
    assert_eq!(coverage["executed_blocks"], 2);
    assert_eq!(coverage["total_blocks"], 3);
    assert!(analysis["cfg"]["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|block| block["start"] == 0 && block["execution_count"] == 4 && block["executed"] == true));
    assert!(analysis["cfg"]["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|block| block["start"] == 5 && block["execution_count"] == 2));
    assert!(analysis["cfg"]["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|block| block["start"] == 12 && block["execution_count"] == 0));

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn console_trace_can_be_cleared_and_open_resets_it() {
    let dir = temp_dir("clear");
    let binary = dir.join("code.bin");
    std::fs::write(&binary, [0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, 0xC3]).unwrap();
    let trace = dir.join("trace.json");
    std::fs::write(
        &trace,
        r#"{"instructions": [{"address": 0, "count": 3}]}"#,
    )
    .unwrap();
    let script = format!(
        "open {bin}; trace import {trace}; trace show; trace clear; disasm x86-64 0 8; trace show; open {bin}; trace show",
        bin = binary.display(),
        trace = trace.display()
    );
    let events = run_json(&script);
    assert_eq!(events[1]["action"], "import");
    assert_eq!(events[2]["loaded"], true);
    assert_eq!(events[3]["action"], "clear");
    assert_eq!(events[3]["cleared"], true);
    assert!(events[4]["instructions"][0].get("execution_count").is_none());
    assert_eq!(events[5]["loaded"], false);
    assert_eq!(events[7]["loaded"], false);

    let _ = std::fs::remove_dir_all(dir);
}
