//! Console integration tests for instruction/value search (BIN-013).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binox-isearch-{}-{}-{tag}",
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
fn console_isearch_finds_immediates_sequences_registers_and_targets() {
    let dir = temp_dir("x86");
    let binary = dir.join("code.bin");
    // mov eax, 0x12345678 ; add rax, 2 ; mov rax, 1 ; add rbx, rax ; ret
    // then call +0 (target 0x19) and jmp +0 (target 0x1b)
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0xB8, 0x78, 0x56, 0x34, 0x12]); // 0x00: mov eax, 0x12345678
    bytes.extend_from_slice(&[0x48, 0x83, 0xC0, 0x02]); // 0x05: add rax, 2
    bytes.extend_from_slice(&[0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00]); // 0x09: mov rax, 1
    bytes.extend_from_slice(&[0x48, 0x01, 0xC3]); // 0x10: add rbx, rax
    bytes.push(0xC3); // 0x13: ret
    bytes.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]); // 0x14: call -> 0x19
    bytes.extend_from_slice(&[0xEB, 0x00]); // 0x19: jmp -> 0x1b
    bytes.push(0x90); // 0x1b: nop
    std::fs::write(&binary, &bytes).unwrap();

    let events = run_json(&format!(
        "open {}; isearch x86-64 imm 0x12345678; isearch x86-64 seq mov eax, 0x12345678 | add rax, 2 | mov rax, 1; isearch x86-64 reg rax write; isearch x86-64 target 0x19 call; isearch x86-64 target 0x1b branch",
        binary.display()
    ));
    assert!(events.iter().all(|event| event["ok"] == true), "{events:#?}");

    let imm = &events[1];
    assert_eq!(imm["command"], "isearch");
    assert_eq!(imm["arch"], "x86-64");
    assert_eq!(imm["results"].as_array().unwrap().len(), 1);
    assert_eq!(imm["results"][0]["address"], 0);
    assert_eq!(imm["results"][0]["text"], "mov eax, 0x12345678h");

    let seq = &events[2];
    let results = seq["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "{seq:#?}");
    assert_eq!(results[0]["address"], 0);
    assert!(results[0]["detail"].as_str().unwrap().contains("add rax, 2"));

    let reg = &events[3];
    let write_addresses: Vec<u64> = reg["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hit| hit["address"].as_u64().unwrap())
        .collect();
    assert_eq!(write_addresses, vec![0x0, 0x5, 0x9]);

    let call = &events[4];
    assert_eq!(call["results"].as_array().unwrap().len(), 1);
    assert_eq!(call["results"][0]["address"], 0x14);
    assert!(call["results"][0]["detail"].as_str().unwrap().contains("call"));

    let branch = &events[5];
    assert_eq!(branch["results"].as_array().unwrap().len(), 1);
    assert_eq!(branch["results"][0]["address"], 0x19);

    let bad = run_json(&format!(
        "open {}; isearch x86-64 nonsense 1; isearch x86-64 imm 1 width=7",
        binary.display()
    ));
    assert_eq!(bad[1]["ok"], false);
    assert_eq!(bad[1]["command"], "isearch");
    assert_eq!(bad[2]["ok"], false);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn console_isearch_runs_across_architectures() {
    let dir = temp_dir("arch");
    let riscv = dir.join("riscv.bin");
    // li a0, 1 ; ret
    std::fs::write(&riscv, [0x13, 0x05, 0x10, 0x00, 0x82, 0x80]).unwrap();
    let events = run_json(&format!(
        "open {}; isearch riscv64 imm 1; isearch riscv64 seq li a0, 1 | ret",
        riscv.display()
    ));
    assert_eq!(events[1]["ok"], true);
    assert_eq!(events[1]["results"][0]["address"], 0);
    assert_eq!(events[2]["results"][0]["address"], 0);

    let wasm = dir.join("module.wasm");
    // i32.const 42 ; end
    std::fs::write(&wasm, [0x41, 0x2A, 0x0B]).unwrap();
    let events = run_json(&format!(
        "open {}; isearch wasm imm 42",
        wasm.display()
    ));
    assert_eq!(events[1]["results"][0]["address"], 0);
    let _ = std::fs::remove_dir_all(dir);
}
