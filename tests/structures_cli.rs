//! Console integration tests for user-defined binary structures (BIN-010).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binox-structures-{}-{}-{tag}",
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
fn console_loads_parses_and_persists_structures() {
    let dir = temp_dir("parse");
    let binary = dir.join("packet.bin");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    bytes.extend_from_slice(&5u16.to_le_bytes());
    bytes.extend_from_slice(&[1, 2, 3]);
    bytes.push(0); // alignment padding to offset 10
    bytes.extend_from_slice(&1.5f32.to_le_bytes());
    bytes.extend_from_slice(&24u16.to_le_bytes());
    bytes.push(0xFE); // -2 as i8
    // Two Entry { u8 id, u16 value } records at offsets 17..23.
    for (id, value) in [(0xA1u8, 0x1234u16), (0xB2, 0x5678)] {
        bytes.push(id);
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    // Padding byte at offset 23 and sentinel at the referenced offset 24.
    bytes.resize(24, 0);
    bytes.push(0x7F);
    bytes.resize(32, 0);
    // Big-endian two u16 values at offsets 28 and 30.
    bytes[28..30].copy_from_slice(&0x0102u16.to_be_bytes());
    bytes[30..32].copy_from_slice(&0x0304u16.to_be_bytes());
    std::fs::write(&binary, &bytes).unwrap();

    let defs = dir.join("defs.json");
    std::fs::write(
        &defs,
        r#"{
          "Packet": {
            "endian": "little",
            "structs": {
              "Entry": {
                "fields": [
                  {"name": "id", "type": "u8"},
                  {"name": "value", "type": "u16"}
                ]
              }
            },
            "fields": [
              {"name": "magic", "type": "u32"},
              {"name": "version", "type": "u16"},
              {"name": "flags", "type": "u8[3]"},
              {"name": "ratio", "type": "f32", "offset": 10},
              {"name": "target", "type": "pointer", "width": 2, "space": "file", "offset": 14},
              {"name": "count", "type": "i8", "offset": 16},
              {"name": "entries", "type": "Entry", "array": 2, "offset": 17}
            ]
          },
          "BigHeader": {
            "endian": "big",
            "fields": [
              {"name": "first", "type": "u16", "offset": 28},
              {"name": "second", "type": "u16", "offset": 30}
            ]
          }
        }"#,
    )
    .unwrap();

    let script = format!(
        "open {}; struct add {}; struct list; struct show Packet; struct show BigHeader",
        binary.display(),
        defs.display()
    );
    let events = run_json(&script);
    assert!(events.iter().all(|event| event["ok"] == true), "{events:#?}");

    let add = &events[1];
    assert_eq!(add["action"], "add");
    assert_eq!(add["changed"], true);
    let names = add["structures"].as_array().unwrap();
    assert!(names.contains(&Value::String("Packet".into())));
    assert!(names.contains(&Value::String("BigHeader".into())));

    let list = &events[2];
    let structures = list["structures"].as_array().unwrap();
    assert_eq!(structures.len(), 2);

    let packet = &events[3];
    assert_eq!(packet["name"], "Packet");
    assert_eq!(packet["endian"], "little");
    assert_eq!(packet["truncated"], false);
    let fields = packet["fields"].as_array().unwrap();
    assert_eq!(fields[0]["name"], "magic");
    assert_eq!(fields[0]["value"], 0x1122_3344u64);
    assert_eq!(fields[0]["offset"], 0);
    assert_eq!(fields[0]["size"], 4);
    assert_eq!(fields[1]["value"], 5);
    assert_eq!(fields[2]["children"].as_array().unwrap().len(), 3);
    assert_eq!(fields[2]["children"][2]["value"], 3);
    assert_eq!(fields[2]["children"][2]["offset"], 8);
    assert_eq!(fields[3]["value"], 1.5);
    assert_eq!(fields[4]["value"], 24);
    assert_eq!(fields[4]["reference"]["space"], "file");
    assert_eq!(fields[4]["reference"]["offset"], 24);
    assert_eq!(fields[5]["value"], -2);
    let entries = fields[6]["children"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1]["children"][0]["value"], 0xB2);
    assert_eq!(entries[1]["children"][1]["value"], 0x5678);
    assert_eq!(entries[1]["offset"], 20);

    let big = &events[4];
    assert_eq!(big["endian"], "big");
    assert_eq!(big["fields"][0]["value"], 0x0102);
    assert_eq!(big["fields"][1]["value"], 0x0304);

    // Definitions are persisted in the `<file>.binox.json` sidecar.
    let sidecar = dir.join("packet.bin.binox.json");
    let sidecar_text = std::fs::read_to_string(&sidecar).unwrap();
    let sidecar_json: Value = serde_json::from_str(&sidecar_text).unwrap();
    assert!(sidecar_json["structures"]["Packet"].is_object());
    assert!(sidecar_json["structures"]["BigHeader"].is_object());

    let events = run_json(&format!(
        "open {}; struct remove Packet; struct list",
        binary.display()
    ));
    assert_eq!(events[1]["removed"], true);
    let remaining = events[2]["structures"].as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["name"], "BigHeader");

    let events = run_json(&format!("open {}; struct clear", binary.display()));
    assert_eq!(events[1]["cleared"], true);
    let sidecar_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&sidecar).unwrap()).unwrap();
    assert!(sidecar_json["structures"].is_null());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn console_reports_bad_definitions_and_out_of_bounds_fields() {
    let dir = temp_dir("errors");
    let binary = dir.join("tiny.bin");
    std::fs::write(&binary, [1u8, 2, 3]).unwrap();
    let bad = dir.join("bad.json");
    std::fs::write(&bad, r#"{"name": "Broken", "fields": [{"name": "x"}]}"#).unwrap();

    let events = run_json(&format!(
        "open {}; struct add {}",
        binary.display(),
        bad.display()
    ));
    assert_eq!(events[1]["ok"], false);
    assert_eq!(events[1]["command"], "struct");
    assert!(events[1]["error"].as_str().unwrap().contains("type"));

    let good = dir.join("good.json");
    std::fs::write(
        &good,
        r#"{
          "Short": {
            "fields": [
              {"name": "head", "type": "u16"},
              {"name": "missing", "type": "u32"},
              {"name": "array", "type": "u8[4]", "offset": 1}
            ]
          }
        }"#,
    )
    .unwrap();
    let events = run_json(&format!(
        "open {}; struct add {}; struct show Short",
        binary.display(),
        good.display()
    ));
    assert_eq!(events[1]["ok"], true);
    let shown = &events[2];
    assert_eq!(shown["truncated"], true);
    let fields = shown["fields"].as_array().unwrap();
    assert_eq!(fields[0]["value"], 0x0201);
    assert_eq!(fields[1]["truncated"], true);
    assert_eq!(fields[1]["value"], Value::Null);
    assert!(fields[1]["error"].as_str().unwrap().contains("out of bounds"));
    assert_eq!(fields[2]["children"].as_array().unwrap().len(), 4);
    assert_eq!(fields[2]["children"][1]["value"], 3);
    assert_eq!(fields[2]["children"][2]["truncated"], true);
    let _ = std::fs::remove_dir_all(dir);
}
