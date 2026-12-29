//! Console integration tests for persistent analysis projects (BIN-018).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binox-project-{}-{}-{tag}",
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
fn console_project_survives_reopen_and_detects_modified_binary() {
    let dir = temp_dir("reopen");
    let binary = dir.join("code.bin");
    std::fs::write(&binary, [0x90, 0x90, 0xC3, 0x00]).unwrap();
    let def = dir.join("packet.json");
    std::fs::write(
        &def,
        r#"{"name":"Packet","fields":[{"name":"magic","type":"u32"}]}"#,
    )
    .unwrap();

    // First session creates the persistent project.
    let events = run_json(&format!(
        "open {}; function 0x0; struct add {}; project",
        binary.display(),
        def.display()
    ));
    assert_eq!(events[0]["project"]["state"], "missing", "{events:#?}");
    assert_eq!(events[1]["ok"], true);
    assert_eq!(events[2]["ok"], true);
    let project = &events[3];
    assert_eq!(project["ok"], true);
    assert_eq!(project["status"], "matched");
    assert_eq!(project["applied"], true);
    assert_eq!(project["counts"]["functions"], 1);
    assert_eq!(project["counts"]["structures"], 1);
    assert_eq!(project["fingerprint"]["algorithm"], "sha256");

    // Closing and reopening in a new process restores structures/functions.
    let events = run_json(&format!(
        "open {}; project; struct list",
        binary.display()
    ));
    assert_eq!(events[0]["project"]["state"], "matched", "{events:#?}");
    assert_eq!(events[1]["status"], "matched");
    assert_eq!(events[1]["counts"]["functions"], 1);
    assert_eq!(events[1]["counts"]["structures"], 1);
    let structures = events[2]["structures"].as_array().unwrap();
    assert_eq!(structures.len(), 1);
    assert_eq!(structures[0]["name"], "Packet");

    // Modifying the underlying binary invalidates the project. The sidecar is
    // still there, but its stale addresses are withheld rather than applied.
    std::fs::write(&binary, [0x90, 0x90, 0xC3, 0x01]).unwrap();
    let events = run_json(&format!(
        "open {}; project; struct list",
        binary.display()
    ));
    assert_eq!(events[0]["project"]["state"], "mismatch", "{events:#?}");
    assert_eq!(events[0]["project"]["mismatch"], true);
    assert_eq!(events[0]["project"]["applied"], false);
    assert!(events[0]["project"]["warning"]
        .as_str()
        .unwrap()
        .contains("different binary"));

    let project = &events[1];
    assert_eq!(project["status"], "mismatch");
    assert_eq!(project["applied"], false);
    assert_eq!(project["mismatch"], true);
    assert_eq!(project["counts"]["functions"], 0);
    assert_eq!(project["counts"]["structures"], 0);
    assert!(project["expected_fingerprint"].is_object());
    assert!(project["actual_fingerprint"].is_object());
    assert_ne!(
        project["expected_fingerprint"]["digest"],
        project["actual_fingerprint"]["digest"]
    );
    let structures = events[2]["structures"].as_array().unwrap();
    assert!(structures.is_empty(), "{structures:#?}");

    // Editing/reading the sidecar did not overwrite the original project.
    let sidecar: Value = serde_json::from_str(
        &std::fs::read_to_string(binox_sidecar(&binary)).unwrap(),
    )
    .unwrap();
    assert!(sidecar["structures"]["Packet"].is_object());

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn console_project_reports_legacy_and_invalid_sidecars() {
    let dir = temp_dir("status");
    let binary = dir.join("data.bin");
    std::fs::write(&binary, [1u8, 2, 3, 4]).unwrap();
    let sidecar = binox_sidecar(&binary);

    std::fs::write(&sidecar, r#"{"labels":{"4096":"legacy"}}"#).unwrap();
    let events = run_json(&format!("open {}; project", binary.display()));
    assert_eq!(events[0]["project"]["state"], "legacy");
    assert_eq!(events[0]["project"]["applied"], true);
    assert_eq!(events[1]["status"], "legacy");
    assert_eq!(events[1]["counts"]["labels"], 1);
    assert!(events[1]["warning"].as_str().unwrap().contains("fingerprint"));

    std::fs::write(&sidecar, "{ not json").unwrap();
    let events = run_json(&format!("open {}; project", binary.display()));
    assert_eq!(events[0]["project"]["state"], "invalid");
    assert_eq!(events[0]["project"]["applied"], false);
    assert_eq!(events[1]["status"], "invalid");
    assert_eq!(events[1]["counts"]["labels"], 0);

    let _ = std::fs::remove_dir_all(dir);
}

fn binox_sidecar(binary: &std::path::Path) -> PathBuf {
    let mut name = binary.file_name().unwrap().to_os_string();
    name.push(".binox.json");
    binary.with_file_name(name)
}
