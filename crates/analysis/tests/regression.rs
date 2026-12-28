//! Architecture-wide analysis regression fixtures (BIN-008).
//!
//! Fixtures are decoded by `inst-decoders` and analysed purely through the
//! public analysis API. Expected snapshots record instructions, resolved
//! targets, CFGs, function boundaries and constants so regressions in any
//! architecture or decoder are visible without touching UI code.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use inst_analysis::{
    analyze_program, build_cfg, classify_sequence, resolve_sequence, Category, FunctionOrigin,
};
use inst_decoders::{DecoderArch, disassemble};
use inst_model::{Address, ControlFlow, Instruction, Target};
use serde_json::{Value, json};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn parse_arch(name: &str) -> DecoderArch {
    match name {
        "x86_16" => DecoderArch::X86_16,
        "x86_32" => DecoderArch::X86_32,
        "x86_64" => DecoderArch::X86_64,
        "arm" => DecoderArch::Arm,
        "thumb" => DecoderArch::Thumb,
        "arm64" => DecoderArch::Arm64,
        "riscv32" => DecoderArch::RiscV32,
        "riscv64" => DecoderArch::RiscV64,
        "clr" => DecoderArch::Clr,
        "jvm" => DecoderArch::Jvm,
        "wasm" => DecoderArch::Wasm,
        other => panic!("unknown fixture architecture {other}"),
    }
}

fn parse_address(kind: &str, base: u64) -> Address {
    match kind {
        "virtual" => Address::Virtual(base),
        "file" => Address::FileOffset(base),
        "method" => Address::MethodOffset(u32::try_from(base).expect("method base fits u32")),
        other => panic!("unknown address kind {other}"),
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len() % 2 == 0, "fixture hex must have even length");
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("valid hex"))
        .collect()
}

fn hex(value: u64) -> String {
    format!("{value:#x}")
}

fn addr_label(address: Address) -> String {
    match address {
        Address::Virtual(value) => format!("virtual:{}", hex(value)),
        Address::FileOffset(value) => format!("file:{}", hex(value)),
        Address::MethodOffset(value) => format!("method:{}", hex(value as u64)),
    }
}

fn target_label(target: Target) -> Value {
    match target {
        Target::Direct(address) => json!({"kind": "direct", "address": addr_label(address)}),
        Target::Relative(displacement) => json!({"kind": "relative", "displacement": displacement}),
        Target::Indirect => json!({"kind": "indirect"}),
        Target::Unknown => json!({"kind": "unknown"}),
    }
}

fn flow_snapshot(instruction: &Instruction) -> Value {
    let (kind, target) = match &instruction.control_flow {
        ControlFlow::Sequential => ("sequential", Value::Null),
        ControlFlow::Branch { target, condition } => {
            let resolved = instruction.resolved_target(*target);
            (
                if matches!(condition, inst_model::Condition::Conditional) {
                    "conditional-branch"
                } else {
                    "branch"
                },
                json!({
                    "target": target_label(*target),
                    "resolved": resolved.map(addr_label),
                }),
            )
        }
        ControlFlow::Call { target } => (
            "call",
            json!({
                "target": target_label(*target),
                "resolved": instruction.resolved_target(*target).map(addr_label),
            }),
        ),
        ControlFlow::Return => ("return", Value::Null),
        ControlFlow::IndirectBranch { target } => (
            "indirect-branch",
            json!({
                "target": target_label(*target),
                "resolved": instruction.resolved_target(*target).map(addr_label),
            }),
        ),
        ControlFlow::Trap => ("trap", Value::Null),
        ControlFlow::Syscall => ("syscall", Value::Null),
    };
    json!({"kind": kind, "target": target})
}

fn snapshot_instructions(instructions: &[Instruction]) -> Value {
    Value::Array(
        instructions
            .iter()
            .map(|instruction| {
                json!({
                    "address": addr_label(instruction.address),
                    "size": instruction.size,
                    "iset": format!("{:?}", instruction.iset),
                    "mnemonic": instruction.mnemonic.as_str(),
                    "flow": flow_snapshot(instruction),
                    "constants": resolve_sequence(std::slice::from_ref(instruction))
                        .first()
                        .map(|(_, constants)| constants.iter().map(|constant| json!({
                            "value": hex(constant.value),
                            "source": format!("{:?}", constant.source),
                            "operand_index": constant.operand_index,
                            "signed": constant.signed,
                        })).collect::<Vec<_>>())
                        .unwrap_or_default(),
                })
            })
            .collect(),
    )
}

fn cfg_snapshot(instructions: &[Instruction]) -> Value {
    let cfg = build_cfg(instructions);
    json!({
        "blocks": cfg.blocks.iter().map(|block| json!({
            "id": block.id,
            "start": addr_label(block.start),
            "end": addr_label(block.end),
            "instructions": [block.instructions.start, block.instructions.end],
            "successors": block.successors,
            "predecessors": block.predecessors,
            "indirect_successor": block.has_indirect_successor,
        })).collect::<Vec<_>>(),
        "edges": cfg.edges.iter().map(|edge| json!({
            "from": edge.from,
            "to": edge.to,
            "kind": format!("{:?}", edge.kind),
        })).collect::<Vec<_>>(),
        "calls": cfg.calls.iter().map(|call| json!({
            "block": call.block,
            "address": addr_label(call.address),
            "target": instruction_resolved_for_call(instructions, call.address, call.target),
            "target_block": call.target_block,
        })).collect::<Vec<_>>(),
    })
}

fn instruction_resolved_for_call(
    instructions: &[Instruction],
    address: Address,
    target: Target,
) -> Value {
    let resolved = instructions
        .iter()
        .find(|instruction| instruction.address == address)
        .and_then(|instruction| instruction.resolved_target(target));
    json!({
        "target": target_label(target),
        "resolved": resolved.map(addr_label),
    })
}

fn functions_snapshot(instructions: &[Instruction]) -> Value {
    let summary = analyze_program(instructions);
    let graph = &summary.call_graph;
    json!({
        "functions": graph.functions.iter().map(|function| json!({
            "id": function.id,
            "name": function.name,
            "start": hex(function.start),
            "end": hex(function.end),
            "instruction_count": function.instruction_count,
            "origin": function.origin.as_str(),
            "confidence": function.confidence,
            "candidate_origins": function.candidate_origins.iter()
                .map(|origin| FunctionOrigin::as_str(*origin))
                .collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "callers": graph.callers.iter().map(|(to, from)| json!({"to": to, "from": from})).collect::<Vec<_>>(),
        "callees": graph.callees.iter().map(|(from, to)| json!({"from": from, "to": to})).collect::<Vec<_>>(),
        "external_calls": graph.external_calls.iter().map(|edge| json!({
            "from": hex(edge.from),
            "to": edge.to.map(hex),
            "kind": format!("{:?}", edge.kind),
        })).collect::<Vec<_>>(),
    })
}

fn categorize(categories: &BTreeMap<Category, usize>) -> Value {
    let mut entries: Vec<_> = categories
        .iter()
        .map(|(category, count)| (format!("{category:?}"), *count))
        .collect();
    entries.sort();
    json!(entries.into_iter().collect::<BTreeMap<_, _>>())
}

fn snapshot_case(case: &Value) -> Value {
    let name = case["name"].as_str().expect("fixture name");
    let arch_name = case["arch"].as_str().expect("fixture arch");
    let arch = parse_arch(arch_name);
    let address = parse_address(
        case["address"].as_str().expect("fixture address kind"),
        case["base"].as_u64().expect("fixture base"),
    );
    let bytes = decode_hex(case["bytes"].as_str().expect("fixture bytes"));
    let max_instructions = case["max_instructions"].as_u64().unwrap_or(64) as usize;

    let decoded = disassemble(arch, &bytes, address, max_instructions);
    let mut snapshot = match decoded {
        Ok(instructions) => {
            let summary = analyze_program(&instructions);
            json!({
                "name": name,
                "arch": arch_name,
                "ok": true,
                "instructions": snapshot_instructions(&instructions),
                "targets": resolve_sequence(&instructions).iter().map(|(address, constants)| json!({
                    "address": instruction_addr(*address, &instructions),
                    "constants": constants.iter().map(|constant| json!({
                        "value": hex(constant.value),
                        "source": format!("{:?}", constant.source),
                        "operand_index": constant.operand_index,
                        "signed": constant.signed,
                    })).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "cfg": cfg_snapshot(&instructions),
                "functions": functions_snapshot(&instructions),
                "stack_depth": summary.stack_state.depth,
                "categories": categorize(&classify_sequence(&instructions)),
            })
        }
        Err(error) => json!({
            "name": name,
            "arch": arch_name,
            "ok": false,
            "decode_error": error,
        }),
    };
    if let Some(object) = snapshot.as_object_mut() {
        object.insert(
            "malformed".into(),
            json!(case["malformed"].as_bool().unwrap_or(false)),
        );
    }
    snapshot
}

fn instruction_addr(value: u64, instructions: &[Instruction]) -> String {
    instructions
        .iter()
        .find(|instruction| match instruction.address {
            Address::Virtual(v) | Address::FileOffset(v) => v == value,
            Address::MethodOffset(v) => v as u64 == value,
        })
        .map(|instruction| addr_label(instruction.address))
        .unwrap_or_else(|| hex(value))
}

#[test]
fn architecture_fixtures_match_expected_snapshots() {
    let cases_path = fixtures_dir().join("analysis_cases.json");
    let expected_path = fixtures_dir().join("analysis_snapshots.json");
    let cases_text = fs::read_to_string(&cases_path)
        .unwrap_or_else(|err| panic!("read {}: {err}", cases_path.display()));
    let cases: Vec<Value> =
        serde_json::from_str(&cases_text).expect("analysis_cases.json is valid JSON");

    let snapshots: Vec<Value> = cases.iter().map(snapshot_case).collect();
    let rendered = serde_json::to_string_pretty(&snapshots).expect("serialize snapshots") + "\n";

    if std::env::var_os("BINOX_BLESS_FIXTURES").is_some() {
        fs::write(&expected_path, rendered).expect("write snapshot fixture");
        return;
    }

    let expected_text = fs::read_to_string(&expected_path)
        .unwrap_or_else(|err| panic!("read {}: {err}", expected_path.display()));
    let expected: Vec<Value> =
        serde_json::from_str(&expected_text).expect("analysis_snapshots.json is valid JSON");
    assert_eq!(
        expected.len(),
        snapshots.len(),
        "fixture snapshot count changed; bless with BINOX_BLESS_FIXTURES=1 cargo test -p inst-analysis --test regression"
    );
    for (index, (actual, expected)) in snapshots.iter().zip(expected.iter()).enumerate() {
        assert_eq!(
            actual, expected,
            "fixture {} ({}) drifted from expected analysis snapshot",
            index,
            actual["name"].as_str().unwrap_or("?")
        );
    }
}

#[test]
fn every_supported_architecture_is_covered_and_deterministic() {
    let cases_text = fs::read_to_string(fixtures_dir().join("analysis_cases.json")).unwrap();
    let cases: Vec<Value> = serde_json::from_str(&cases_text).unwrap();
    let archs: Vec<&str> = cases
        .iter()
        .filter(|case| !case["malformed"].as_bool().unwrap_or(false))
        .map(|case| case["arch"].as_str().unwrap())
        .collect();
    for arch in [
        "x86_16", "x86_32", "x86_64", "arm", "thumb", "arm64", "riscv32", "riscv64", "clr", "jvm",
        "wasm",
    ] {
        assert!(archs.contains(&arch), "missing analysis fixture for {arch}");
    }
    for case in &cases {
        let first = snapshot_case(case);
        let second = snapshot_case(case);
        assert_eq!(first, second, "fixture {} is not deterministic", case["name"]);
        if case["malformed"].as_bool().unwrap_or(false) {
            // Malformed inputs must terminate cleanly with either a decoder
            // error or a deterministic (possibly illegal) decode.
            assert_eq!(first["malformed"], json!(true));
        }
    }
}
