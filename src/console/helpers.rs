use super::*;

pub(super) fn emit_json(value: Value) {
    println!("{value}");
}

pub(super) fn print_parsed_field(field: &crate::structures::ParsedField, depth: usize) {
    let indent = "  ".repeat(depth);
    let mut line = format!(
        "{indent}{:#010x} {:>4}  {:<14} {:<24} = {}",
        field.offset, field.size, field.type_name, field.name, field.display
    );
    if let Some(reference) = &field.reference {
        match reference.resolved_offset {
            Some(offset) => {
                line.push_str(&format!(
                    " -> {} {}",
                    reference.space.label(),
                    crate::util::hex_offset(offset)
                ));
            }
            None => {
                line.push_str(&format!(" -> {} (unresolved)", reference.space.label()));
            }
        }
    }
    if field.truncated {
        line.push_str(" [truncated]");
    }
    if let Some(error) = &field.error {
        line.push_str(&format!(" ({error})"));
    }
    println!("{line}");
    for child in &field.children {
        print_parsed_field(child, depth + 1);
    }
}

pub(super) fn symbol_kind_label(kind: binary::SymbolKind) -> &'static str {
    match kind {
        binary::SymbolKind::Function => "function",
        binary::SymbolKind::Object => "object",
        binary::SymbolKind::Other => "other",
    }
}

pub(super) fn constant_source_label(source: inst_analysis::ConstantSource) -> &'static str {
    match source {
        inst_analysis::ConstantSource::Immediate => "immediate",
        inst_analysis::ConstantSource::BranchTarget => "branch-target",
        inst_analysis::ConstantSource::MemoryPcRelative => "pc-relative",
        inst_analysis::ConstantSource::MemoryAbsolute => "absolute",
        inst_analysis::ConstantSource::Metadata => "metadata",
    }
}

pub(super) fn reference_kind_label(kind: ReferenceKind) -> &'static str {
    match kind {
        ReferenceKind::BranchTarget => "branch",
        ReferenceKind::CallTarget => "call",
        ReferenceKind::MemoryAddress => "memory",
        ReferenceKind::Constant => "constant",
        ReferenceKind::String => "string",
        ReferenceKind::Metadata => "metadata",
    }
}

pub(super) fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn pdb_summary_json(pdb: &binary::pdb::PdbInfo) -> Value {
    json!({
        "kind": match pdb.kind {
            binary::pdb::PdbKind::Portable => "portable",
            binary::pdb::PdbKind::Native => "native",
        },
        "documents": pdb.documents.len(),
        "methods": pdb.methods.len(),
        "sections": pdb.sections.len(),
    })
}

pub(super) fn dex_summary_json(dex: &binary::dex::DexInfo) -> Value {
    json!({
        "version": dex.version,
        "classes": dex.classes.len(),
        "methods": dex.methods.len(),
        "strings": dex.strings.len(),
        "types": dex.types.len(),
        "fields": dex.fields.len(),
        "protos": dex.protos.len(),
        "method_references": dex.method_references.len(),
        "class_names": dex.classes.iter().map(|class| class.name.clone()).collect::<Vec<_>>(),
        "method_names": dex.methods.iter().map(|method| method.name.clone()).collect::<Vec<_>>(),
    })
}

pub(super) fn manifest_json(manifest: &binary::axml::AndroidManifest) -> Value {
    json!({
        "package": manifest.package,
        "version_code": manifest.version_code,
        "version_name": manifest.version_name,
        "min_sdk": manifest.min_sdk,
        "target_sdk": manifest.target_sdk,
        "compile_sdk": manifest.compile_sdk,
        "application_name": manifest.application_name,
        "application_label": manifest.application_label,
        "permissions": manifest.permissions,
        "activities": manifest.activities,
        "services": manifest.services,
        "receivers": manifest.receivers,
        "providers": manifest.providers,
    })
}

pub(super) fn apk_summary_json(apk: &binary::apk::ApkInfo) -> Value {
    json!({
        "entries": apk.entries.len(),
        "dex_entries": apk.dexes.len(),
        "methods": apk.total_methods(),
        "manifest": apk.manifest.as_ref().map(manifest_json),
        "entry_list": apk.entries.iter().map(|entry| json!({
            "name": entry.name,
            "compression": if entry.compression == 0 { "stored" } else { "deflate" },
            "compressed_size": entry.compressed_size,
            "uncompressed_size": entry.uncompressed_size,
            "dex": entry.is_dex(),
            "manifest": entry.is_manifest(),
            "directory": entry.is_directory,
        })).collect::<Vec<_>>(),
        "dexes": apk.dexes.iter().map(|member| {
            let mut value = dex_summary_json(&member.dex);
            if let Some(object) = value.as_object_mut() {
                object.insert("name".into(), json!(member.name));
                object.insert("stored".into(), json!(member.stored));
                object.insert("data_offset".into(), json!(member.data_offset));
            }
            value
        }).collect::<Vec<_>>(),
    })
}

pub(super) fn print_dex_summary(dex: &binary::dex::DexInfo) {
    println!(
        "dex: version {} · {} classes · {} methods · {} strings · {} types · {} fields",
        dex.version,
        dex.classes.len(),
        dex.methods.len(),
        dex.strings.len(),
        dex.types.len(),
        dex.fields.len(),
    );
    for class in dex.classes.iter().take(24) {
        println!("  class {} ({} methods)", class.name, class.methods.len());
    }
    if dex.classes.len() > 24 {
        println!("  … {} more classes", dex.classes.len() - 24);
    }
    for method in dex.methods.iter().take(32) {
        if method.has_code() {
            println!(
                "  method {} @ {:#x} ({} bytes)",
                method.name,
                method.code_offset,
                method.code.len()
            );
        } else {
            println!("  method {} (no code)", method.name);
        }
    }
    if dex.methods.len() > 32 {
        println!("  … {} more methods", dex.methods.len() - 32);
    }
}

pub(super) fn print_manifest(manifest: &binary::axml::AndroidManifest) {
    if let Some(package) = &manifest.package {
        println!("  package: {package}");
    }
    if manifest.version_name.is_some() || manifest.version_code.is_some() {
        let version = manifest.version_name.as_deref().unwrap_or("?");
        match manifest.version_code {
            Some(code) => println!("  version: {version} ({code})"),
            None => println!("  version: {version}"),
        }
    }
    if manifest.min_sdk.is_some() || manifest.target_sdk.is_some() {
        println!(
            "  sdk: min {} · target {}",
            manifest
                .min_sdk
                .map(|value| value.to_string())
                .unwrap_or_else(|| "?".into()),
            manifest
                .target_sdk
                .map(|value| value.to_string())
                .unwrap_or_else(|| "?".into()),
        );
    }
    if !manifest.permissions.is_empty() {
        println!("  permissions ({}):", manifest.permissions.len());
        for permission in manifest.permissions.iter().take(24) {
            println!("    {permission}");
        }
        if manifest.permissions.len() > 24 {
            println!("    … {} more", manifest.permissions.len() - 24);
        }
    }
    for (label, items) in [
        ("activities", &manifest.activities),
        ("services", &manifest.services),
        ("receivers", &manifest.receivers),
        ("providers", &manifest.providers),
    ] {
        if !items.is_empty() {
            println!("  {label} ({}):", items.len());
            for item in items.iter().take(24) {
                println!("    {item}");
            }
            if items.len() > 24 {
                println!("    … {} more", items.len() - 24);
            }
        }
    }
}

pub(super) fn print_apk_summary(apk: &binary::apk::ApkInfo) {
    println!(
        "apk: {} entries · {} DEX members · {} methods",
        apk.entries.len(),
        apk.dexes.len(),
        apk.total_methods(),
    );
    if let Some(manifest) = &apk.manifest {
        print_manifest(manifest);
    }
    for entry in apk.entries.iter().take(32) {
        let kind = if entry.is_manifest() {
            "manifest"
        } else if entry.is_dex() {
            "dex"
        } else if entry.is_directory {
            "dir"
        } else {
            "file"
        };
        let compression = if entry.compression == 0 {
            "stored"
        } else {
            "deflate"
        };
        println!(
            "  entry {:<8} {:<8} {:>9} bytes  {}",
            kind, compression, entry.uncompressed_size, entry.name
        );
    }
    if apk.entries.len() > 32 {
        println!("  … {} more entries", apk.entries.len() - 32);
    }
    for member in &apk.dexes {
        println!(
            "  dex {} ({}, {} classes, {} methods)",
            member.name,
            if member.stored { "stored" } else { "deflate" },
            member.dex.classes.len(),
            member.dex.methods.len()
        );
    }
}

pub(super) fn wasm_summary_json(wasm: &binary::wasm::WasmInfo) -> Value {
    let functions: Vec<Value> = wasm
        .functions
        .iter()
        .map(|function| {
            json!({
                "index": function.index,
                "name": function.name,
                "type_index": function.type_index,
                "imported": function.imported,
                "code_offset": function.code_offset,
                "code_size": function.code_size,
                "locals": function
                    .locals
                    .iter()
                    .map(|(count, value_type)| {
                        json!({"count": count, "type": value_type})
                    })
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let exports: Vec<Value> = wasm
        .exports
        .iter()
        .map(|export| {
            json!({
                "name": export.name,
                "kind": export.kind.label(),
                "index": export.index,
            })
        })
        .collect();
    json!({
        "module_name": wasm.module_name,
        "types": wasm.types.len(),
        "imported_functions": wasm.imported_function_count,
        "functions": functions,
        "exports": exports,
    })
}

pub(super) fn dwarf_summary_json(dwarf: &binary::dwarf::DwarfInfo) -> Value {
    json!({
        "files": dwarf.files.len(),
        "lines": dwarf.lines.len(),
        "functions": dwarf.functions.len(),
        "inlines": dwarf.inlines.len(),
        "source": dwarf.source,
    })
}

pub(super) fn print_dwarf_summary(dwarf: &binary::dwarf::DwarfInfo) {
    println!(
        "dwarf: {} files, {} lines, {} functions, {} inlines{}",
        dwarf.files.len(),
        dwarf.lines.len(),
        dwarf.functions.len(),
        dwarf.inlines.len(),
        dwarf
            .source
            .as_ref()
            .map(|source| format!(" (external: {source})"))
            .unwrap_or_default()
    );
}

pub(super) fn gopclntab_summary_json(go: &binary::gopclntab::GoPclntabInfo) -> Value {
    json!({
        "version": go.version.label(),
        "text_start": go.text_start,
        "files": go.files.len(),
        "lines": go.lines.len(),
        "functions": go.functions.len(),
    })
}

pub(super) fn print_gopclntab_summary(go: &binary::gopclntab::GoPclntabInfo) {
    println!(
        "go pclntab: {} · {} files, {} lines, {} functions",
        go.version.label(),
        go.files.len(),
        go.lines.len(),
        go.functions.len(),
    );
}

pub(super) fn source_location_json(location: &binary::dwarf::SourceLocation) -> Value {
    json!({
        "file": location.file,
        "line": location.line,
        "column": location.column,
    })
}

pub(super) fn dwarf_function_json(function: &binary::dwarf::DwarfFunction) -> Value {
    json!({
        "name": function.name,
        "linkage_name": function.linkage_name,
        "low_pc": function.low_pc,
        "high_pc": function.high_pc,
        "decl_file": function.decl_file,
        "decl_line": function.decl_line,
    })
}

pub(super) fn dwarf_inline_json(inline: &binary::dwarf::DwarfInline) -> Value {
    json!({
        "name": inline.name,
        "linkage_name": inline.linkage_name,
        "low_pc": inline.low_pc,
        "high_pc": inline.high_pc,
        "call_file": inline.call_file,
        "call_line": inline.call_line,
        "call_column": inline.call_column,
    })
}

pub(super) fn format_dwarf_function(function: &binary::dwarf::DwarfFunction) -> String {
    let mut text = format!(
        "{:#x}..{:#x} {}",
        function.low_pc, function.high_pc, function.name
    );
    if let Some(linkage) = function.linkage_name.as_deref()
        && linkage != function.name
    {
        text.push_str(&format!(" [{linkage}]"));
    }
    if let Some(file) = &function.decl_file {
        text.push_str(&format!(" @ {file}"));
        if let Some(line) = function.decl_line {
            text.push_str(&format!(":{line}"));
        }
    } else if let Some(line) = function.decl_line {
        text.push_str(&format!(" @ line {line}"));
    }
    text
}

pub(super) fn format_dwarf_inline(inline: &binary::dwarf::DwarfInline) -> String {
    let mut text = format!(
        "{:#x}..{:#x} {}",
        inline.low_pc, inline.high_pc, inline.name
    );
    if let Some(file) = &inline.call_file {
        text.push_str(&format!(" called at {file}"));
        if let Some(line) = inline.call_line {
            text.push_str(&format!(":{line}"));
        }
        if let Some(column) = inline.call_column {
            text.push_str(&format!(":{column}"));
        }
    } else if let Some(line) = inline.call_line {
        text.push_str(&format!(" called at line {line}"));
    }
    text
}

pub(super) fn sequence_point_json(
    pdb: &binary::pdb::PdbInfo,
    point: &binary::pdb::SequencePoint,
) -> Value {
    json!({
        "il_offset": point.il_offset,
        "document": point.document,
        "source": pdb.document_path(point.document),
        "start_line": point.start_line,
        "start_column": point.start_column,
        "end_line": point.end_line,
        "end_column": point.end_column,
        "hidden": point.hidden,
    })
}

pub(super) fn pdb_json(pdb: &binary::pdb::PdbInfo) -> Value {
    let documents: Vec<Value> = pdb
        .documents
        .iter()
        .enumerate()
        .map(|(index, document)| {
            json!({
                "row": index + 1,
                "path": document.path,
                "hash_algorithm": document.hash_algorithm,
                "hash": hex_bytes(&document.hash),
                "language": document.language,
            })
        })
        .collect();
    let methods: Vec<Value> = pdb
        .methods
        .iter()
        .map(|method| {
            json!({
                "method_index": method.method_index,
                "document": method.document,
                "document_path": pdb.document_path(method.document),
                "points": method
                    .points
                    .iter()
                    .map(|point| sequence_point_json(pdb, point))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let sections: Vec<Value> = pdb
        .sections
        .iter()
        .map(|section| {
            json!({
                "name": section.name,
                "address": section.address,
                "size": section.size,
                "executable": section.executable,
            })
        })
        .collect();
    json!({
        "kind": match pdb.kind {
            binary::pdb::PdbKind::Portable => "portable",
            binary::pdb::PdbKind::Native => "native",
        },
        "documents": documents,
        "methods": methods,
        "sections": sections,
    })
}

pub(super) fn function_json(function: &inst_analysis::Function) -> Value {
    json!({
        "id": function.id,
        "name": function.name,
        "start": function.start,
        "end": function.end,
        "instruction_count": function.instruction_count,
        "origin": function.origin.as_str(),
        "confidence": function.confidence,
        "candidate_origins": function
            .candidate_origins
            .iter()
            .map(|origin| origin.as_str())
            .collect::<Vec<_>>(),
    })
}

pub(super) fn jump_table_json(table: &inst_analysis::JumpTable) -> Value {
    json!({
        "branch": table.branch,
        "table": table.table,
        "entry_size": table.entry_size,
        "relative": table.relative,
        "targets": table.targets,
    })
}

pub(super) fn analysis_json(
    name: &str,
    base: u64,
    size: usize,
    instructions: &[inst_model::Instruction],
    focus: Option<u64>,
    symbol_names: &BTreeMap<u64, String>,
    dwarf: Option<&binary::dwarf::DwarfInfo>,
    hints: Option<&FunctionHints>,
    trace: Option<&crate::trace::TraceImport>,
) -> Value {
    let default_hints = FunctionHints::default();
    let coverage = trace.map(|trace| trace.coverage(instructions));
    let summary =
        analyze_program_with_hints(instructions, symbol_names, hints.unwrap_or(&default_hints));
    let categories: BTreeMap<String, usize> = summary
        .categories
        .iter()
        .map(|(category, count)| (format!("{category:?}"), *count))
        .collect();
    let functions: Vec<Value> = summary
        .functions()
        .iter()
        .map(|function| {
            let source = dwarf
                .and_then(|dwarf| dwarf.line_for(function.start))
                .map(binary::dwarf::LineEntry::location);
            json!({
                "id": function.id,
                "name": function.name,
                "start": function.start,
                "end": function.end,
                "instruction_count": function.instruction_count,
                "origin": function.origin.as_str(),
                "confidence": function.confidence,
                "candidate_origins": function
                    .candidate_origins
                    .iter()
                    .map(|origin| origin.as_str())
                    .collect::<Vec<_>>(),
                "callers": summary.call_graph.callers_of(function.id),
                "callees": summary.call_graph.callees_of(function.id),
                "source": source.as_ref().map(source_location_json),
            })
        })
        .collect();
    let external_calls: Vec<Value> = summary
        .call_graph
        .external_calls
        .iter()
        .map(|edge| {
            let target_name = match edge.to {
                Some(to) if edge.kind == inst_analysis::CallKind::Metadata => {
                    metadata_name_at(instructions, edge.from, to)
                }
                Some(to) => symbol_names.get(&to).cloned(),
                None => None,
            };
            json!({
                "from": edge.from,
                "to": edge.to,
                "target_name": target_name,
                "kind": match edge.kind {
                    inst_analysis::CallKind::Direct => "direct",
                    inst_analysis::CallKind::Indirect => "indirect",
                    inst_analysis::CallKind::Metadata => "metadata",
                },
            })
        })
        .collect();
    let mut constant_sources: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut constants = Vec::new();
    for (address, resolved) in &summary.constants {
        let mut seen: Vec<(u64, inst_analysis::ConstantSource)> = Vec::new();
        for constant in resolved {
            if seen.contains(&(constant.value, constant.source)) {
                continue;
            }
            seen.push((constant.value, constant.source));
            *constant_sources
                .entry(constant_source_label(constant.source))
                .or_insert(0) += 1;
            constants.push(json!({
                "address": address,
                "value": constant.value,
                "source": constant_source_label(constant.source),
                "operand_index": constant.operand_index,
                "signed": constant.signed,
            }));
        }
    }
    let cfg = build_cfg(instructions);
    let blocks: Vec<Value> = cfg
        .blocks
        .iter()
        .map(|block| {
            let execution_count = coverage.as_ref().map(|coverage| {
                coverage
                    .block_count_for_range(addr_value(block.start), addr_value(block.end))
                    .unwrap_or(0)
            });
            let mut value = json!({
                "id": block.id,
                "start": addr_value(block.start),
                "end": addr_value(block.end),
                "instructions": block.instructions.len(),
                "successors": block.successors,
                "predecessors": block.predecessors,
                "indirect": block.has_indirect_successor,
                "execution_state": execution_state_json(block.execution_state),
                "it_state": it_state_json(block.it_state),
            });
            if let Some(count) = execution_count
                && let Some(object) = value.as_object_mut()
            {
                object.insert("execution_count".into(), json!(count));
                object.insert("executed".into(), json!(count > 0));
            }
            value
        })
        .collect();
    let edges: Vec<Value> = cfg
        .edges
        .iter()
        .map(|edge| {
            json!({
                "from": edge.from,
                "to": edge.to,
                "kind": format!("{:?}", edge.kind),
                "target_state": execution_state_json(edge.target_state),
            })
        })
        .collect();
    let xrefs = build_xrefs(instructions);
    let mut xref_kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut xref_entries = Vec::new();
    for (_, refs) in xrefs.iter() {
        for reference in refs {
            *xref_kinds
                .entry(reference_kind_label(reference.kind))
                .or_insert(0) += 1;
            xref_entries.push(json!({
                "from": reference.from,
                "to": reference.to,
                "kind": reference_kind_label(reference.kind),
                "target_name": symbol_names.get(&reference.to),
            }));
        }
    }
    let memory_references: Vec<Value> = summary
        .memory
        .references
        .iter()
        .map(|reference| {
            json!({
                "instruction": reference.instruction,
                "address": reference.address,
                "function_id": reference.function_id,
                "function": reference.function_name,
                "access": operand_access_label(reference.access),
                "region": memory_region_json(reference.region),
                "confidence": reference.confidence.label(),
                "displacement": reference.displacement,
                "indexed": reference.indexed,
            })
        })
        .collect();
    let pointer_facts: Vec<Value> = summary
        .memory
        .pointers
        .iter()
        .map(|fact| {
            json!({
                "instruction": fact.instruction,
                "address": fact.address,
                "function_id": fact.function_id,
                "register": fact.register,
                "operation": format!("{:?}", fact.operation),
                "target": pointer_target_json(fact.value.target),
                "confidence": fact.value.confidence.label(),
            })
        })
        .collect();
    let pointer_arithmetic: Vec<Value> = summary
        .memory
        .arithmetic
        .iter()
        .map(|pattern| {
            json!({
                "instruction": pattern.instruction,
                "address": pattern.address,
                "function_id": pattern.function_id,
                "register": pattern.register,
                "operation": format!("{:?}", pattern.operation),
                "input": pointer_target_json(pattern.input.target),
                "offset": pattern.offset,
                "result": pattern.result.map(|value| pointer_target_json(value.target)),
                "confidence": pattern.confidence.label(),
            })
        })
        .collect();
    let structures: Vec<Value> = summary
        .memory
        .structures
        .iter()
        .map(|structure| {
            json!({
                "function_id": structure.function_id,
                "function": structure.function_name,
                "base": pointer_target_json(structure.base),
                "confidence": structure.confidence.label(),
                "fields": structure
                    .fields
                    .iter()
                    .map(|field| {
                        json!({
                            "offset": field.offset,
                            "instruction_indices": field.instruction_indices,
                            "addresses": field.addresses,
                        })
                    })
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let focus_function = focus.and_then(|address| {
        summary.functions().iter().find(|function| {
            address >= function.start && address <= function.end
        })
    }).map(|function| {
        let source = dwarf
            .and_then(|dwarf| dwarf.line_for(function.start))
            .map(binary::dwarf::LineEntry::location);
        json!({
            "id": function.id,
            "name": function.name,
            "start": function.start,
            "end": function.end,
            "instruction_count": function.instruction_count,
            "origin": function.origin.as_str(),
            "confidence": function.confidence,
            "callers": summary.call_graph.callers_of(function.id),
            "callees": summary.call_graph.callees_of(function.id),
            "source": source.as_ref().map(source_location_json),
            "external_calls": summary.call_graph.external_calls.iter()
                .filter(|edge| edge.from >= function.start && edge.from <= function.end)
                .map(|edge| json!({
                    "from": edge.from,
                    "to": edge.to,
                    "target_name": match edge.to {
                        Some(to) if edge.kind == inst_analysis::CallKind::Metadata => metadata_name_at(instructions, edge.from, to),
                        Some(to) => symbol_names.get(&to).cloned(),
                        None => None,
                    },
                    "kind": format!("{:?}", edge.kind),
                }))
                .collect::<Vec<_>>(),
        })
    });
    json!({
        "name": name,
        "base": base,
        "size": size,
        "focus": focus,
        "focus_function": focus_function,
        "instructions": instructions.len(),
        "categories": categories,
        "functions": functions,
        "external_calls": external_calls,
        "constants": constants,
        "constant_sources": constant_sources,
        "cfg": {
            "blocks": blocks,
            "edges": edges,
        },
        "xrefs": {
            "targets": xrefs.iter().count(),
            "by_kind": xref_kinds,
            "entries": xref_entries,
        },
        "stack": {
            "final_depth": summary.stack_state.depth,
            "unresolved": summary.stack_state.unresolved,
        },
        "memory": {
            "references": memory_references,
            "pointers": pointer_facts,
            "arithmetic": pointer_arithmetic,
            "structures": structures,
        },
        "trace": coverage.as_ref().map(trace_coverage_json),
    })
}

pub(super) fn operand_access_label(access: inst_model::OperandAccess) -> &'static str {
    if access == inst_model::OperandAccess::ADDRESS_ONLY {
        "address"
    } else if access.reads() && access.writes() {
        "read_write"
    } else if access.writes() {
        "write"
    } else if access.reads() {
        "read"
    } else {
        "none"
    }
}

pub(super) fn pointer_target_json(target: inst_analysis::PointerTarget) -> Value {
    match target {
        inst_analysis::PointerTarget::Stack { offset } => {
            json!({"kind": "stack", "offset": offset})
        }
        inst_analysis::PointerTarget::Global { address } => {
            json!({"kind": "global", "address": address})
        }
    }
}

pub(super) fn memory_region_json(region: inst_analysis::MemoryRegion) -> Value {
    match region {
        inst_analysis::MemoryRegion::Stack { offset } => {
            json!({"kind": "stack", "offset": offset})
        }
        inst_analysis::MemoryRegion::Global { address } => {
            json!({"kind": "global", "address": address})
        }
        inst_analysis::MemoryRegion::Indexed { base, offset } => json!({
            "kind": "indexed",
            "base": pointer_target_json(base),
            "offset": offset,
        }),
        inst_analysis::MemoryRegion::Unknown => json!({"kind": "unknown"}),
    }
}

pub(super) fn trace_coverage_json(coverage: &inst_analysis::TraceCoverage) -> Value {
    json!({
        "total_instructions": coverage.total_instructions,
        "executed_instructions": coverage.executed_instructions,
        "total_blocks": coverage.total_blocks,
        "executed_blocks": coverage.executed_blocks,
        "dynamic_instruction_count": coverage.dynamic_instruction_count,
        "matched_instruction_events": coverage.matched_instruction_events,
        "unmatched_instruction_events": coverage.unmatched_instruction_events,
        "matched_block_events": coverage.matched_block_events,
        "unmatched_block_events": coverage.unmatched_block_events,
        "blocks": coverage.blocks.iter().map(|block| json!({
            "id": block.block,
            "start": block.start,
            "end": block.end,
            "execution_count": block.count,
            "executed": block.count > 0,
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn execution_state_json(state: inst_model::ExecutionState) -> Value {
    let label = match state {
        inst_model::ExecutionState::Unknown => "Unknown",
        inst_model::ExecutionState::Arm => "Arm",
        inst_model::ExecutionState::Thumb => "Thumb",
    };
    json!(label)
}

pub(super) fn it_state_json(state: Option<inst_model::ItState>) -> Value {
    match state {
        Some(it) => json!({
            "condition": format!("{:?}", it.condition),
            "mask": it.mask,
        }),
        None => Value::Null,
    }
}

pub(super) fn parse_number(raw: &str) -> Option<u64> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u64>().ok()
    }
}

pub(super) fn format_sequence_point(
    pdb: &binary::pdb::PdbInfo,
    point: &binary::pdb::SequencePoint,
) -> String {
    if point.hidden {
        return format!("IL_{:04X} hidden", point.il_offset);
    }
    let path = pdb.document_path(point.document).unwrap_or("<unknown>");
    format!(
        "IL_{:04X} {}:{}:{}-{}:{}",
        point.il_offset,
        path,
        point.start_line,
        point.start_column,
        point.end_line,
        point.end_column
    )
}

pub(super) fn print_pdb_info(info: &binary::BinaryInfo) {
    let Some(pdb) = info.pdb.as_ref() else {
        println!("Not a PDB file");
        return;
    };
    match pdb.kind {
        binary::pdb::PdbKind::Portable => {
            println!(
                "== Portable PDB: {} documents, {} methods with debug info ==",
                pdb.documents.len(),
                pdb.methods.len()
            );
            for (index, document) in pdb.documents.iter().enumerate() {
                println!("  doc {}: {}", index + 1, document.path);
            }
            for method in pdb.methods.iter().take(64) {
                println!(
                    "  method {} (doc {}):",
                    method.method_index, method.document
                );
                for point in method.points.iter().take(32) {
                    println!("    {}", format_sequence_point(pdb, point));
                }
                if method.points.len() > 32 {
                    println!("    … {} more points", method.points.len() - 32);
                }
            }
            if pdb.methods.len() > 64 {
                println!("  … {} more methods", pdb.methods.len() - 64);
            }
        }
        binary::pdb::PdbKind::Native => {
            println!(
                "== Native PDB: {} sections, {} symbols ==",
                pdb.sections.len(),
                info.symbols.len()
            );
            for (index, section) in pdb.sections.iter().enumerate() {
                println!(
                    "  section {}: {} {:#x}..{:#x} {}",
                    index + 1,
                    section.name,
                    section.address,
                    section.address.saturating_add(section.size),
                    if section.executable { "code" } else { "data" }
                );
            }
            for symbol in info.symbols.iter().take(64) {
                println!(
                    "  {:#x} {:?} {} (size {})",
                    symbol.address,
                    symbol.kind,
                    symbol.display_name(),
                    symbol.size
                );
            }
            if info.symbols.len() > 64 {
                println!("  … {} more symbols", info.symbols.len() - 64);
            }
        }
    }
}

pub(super) fn addr_value(address: inst_model::Address) -> u64 {
    match address {
        inst_model::Address::Virtual(value) | inst_model::Address::FileOffset(value) => value,
        inst_model::Address::MethodOffset(value) => value as u64,
    }
}

pub(super) fn constant_summary(constant: &ResolvedConstant) -> String {
    let source = match constant.source {
        inst_analysis::ConstantSource::Immediate => "immediate",
        inst_analysis::ConstantSource::BranchTarget => "branch-target",
        inst_analysis::ConstantSource::MemoryPcRelative => "pc-relative",
        inst_analysis::ConstantSource::MemoryAbsolute => "absolute",
        inst_analysis::ConstantSource::Metadata => "metadata",
    };
    format!("{source}={:#x}", constant.value)
}

pub(super) fn resolve_tokens(
    instructions: &mut [inst_model::Instruction],
    token_names: &BTreeMap<u32, String>,
) {
    for instruction in instructions {
        let mut resolved: Vec<(u32, String)> = Vec::new();
        for entry in &mut instruction.operands {
            if let inst_model::Operand::MetadataRef(meta) = &mut entry.operand
                && meta.name.is_none()
                && let Some(name) = token_names.get(&meta.token)
            {
                meta.name = Some(name.as_str().into());
                resolved.push((meta.token, name.clone()));
            }
        }
        if resolved.is_empty() {
            continue;
        }
        let mut text = instruction.text();
        for (token, name) in resolved {
            text = replace_token_text(&text, &format!("0x{token:08X}"), &name);
            text = replace_token_text(&text, &format!("#{token}"), &name);
        }
        if let Some(new_text) = (!text.is_empty()).then_some(text) {
            inst_decoders::set_syntax(instruction, new_text);
        }
    }
}

/// Replace a metadata token reference in rendered syntax without matching a
/// longer decimal index (`#1` must not rewrite `#13`).
pub(super) fn replace_token_text(text: &str, needle: &str, replacement: &str) -> String {
    if !text.contains(needle) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(needle) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + needle.len()..];
        if needle.starts_with('#') && after.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            out.push_str(needle);
        } else {
            out.push_str(replacement);
        }
        rest = &rest[pos + needle.len()..];
    }
    out.push_str(rest);
    out
}

pub(super) fn metadata_name_at(
    instructions: &[inst_model::Instruction],
    address: u64,
    token: u64,
) -> Option<String> {
    instructions
        .iter()
        .find(|instruction| addr_value(instruction.address) == address)?
        .operands
        .iter()
        .find_map(|entry| match &entry.operand {
            inst_model::Operand::MetadataRef(meta)
                if meta.token as u64 == token && meta.name.is_some() =>
            {
                meta.name.as_ref().map(|name| name.to_string())
            }
            _ => None,
        })
}

pub(super) fn print_analysis(
    name: &str,
    base: u64,
    size: usize,
    instructions: &[inst_model::Instruction],
    focus: Option<u64>,
    symbol_names: &BTreeMap<u64, String>,
    dwarf: Option<&binary::dwarf::DwarfInfo>,
    hints: Option<&FunctionHints>,
    trace: Option<&crate::trace::TraceImport>,
) {
    println!(
        "== {name} @ {:#x} ({size} bytes, {} instructions) ==",
        base,
        instructions.len()
    );
    let default_hints = FunctionHints::default();
    let coverage = trace.map(|trace| trace.coverage(instructions));
    let summary =
        analyze_program_with_hints(instructions, symbol_names, hints.unwrap_or(&default_hints));
    let categories: Vec<String> = summary
        .categories
        .iter()
        .map(|(category, count)| format!("{category:?}={count}"))
        .collect();
    println!("categories: {}", categories.join(" "));
    if let Some(coverage) = coverage.as_ref() {
        println!(
            "trace: {}/{} instructions executed, {}/{} blocks executed, {} dynamic instruction hits",
            coverage.executed_instructions,
            coverage.total_instructions,
            coverage.executed_blocks,
            coverage.total_blocks,
            coverage.dynamic_instruction_count,
        );
        if coverage.matched_instruction_events < trace.map_or(0, |t| t.summary.instruction_events) {
            println!(
                "  mapped instruction events not in this slice: {} (unmatched in slice: {})",
                trace
                    .map_or(0, |t| t.summary.instruction_events)
                    .saturating_sub(coverage.matched_instruction_events),
                coverage.unmatched_instruction_events,
            );
        }
    }

    let functions = summary.functions();
    let names: BTreeMap<u64, &str> = functions
        .iter()
        .map(|function| (function.id, function.name.as_str()))
        .collect();
    let focus_function = focus.and_then(|address| {
        functions
            .iter()
            .find(|function| address >= function.start && address <= function.end)
    });
    let focus_range = focus_function.map(|function| (function.start, function.end));
    if let Some(function) = focus_function {
        let callers = summary.call_graph.callers_of(function.id);
        let callees = summary.call_graph.callees_of(function.id);
        println!(
            "focus: [{}] {} {:#x}..{:#x} ({} insns) callers={:?} callees={:?}",
            function.id,
            function.name,
            function.start,
            function.end,
            function.instruction_count,
            callers
                .iter()
                .map(|id| names.get(id).copied().unwrap_or("?"))
                .collect::<Vec<_>>(),
            callees
                .iter()
                .map(|id| names.get(id).copied().unwrap_or("?"))
                .collect::<Vec<_>>(),
        );
    }
    println!("functions ({}):", functions.len());
    let shown_functions: Vec<_> = match focus_function {
        Some(_) => functions
            .iter()
            .filter(|function| {
                focus_range
                    .is_some_and(|(start, end)| function.start >= start && function.end <= end)
                    || focus
                        .is_some_and(|address| address >= function.start && address <= function.end)
            })
            .collect(),
        None => functions.iter().take(64).collect(),
    };
    for function in &shown_functions {
        let callers = summary.call_graph.callers_of(function.id);
        let callees = summary.call_graph.callees_of(function.id);
        let source = dwarf
            .and_then(|dwarf| dwarf.line_for(function.start))
            .map(|line| format!(" @ {}:{}", line.file, line.line))
            .unwrap_or_default();
        println!(
            "  [{}] {} {:#x}..{:#x} ({} insns) [{} {}%] callers={:?} callees={:?}{source}",
            function.id,
            function.name,
            function.start,
            function.end,
            function.instruction_count,
            function.origin.as_str(),
            function.confidence,
            callers
                .iter()
                .map(|id| names.get(id).copied().unwrap_or("?"))
                .collect::<Vec<_>>(),
            callees
                .iter()
                .map(|id| names.get(id).copied().unwrap_or("?"))
                .collect::<Vec<_>>(),
        );
    }
    if focus_function.is_none() && functions.len() > shown_functions.len() {
        println!(
            "  … {} more functions (pass an address as third arg to focus)",
            functions.len() - shown_functions.len()
        );
    }
    let in_focus =
        |address: u64| focus_range.is_none_or(|(start, end)| address >= start && address <= end);
    let external: Vec<_> = summary
        .call_graph
        .external_calls
        .iter()
        .filter(|edge| in_focus(edge.from))
        .collect();
    if !external.is_empty() {
        println!("external calls ({}):", external.len());
        for edge in external.iter().take(16) {
            match edge.to {
                Some(to) => {
                    let name = if edge.kind == inst_analysis::CallKind::Metadata {
                        metadata_name_at(instructions, edge.from, to).map(|name| format!("{name} "))
                    } else {
                        symbol_names.get(&to).map(|name| format!("{name} "))
                    };
                    println!(
                        "  from {:#x} -> {}{to:#x} ({:?})",
                        edge.from,
                        name.unwrap_or_default(),
                        edge.kind
                    );
                }
                None => println!("  from {:#x} -> indirect ({:?})", edge.from, edge.kind),
            }
        }
    }

    let mut by_source: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (address, constants) in &summary.constants {
        if !in_focus(*address) {
            continue;
        }
        let mut seen: Vec<(u64, inst_analysis::ConstantSource)> = Vec::new();
        for constant in constants {
            if seen.contains(&(constant.value, constant.source)) {
                continue;
            }
            seen.push((constant.value, constant.source));
            let key = match constant.source {
                inst_analysis::ConstantSource::Immediate => "immediate",
                inst_analysis::ConstantSource::BranchTarget => "branch-target",
                inst_analysis::ConstantSource::MemoryPcRelative => "pc-relative",
                inst_analysis::ConstantSource::MemoryAbsolute => "absolute",
                inst_analysis::ConstantSource::Metadata => "metadata",
            };
            *by_source.entry(key).or_insert(0) += 1;
        }
    }
    println!(
        "constants: {}",
        if by_source.is_empty() {
            "none".to_string()
        } else {
            by_source
                .iter()
                .map(|(source, count)| format!("{source}={count}"))
                .collect::<Vec<_>>()
                .join(" ")
        }
    );
    let mut shown = 0usize;
    for (address, constants) in &summary.constants {
        if !in_focus(*address) {
            continue;
        }
        let mut seen: Vec<(u64, inst_analysis::ConstantSource)> = Vec::new();
        for constant in constants {
            if seen.contains(&(constant.value, constant.source)) {
                continue;
            }
            seen.push((constant.value, constant.source));
            if shown >= 16 {
                break;
            }
            println!("  {:#x}: {}", address, constant_summary(constant));
            shown += 1;
        }
    }

    let cfg = build_cfg(instructions);
    println!(
        "cfg: {} blocks, {} edges",
        cfg.blocks.len(),
        cfg.edges.len()
    );
    let blocks: Vec<_> = cfg
        .blocks
        .iter()
        .filter(|block| in_focus(addr_value(block.start)))
        .collect();
    for block in blocks.iter().take(40) {
        let description = |ids: &[BlockId]| {
            if ids.is_empty() {
                "-".to_string()
            } else {
                ids.iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            }
        };
        let trace_label = coverage
            .as_ref()
            .map(|coverage| {
                let count = coverage
                    .block_count_for_range(addr_value(block.start), addr_value(block.end))
                    .unwrap_or(0);
                if count > 0 {
                    format!(" · executed {count}x")
                } else {
                    " · not executed".to_string()
                }
            })
            .unwrap_or_default();
        println!(
            "  #{} {:#x}..{:#x} ({} insns) succ=[{}] pred=[{}]{}{trace_label}",
            block.id,
            addr_value(block.start),
            addr_value(block.end),
            block.instructions.len(),
            description(&block.successors),
            description(&block.predecessors),
            if block.has_indirect_successor {
                " indirect"
            } else {
                ""
            },
        );
    }
    if blocks.len() > 40 {
        println!("  … {} more blocks", blocks.len() - 40);
    }

    let xrefs = build_xrefs(instructions);
    let mut kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (_, refs) in xrefs.iter() {
        for reference in refs.iter().filter(|reference| in_focus(reference.from)) {
            let key = match reference.kind {
                ReferenceKind::BranchTarget => "branch",
                ReferenceKind::CallTarget => "call",
                ReferenceKind::MemoryAddress => "memory",
                ReferenceKind::Constant => "constant",
                ReferenceKind::String => "string",
                ReferenceKind::Metadata => "metadata",
            };
            *kinds.entry(key).or_insert(0) += 1;
        }
    }
    println!(
        "xrefs: {} targets · {}",
        xrefs.iter().count(),
        kinds
            .iter()
            .map(|(kind, count)| format!("{kind}={count}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let named: Vec<_> = xrefs
        .iter()
        .flat_map(|(_, refs)| refs.iter())
        .filter(|reference| in_focus(reference.from))
        .filter_map(|reference| {
            symbol_names
                .get(&reference.to)
                .map(|name| (reference, name))
        })
        .collect();
    for (reference, name) in named.iter().take(16) {
        println!(
            "  xref {:#x} -> {name} {:#x} ({})",
            reference.from,
            reference.to,
            reference_kind_label(reference.kind)
        );
    }
    if named.len() > 16 {
        println!("  … {} more named xrefs", named.len() - 16);
    }

    let memory_refs: Vec<_> = summary
        .memory
        .references
        .iter()
        .filter(|reference| in_focus(reference.address))
        .collect();
    let pointer_facts = summary
        .memory
        .pointers
        .iter()
        .filter(|fact| in_focus(fact.address))
        .count();
    let arithmetic = summary
        .memory
        .arithmetic
        .iter()
        .filter(|pattern| in_focus(pattern.address))
        .count();
    let structures = summary.memory.structures.len();
    println!(
        "memory: {} references, {pointer_facts} pointer facts, {arithmetic} arithmetic patterns, {structures} structures",
        memory_refs.len()
    );
    for reference in memory_refs.iter().take(16) {
        let region = match reference.region {
            inst_analysis::MemoryRegion::Stack { offset } => format!("stack[{offset:+}]"),
            inst_analysis::MemoryRegion::Global { address } => format!("global {address:#x}"),
            inst_analysis::MemoryRegion::Indexed { base, offset } => {
                let base = match base {
                    inst_analysis::PointerTarget::Stack {
                        offset: base_offset,
                    } => {
                        format!("stack[{base_offset:+}]")
                    }
                    inst_analysis::PointerTarget::Global { address } => {
                        format!("global {address:#x}")
                    }
                };
                format!("{base}{offset:+} indexed")
            }
            inst_analysis::MemoryRegion::Unknown => "unknown".to_string(),
        };
        println!(
            "  {:#x}: {} {region} ({}){}",
            reference.address,
            operand_access_label(reference.access),
            reference.confidence.label(),
            if reference.indexed { " indexed" } else { "" },
        );
    }
    if memory_refs.len() > 16 {
        println!("  … {} more memory references", memory_refs.len() - 16);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dex_and_apk_summaries_expose_classes_methods_and_entries() {
        use crate::binary::apk::{ApkDex, ApkEntry, ApkInfo};
        use crate::binary::dex::{DexClass, DexInfo, DexMethod};

        let dex = DexInfo {
            version: "035".into(),
            classes: vec![DexClass {
                name: "Lcom/example/Hello;".into(),
                methods: vec![0],
                ..DexClass::default()
            }],
            methods: vec![DexMethod {
                name: "Lcom/example/Hello;->run()V".into(),
                short_name: "run".into(),
                code_offset: 0x180,
                code: vec![0x0e, 0x00],
                ..DexMethod::default()
            }],
            strings: vec!["Hello".into()],
            ..DexInfo::default()
        };
        let summary = dex_summary_json(&dex);
        assert_eq!(summary["version"], "035");
        assert_eq!(summary["classes"], 1);
        assert_eq!(summary["methods"], 1);
        assert_eq!(summary["strings"], 1);
        assert_eq!(summary["class_names"][0], "Lcom/example/Hello;");
        assert_eq!(summary["method_names"][0], "Lcom/example/Hello;->run()V");

        let apk = ApkInfo {
            manifest: None,
            entries: vec![ApkEntry {
                name: "classes.dex".into(),
                compression: 0,
                crc32: 0,
                compressed_size: 0x200,
                uncompressed_size: 0x200,
                local_header_offset: 0,
                data_offset: Some(0x80),
                is_directory: false,
            }],
            dexes: vec![ApkDex {
                name: "classes.dex".into(),
                stored: true,
                data_offset: Some(0x80),
                dex,
            }],
        };
        let summary = apk_summary_json(&apk);
        assert_eq!(summary["entries"], 1);
        assert_eq!(summary["dex_entries"], 1);
        assert_eq!(summary["methods"], 1);
        assert_eq!(summary["entry_list"][0]["name"], "classes.dex");
        assert_eq!(summary["entry_list"][0]["dex"], true);
        assert_eq!(summary["dexes"][0]["name"], "classes.dex");
        assert_eq!(summary["dexes"][0]["methods"], 1);
    }
}
