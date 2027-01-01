use super::*;

impl Console {
    pub(super) fn analyze(&mut self, args: &[String]) {
        let arch_raw = args.first().map(|s| s.as_str()).unwrap_or("x86-64");
        let arch = match disasm::Arch::parse(arch_raw) {
            Some(arch) => arch,
            None => {
                self.emit_fail("analyze", &format!("Unknown architecture: {arch_raw}"));
                return;
            }
        };
        let max_instructions = args
            .get(1)
            .and_then(|raw| raw.parse::<usize>().ok())
            .unwrap_or(100_000);
        let focus = args.get(2).and_then(|raw| {
            if let Some(hex) = raw.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).ok()
            } else {
                raw.parse::<u64>().ok()
            }
        });
        let json_mode = self.json_now;
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("analyze", "No file open");
            return;
        };
        let len = buffer.len();
        let parsed = binary::parse_file(len, &|off, read_len| buffer.slice(off, read_len));
        let info = match parsed {
            Ok(mut info) => {
                if let Some(info) = info.as_mut() {
                    binary::attach_external_debug(info, self.path.as_deref());
                }
                info
            }
            Err(err) => {
                self.emit_fail("analyze", &format!("Could not parse binary: {err}"));
                return;
            }
        };
        let format_label = info
            .as_ref()
            .map(|info| info.format.label())
            .unwrap_or("unknown");
        let image_base = info.as_ref().map(|info| info.image_base).unwrap_or(0);

        // Standalone PDB files: report symbols and/or source debug info.
        if let Some(format) = info.as_ref().map(|info| info.format)
            && matches!(
                format,
                binary::BinaryFormat::PortablePdb | binary::BinaryFormat::NativePdb
            )
        {
            if let Some(info) = info.as_ref() {
                if json_mode {
                    emit_json(json!({
                        "command": "analyze",
                        "kind": "pdb",
                        "arch": arch.label(),
                        "format": format_label,
                        "pdb": info.pdb.as_ref().map(pdb_json),
                    }));
                } else {
                    print_pdb_info(info);
                }
            }
            return;
        }

        // .NET assemblies: analyze each method's IL extracted from metadata.
        if arch == disasm::Arch::Clr
            && let Some(clr) = info.as_ref().and_then(|info| info.clr.as_ref())
            && !clr.methods.is_empty()
        {
            let embedded_pdb = info.as_ref().and_then(|info| info.pdb.as_ref());
            let sibling_pdb = if embedded_pdb.is_none() {
                self.path.as_ref().and_then(|path| {
                    let pdb_path = path.with_extension("pdb");
                    let bytes = std::fs::read(&pdb_path).ok()?;
                    match binary::BinaryInfo::parse(&bytes) {
                        Ok(Some(info)) if info.pdb.is_some() => Some((pdb_path, info)),
                        _ => None,
                    }
                })
            } else {
                None
            };
            if !json_mode {
                println!("== CLR assembly: {} methods ==", clr.methods.len());
                if embedded_pdb.is_some() {
                    println!("source PDB: embedded");
                } else if let Some((pdb_path, _)) = &sibling_pdb {
                    println!("source PDB: {}", pdb_path.display());
                }
            }
            let mut methods_json = Vec::new();
            for method in &clr.methods {
                let mut instructions = match disasm::disassemble_with_options(
                    disasm::Arch::Clr,
                    &method.il,
                    0,
                    max_instructions,
                    self.options,
                ) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        if json_mode {
                            methods_json.push(json!({
                                "name": method.name,
                                "rva": method.rva,
                                "token": method.token,
                                "error": err,
                            }));
                        } else {
                            println!(
                                "== {} @ {:#x}: disassembly failed: {err} ==",
                                method.name, method.rva
                            );
                        }
                        continue;
                    }
                };
                if instructions.is_empty() {
                    continue;
                }
                resolve_tokens(&mut instructions, &clr.token_names);
                let mut names = BTreeMap::new();
                names.insert(0u64, method.name.clone());
                let title = format!("{} [RVA {:#x}]", method.name, method.rva);
                let mut method_json = json_mode.then(|| {
                    analysis_json(
                        &title,
                        0,
                        method.il.len(),
                        &instructions,
                        focus,
                        &names,
                        None,
                        None,
                        None,
                    )
                });
                if let Some(pdb) = embedded_pdb
                    .or_else(|| sibling_pdb.as_ref().and_then(|(_, info)| info.pdb.as_ref()))
                {
                    let rid = method.token & 0x00FF_FFFF;
                    if let Some(debug) = pdb.method_info(rid) {
                        if json_mode {
                            if let Some(method_json) = method_json.as_mut() {
                                method_json["token"] = json!(method.token);
                                method_json["rva"] = json!(method.rva);
                                method_json["source"] = json!({
                                    "document": pdb.document_path(debug.document),
                                    "points": debug.points.iter().map(|point| {
                                        sequence_point_json(pdb, point)
                                    }).collect::<Vec<_>>(),
                                });
                            }
                        } else {
                            println!("  source:");
                            for point in debug.points.iter().take(16) {
                                println!("    {}", format_sequence_point(pdb, point));
                            }
                            if debug.points.len() > 16 {
                                println!("    … {} more points", debug.points.len() - 16);
                            }
                        }
                    }
                }
                if let Some(method_json) = method_json {
                    methods_json.push(method_json);
                } else {
                    print_analysis(
                        &title,
                        0,
                        method.il.len(),
                        &instructions,
                        focus,
                        &names,
                        None,
                        None,
                        None,
                    );
                }
            }
            if json_mode {
                emit_json(json!({
                    "command": "analyze",
                    "kind": "clr",
                    "arch": arch.label(),
                    "format": format_label,
                    "methods": methods_json,
                }));
            }
            return;
        }

        // Java class files: analyze each method's Code attribute bytecode.
        if arch == disasm::Arch::Jvm
            && let Some(java) = info.as_ref().and_then(|info| info.java.as_ref())
            && !java.methods.is_empty()
        {
            if !json_mode {
                println!(
                    "== Java class {}: {} methods ==",
                    java.class_name,
                    java.methods.len()
                );
            }
            let mut methods_json = Vec::new();
            for method in &java.methods {
                let mut instructions = match disasm::disassemble_with_options(
                    disasm::Arch::Jvm,
                    &method.code,
                    0,
                    max_instructions,
                    self.options,
                ) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        if json_mode {
                            methods_json.push(json!({
                                "name": method.name,
                                "code_offset": method.code_offset,
                                "error": err,
                            }));
                        } else {
                            println!(
                                "== {} @ {:#x}: disassembly failed: {err} ==",
                                method.name, method.code_offset
                            );
                        }
                        continue;
                    }
                };
                if instructions.is_empty() {
                    continue;
                }
                resolve_tokens(&mut instructions, &java.token_names);
                let mut names = BTreeMap::new();
                names.insert(0u64, method.name.clone());
                let title = format!("{} [file {:#x}]", method.name, method.code_offset);
                if json_mode {
                    methods_json.push(analysis_json(
                        &title,
                        0,
                        method.code.len(),
                        &instructions,
                        focus,
                        &names,
                        None,
                        None,
                        None,
                    ));
                } else {
                    print_analysis(
                        &title,
                        0,
                        method.code.len(),
                        &instructions,
                        focus,
                        &names,
                        None,
                        None,
                        None,
                    );
                }
            }
            if json_mode {
                emit_json(json!({
                    "command": "analyze",
                    "kind": "java",
                    "arch": arch.label(),
                    "format": format_label,
                    "class_name": java.class_name,
                    "methods": methods_json,
                }));
            }
            return;
        }

        // Android DEX / APK: decode each method's code_item instruction stream.
        if arch == disasm::Arch::Dex {
            let dexes: Vec<(Option<String>, &binary::dex::DexInfo)> =
                if let Some(dex) = info.as_ref().and_then(|info| info.dex.as_ref()) {
                    vec![(None, dex)]
                } else if let Some(apk) = info.as_ref().and_then(|info| info.apk.as_ref()) {
                    apk.dexes
                        .iter()
                        .map(|member| (Some(member.name.clone()), &member.dex))
                        .collect()
                } else {
                    Vec::new()
                };
            if dexes.is_empty() {
                self.emit_fail("analyze", "File is not a DEX or APK");
                return;
            }
            let started = std::time::Instant::now();
            let total_classes: usize = dexes.iter().map(|(_, dex)| dex.classes.len()).sum();
            let total_methods: usize = dexes.iter().map(|(_, dex)| dex.methods.len()).sum();
            let total_strings: usize = dexes.iter().map(|(_, dex)| dex.strings.len()).sum();
            let filter_raw = args
                .get(2)
                .map(String::as_str)
                .filter(|raw| parse_number(raw).is_none());
            let filter = filter_raw.map(str::to_lowercase);
            let dex_focus = filter.is_none().then_some(focus).flatten();
            let mut matched_methods = 0usize;
            let mut analyzed_methods = 0usize;
            if filter_raw.is_some() && !json_mode {
                println!(
                    "== DEX filter: {filter_raw:?} ({} methods total across {} file(s)) ==",
                    total_methods,
                    dexes.len()
                );
            }
            if !json_mode {
                for (name, dex) in &dexes {
                    match name {
                        Some(name) => println!(
                            "== APK member {name}: DEX {} · {} classes · {} methods ==",
                            dex.version,
                            dex.classes.len(),
                            dex.methods.len()
                        ),
                        None => println!(
                            "== DEX {}: {} classes · {} methods ==",
                            dex.version,
                            dex.classes.len(),
                            dex.methods.len()
                        ),
                    }
                }
            }
            let mut methods_json = Vec::new();
            for (dex_name, dex) in &dexes {
                for method in &dex.methods {
                    if let Some(filter) = &filter {
                        let haystack = format!(
                            "{} {} {} {} {}",
                            method.name,
                            method.short_name,
                            method.class_name,
                            method.descriptor,
                            dex_name.as_deref().unwrap_or("")
                        )
                        .to_lowercase();
                        if !haystack.contains(filter) {
                            continue;
                        }
                    }
                    matched_methods += 1;
                    // Skip non-code methods and filtered-out methods before
                    // invoking the decoder so large APK method tables stay fast.
                    if !method.has_code() {
                        continue;
                    }
                    analyzed_methods += 1;
                    let mut instructions = match disasm::disassemble_with_options(
                        disasm::Arch::Dex,
                        &method.code,
                        0,
                        max_instructions,
                        self.options,
                    ) {
                        Ok(instructions) => instructions,
                        Err(err) => {
                            if json_mode {
                                methods_json.push(json!({
                                    "name": method.name,
                                    "dex": dex_name,
                                    "code_offset": method.code_offset,
                                    "error": err,
                                }));
                            } else {
                                println!(
                                    "== {} @ {:#x}: disassembly failed: {err} ==",
                                    method.name, method.code_offset
                                );
                            }
                            continue;
                        }
                    };
                    if instructions.is_empty() {
                        continue;
                    }
                    resolve_tokens(&mut instructions, &dex.token_names);
                    let mut names = BTreeMap::new();
                    names.insert(0u64, method.name.clone());
                    let title = match dex_name {
                        Some(name) => {
                            format!("{} [{} file {:#x}]", method.name, name, method.code_offset)
                        }
                        None => format!("{} [file {:#x}]", method.name, method.code_offset),
                    };
                    if json_mode {
                        let mut value = analysis_json(
                            &title,
                            0,
                            method.code.len(),
                            &instructions,
                            dex_focus,
                            &names,
                            None,
                            None,
                            None,
                        );
                        if let Some(object) = value.as_object_mut() {
                            object.insert("method_name".into(), json!(method.name));
                            object.insert("short_name".into(), json!(method.short_name));
                            object.insert("class_name".into(), json!(method.class_name));
                            object.insert("descriptor".into(), json!(method.descriptor));
                            object.insert("code_offset".into(), json!(method.code_offset));
                            object.insert("code_size".into(), json!(method.code.len()));
                            object.insert("dex".into(), json!(dex_name));
                        }
                        methods_json.push(value);
                    } else {
                        print_analysis(
                            &title,
                            0,
                            method.code.len(),
                            &instructions,
                            dex_focus,
                            &names,
                            None,
                            None,
                            None,
                        );
                    }
                }
            }
            let elapsed_ms = started.elapsed().as_millis() as u64;
            if json_mode {
                emit_json(json!({
                    "command": "analyze",
                    "kind": "dex",
                    "arch": arch.label(),
                    "format": format_label,
                    "dex_count": dexes.len(),
                    "classes": total_classes,
                    "method_count": total_methods,
                    "string_count": total_strings,
                    "filter": filter_raw,
                    "matched_methods": matched_methods,
                    "analyzed_methods": analyzed_methods,
                    "elapsed_ms": elapsed_ms,
                    "methods": methods_json,
                }));
            } else if filter_raw.is_some() {
                println!(
                    "analyze dalvik: {matched_methods} matched, {analyzed_methods} analyzed · {elapsed_ms} ms"
                );
            }
            return;
        }

        // WebAssembly modules: decode each defined function body.
        if arch == disasm::Arch::Wasm {
            let Some(wasm) = info.as_ref().and_then(|info| info.wasm.as_ref()) else {
                self.emit_fail("analyze", "File is not a WebAssembly module");
                return;
            };
            if !json_mode {
                let module = wasm.module_name.as_deref().unwrap_or("<unnamed>");
                println!(
                    "== WebAssembly module {module}: {} functions ({} imported) ==",
                    wasm.functions.len(),
                    wasm.imported_function_count
                );
            }
            let function_names: BTreeMap<u32, String> = wasm
                .functions
                .iter()
                .map(|function| {
                    let name = function
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("wasm_func_{}", function.index));
                    (function.index, name)
                })
                .collect();
            let mut functions_json = Vec::new();
            for function in &wasm.functions {
                if function.imported {
                    continue;
                }
                let (Some(code_offset), Some(code_size)) =
                    (function.code_offset, function.code_size)
                else {
                    continue;
                };
                let display_name = function_names
                    .get(&function.index)
                    .cloned()
                    .unwrap_or_else(|| format!("wasm_func_{}", function.index));
                let code = buffer.slice(code_offset, code_size);
                let mut instructions = match disasm::disassemble_with_options(
                    disasm::Arch::Wasm,
                    &code,
                    code_offset,
                    max_instructions,
                    self.options,
                ) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        if json_mode {
                            functions_json.push(json!({
                                "function_index": function.index,
                                "name": display_name,
                                "type_index": function.type_index,
                                "code_offset": code_offset,
                                "code_size": code_size,
                                "error": err,
                            }));
                        } else {
                            println!(
                                "== {display_name} [func {} @ {code_offset:#x}]: disassembly failed: {err} ==",
                                function.index
                            );
                        }
                        continue;
                    }
                };
                if instructions.is_empty() {
                    continue;
                }
                resolve_tokens(&mut instructions, &function_names);
                let mut names = BTreeMap::new();
                names.insert(code_offset, display_name.clone());
                // The whole slice is one module function body: never split it
                // at `return`/trailing `end` closure instructions.
                let mut hints = FunctionHints::default();
                hints
                    .internal_targets
                    .extend(instructions.iter().map(|insn| insn.address_u64()));
                if json_mode {
                    let mut value = analysis_json(
                        &display_name,
                        code_offset,
                        code_size,
                        &instructions,
                        focus,
                        &names,
                        None,
                        Some(&hints),
                        None,
                    );
                    if let Some(object) = value.as_object_mut() {
                        object.insert("function_index".into(), json!(function.index));
                        object.insert("type_index".into(), json!(function.type_index));
                        object.insert("imported".into(), json!(false));
                        object.insert("code_offset".into(), json!(code_offset));
                        object.insert("code_size".into(), json!(code_size));
                        object.insert(
                            "locals".into(),
                            json!(
                                function
                                    .locals
                                    .iter()
                                    .map(|(count, value_type)| json!({
                                        "count": count,
                                        "type": value_type,
                                    }))
                                    .collect::<Vec<_>>()
                            ),
                        );
                    }
                    functions_json.push(value);
                } else {
                    let title = format!(
                        "{} [func {} @ {:#x}]",
                        display_name, function.index, code_offset
                    );
                    print_analysis(
                        &title,
                        code_offset,
                        code_size,
                        &instructions,
                        focus,
                        &names,
                        None,
                        Some(&hints),
                        None,
                    );
                }
            }
            if json_mode {
                emit_json(json!({
                    "command": "analyze",
                    "kind": "wasm",
                    "arch": arch.label(),
                    "format": format_label,
                    "module_name": wasm.module_name,
                    "function_count": wasm.functions.len(),
                    "imported_function_count": wasm.imported_function_count,
                    "functions": functions_json,
                }));
            }
            return;
        }

        let symbols = info
            .as_ref()
            .map(|info| info.symbols.clone())
            .unwrap_or_default();
        let symbol_names: BTreeMap<u64, String> = info
            .as_ref()
            .map(binary::BinaryInfo::named_addresses)
            .unwrap_or_default();
        let imports = info
            .as_ref()
            .map(|info| info.imports.clone())
            .unwrap_or_default();
        let dwarf = info.as_ref().and_then(|info| info.dwarf.as_ref());
        let sections = match info.as_ref() {
            Some(info) => {
                let mut executable: Vec<_> = info
                    .sections
                    .iter()
                    .filter(|section| section.executable && section.size > 0)
                    .cloned()
                    .collect();
                executable.sort_by_key(|section| section.offset);
                if executable.is_empty() {
                    vec![binary::raw_section(len)]
                } else {
                    if let Some(focus) = focus {
                        let focused: Vec<_> = executable
                            .iter()
                            .filter(|section| {
                                section.address != 0
                                    && focus >= section.address
                                    && focus < section.address.saturating_add(section.size)
                            })
                            .cloned()
                            .collect();
                        if !focused.is_empty() {
                            focused
                        } else {
                            executable
                        }
                    } else {
                        executable
                    }
                }
            }
            None => vec![binary::raw_section(len)],
        };
        let user_functions = self.user_functions();
        let discovered = discovery::discover_with_options_and_user_functions(
            arch,
            info.as_ref(),
            buffer,
            max_instructions,
            self.options,
            &user_functions,
        );
        let use_discovery = discovered
            .as_ref()
            .is_some_and(|result| !result.instructions.is_empty());
        if !json_mode {
            if !symbol_names.is_empty() {
                println!("symbols: {}", symbol_names.len());
            }
            if !imports.is_empty() {
                println!("imports: {}", imports.len());
            }
            if let Some(dwarf) = dwarf {
                print_dwarf_summary(dwarf);
            }
            if let Some(go) = info.as_ref().and_then(|info| info.go_pclntab.as_ref()) {
                print_gopclntab_summary(go);
            }
            if let Some(result) = discovered.as_ref().filter(|_| use_discovery) {
                println!(
                    "recursive discovery: {} instructions, {} functions, {} jump tables, {} roots",
                    result.instructions.len(),
                    result.functions.len(),
                    result.jump_tables.len(),
                    result.roots.len(),
                );
                if result.truncated {
                    println!(
                        "WARNING: analysis truncated at {} instructions; output is incomplete (raise max instructions to see more)",
                        max_instructions
                    );
                }
                for table in &result.jump_tables {
                    let targets = table
                        .targets
                        .iter()
                        .map(|target| format!("{target:#x}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!(
                        "  jump table @ {:#x}: branch {:#x}, {} byte {} entries -> [{targets}]",
                        table.table,
                        table.branch,
                        table.entry_size,
                        if table.relative {
                            "relative"
                        } else {
                            "absolute"
                        },
                    );
                }
            }
        }
        let mut sections_json = Vec::new();
        for section in sections {
            let size = section.size.min(8 * 1024 * 1024) as usize;
            let section_start = section.address;
            let section_end = section.address.saturating_add(size as u64);
            let section_instructions = use_discovery
                .then(|| {
                    discovered.as_ref().map(|result| {
                        result
                            .instructions
                            .iter()
                            .filter(|instruction| {
                                let address = instruction.address_u64();
                                address >= section_start && address < section_end
                            })
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                })
                .flatten();
            let mut hints = FunctionHints::default();
            let mut discovered_here = false;
            let instructions = if let Some(result) = discovered.as_ref().filter(|_| use_discovery)
                && let Some(section_instructions) = section_instructions
                && !section_instructions.is_empty()
            {
                let in_section =
                    |address: &u64| *address >= section_start && *address < section_end;
                hints.starts = result
                    .hints
                    .starts
                    .iter()
                    .filter(|address| in_section(address))
                    .copied()
                    .collect();
                hints.origins = result
                    .hints
                    .origins
                    .iter()
                    .filter(|(address, _)| in_section(address))
                    .map(|(address, origins)| (*address, origins.clone()))
                    .collect();
                hints.internal_targets = result
                    .hints
                    .internal_targets
                    .iter()
                    .filter(|address| in_section(address))
                    .copied()
                    .collect();
                for function in &result.functions {
                    if in_section(&function.start) {
                        hints.starts.insert(function.start);
                        for origin in &function.candidate_origins {
                            hints
                                .origins
                                .entry(function.start)
                                .or_default()
                                .insert(*origin);
                        }
                    }
                }
                hints.split_gaps = result.hints.split_gaps;
                discovered_here = true;
                section_instructions
            } else {
                let bytes = buffer.slice(section.offset, size);
                match disasm::disassemble_with_options(
                    arch,
                    &bytes,
                    section.address,
                    max_instructions,
                    self.options,
                ) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        if json_mode {
                            sections_json.push(json!({
                                "name": section.name,
                                "base": section.address,
                                "size": size,
                                "error": err,
                            }));
                        } else {
                            println!("== {}: disassembly failed: {err} ==", section.name);
                        }
                        continue;
                    }
                }
            };
            if instructions.is_empty() {
                continue;
            }
            let hints_ref = discovered_here.then_some(&hints);
            if json_mode {
                sections_json.push(analysis_json(
                    &section.name,
                    section.address,
                    size,
                    &instructions,
                    focus,
                    &symbol_names,
                    dwarf,
                    hints_ref,
                    self.trace.as_ref(),
                ));
            } else {
                print_analysis(
                    &section.name,
                    section.address,
                    size,
                    &instructions,
                    focus,
                    &symbol_names,
                    dwarf,
                    hints_ref,
                    self.trace.as_ref(),
                );
            }
        }
        if json_mode {
            let discovery_json = match discovered.as_ref().filter(|_| use_discovery) {
                Some(result) => json!({
                    "used": true,
                    "instructions": result.instructions.len(),
                    "functions": result.functions.len(),
                    "roots": result.roots,
                    "truncated": result.truncated,
                    "max_instructions": max_instructions,
                    "jump_tables": result.jump_tables.iter().map(jump_table_json).collect::<Vec<_>>(),
                }),
                None => json!({
                    "used": false,
                    "instructions": 0,
                    "functions": 0,
                    "roots": Vec::<u64>::new(),
                    "truncated": false,
                    "max_instructions": max_instructions,
                    "jump_tables": Vec::<Value>::new(),
                }),
            };
            emit_json(json!({
                "command": "analyze",
                "kind": "binary",
                "arch": arch.label(),
                "format": format_label,
                "entry": info.as_ref().and_then(|info| info.entry),
                "image_base": image_base,
                "little_endian": info.as_ref().map_or(true, |info| info.little_endian),
                "size": len,
                "symbols": symbols.len(),
                "imports": imports.len(),
                "focus": focus,
                "dwarf": dwarf.map(dwarf_summary_json),
                "go_pclntab": info
                    .as_ref()
                    .and_then(|info| info.go_pclntab.as_ref())
                    .map(gopclntab_summary_json),
                "discovery": discovery_json,
                "sections": sections_json,
            }));
        }
    }

    pub(super) fn discover(&mut self, args: &[String]) {
        let arch_raw = args.first().map(|s| s.as_str()).unwrap_or("x86-64");
        let arch = match disasm::Arch::parse(arch_raw) {
            Some(arch) => arch,
            None => {
                self.emit_fail("discover", &format!("Unknown architecture: {arch_raw}"));
                return;
            }
        };
        let max_instructions = args
            .get(1)
            .and_then(|raw| raw.parse::<usize>().ok())
            .unwrap_or(100_000);
        let json_mode = self.json_now;
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("discover", "No file open");
            return;
        };
        let len = buffer.len();
        let parsed = binary::parse_file(len, &|off, read_len| buffer.slice(off, read_len));
        let info = match parsed {
            Ok(mut info) => {
                if let Some(info) = info.as_mut() {
                    binary::attach_external_debug(info, self.path.as_deref());
                }
                info
            }
            Err(err) => {
                self.emit_fail("discover", &format!("Could not parse binary: {err}"));
                return;
            }
        };
        let format_label = info
            .as_ref()
            .map(|info| info.format.label())
            .unwrap_or("unknown");
        let user_functions = self.user_functions();
        let Some(result) = discovery::discover_with_options_and_user_functions(
            arch,
            info.as_ref(),
            buffer,
            max_instructions,
            self.options,
            &user_functions,
        ) else {
            self.emit_fail(
                "discover",
                &format!(
                    "Recursive discovery is not available for {} ({format_label})",
                    arch.label()
                ),
            );
            return;
        };
        if json_mode {
            emit_json(json!({
                "command": "discover",
                "ok": true,
                "arch": arch.label(),
                "format": format_label,
                "entry": info.as_ref().and_then(|info| info.entry),
                "instruction_count": result.instructions.len(),
                "function_count": result.functions.len(),
                "jump_table_count": result.jump_tables.len(),
                "roots": result.roots,
                "truncated": result.truncated,
                "max_instructions": max_instructions,
                "functions": result.functions.iter().map(function_json).collect::<Vec<_>>(),
                "jump_tables": result.jump_tables.iter().map(jump_table_json).collect::<Vec<_>>(),
            }));
            return;
        }
        println!(
            "== recursive discovery @ {} ({format_label}, {len} bytes) ==",
            arch.label()
        );
        println!(
            "instructions: {}, functions: {}, jump tables: {}, roots: {}",
            result.instructions.len(),
            result.functions.len(),
            result.jump_tables.len(),
            result.roots.len(),
        );
        if result.truncated {
            println!(
                "WARNING: discovery truncated at {} instructions; output is incomplete (raise max instructions to see more)",
                max_instructions
            );
        }
        if !result.roots.is_empty() {
            let roots = result
                .roots
                .iter()
                .take(16)
                .map(|root| format!("{root:#x}"))
                .collect::<Vec<_>>()
                .join(", ");
            let more = result.roots.len().saturating_sub(16);
            if more > 0 {
                println!("roots: {roots}, … {more} more");
            } else {
                println!("roots: {roots}");
            }
        }
        println!("functions ({}):", result.functions.len());
        for function in result.functions.iter().take(64) {
            println!(
                "  [{}] {} {:#x}..{:#x} ({} insns) [{} {}%]",
                function.id,
                function.name,
                function.start,
                function.end,
                function.instruction_count,
                function.origin.as_str(),
                function.confidence,
            );
        }
        if result.functions.len() > 64 {
            println!("  … {} more functions", result.functions.len() - 64);
        }
        if !result.jump_tables.is_empty() {
            println!("jump tables ({}):", result.jump_tables.len());
            for table in &result.jump_tables {
                let targets = table
                    .targets
                    .iter()
                    .map(|target| format!("{target:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "  branch {:#x} -> table {:#x} ({} byte, {}) targets [{targets}]",
                    table.branch,
                    table.table,
                    table.entry_size,
                    if table.relative {
                        "relative"
                    } else {
                        "absolute"
                    },
                );
            }
        }
    }
}
