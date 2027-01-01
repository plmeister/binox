use super::*;

impl Console {
    pub(super) fn function_command(&mut self, args: &[String]) {
        let (clear, raw) = match args {
            [raw] => (false, raw.as_str()),
            [mode, raw] if mode == "clear" || mode == "remove" => (true, raw.as_str()),
            _ => {
                self.emit_fail(
                    "function",
                    "Usage: function <address> | function clear <address>",
                );
                return;
            }
        };
        let Some(address) = parse_number(raw) else {
            self.emit_fail("function", &format!("Invalid address: {raw}"));
            return;
        };
        self.set_user_function(address, !clear);
    }

    pub(super) fn dependency_command(&mut self, args: &[String]) {
        if args.is_empty() {
            self.emit_fail(
                "deps",
                "Usage: deps [arch] <address> [register]  (address is instruction VA/file-offset)",
            );
            return;
        }
        let (arch, rest): (disasm::Arch, &[String]) =
            if let Some(arch) = disasm::Arch::parse(&args[0]) {
                (arch, &args[1..])
            } else {
                (disasm::Arch::default(), args)
            };
        let Some(raw_address) = rest.first() else {
            self.emit_fail("deps", "Missing instruction address");
            return;
        };
        let address = match crate::util::parse_offset(raw_address) {
            Ok(address) => address,
            Err(err) => {
                self.emit_fail("deps", &err);
                return;
            }
        };
        let filter = rest.get(1).map(String::as_str);
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("deps", "No file open");
            return;
        };
        let len = buffer.len();
        let info = self.parse_info().ok().flatten();
        let (sections, _) =
            crate::instruction_search::collect_sections(info.as_ref(), len, |offset, read_len| {
                buffer.slice(offset, read_len)
            });
        let mut found = None;
        for section in &sections {
            let Ok(instructions) = disasm::disassemble_with_options(
                arch,
                &section.bytes,
                section.address,
                crate::instruction_search::DEFAULT_MAX_INSTRUCTIONS,
                self.options,
            ) else {
                continue;
            };
            if let Some(index) = instructions
                .iter()
                .position(|insn| insn.address_u64() == address)
            {
                let snapshot =
                    crate::dependencies::snapshot_for_instruction(&instructions, index, filter);
                if let Some(snapshot) = snapshot {
                    found = Some((section.name.clone(), snapshot));
                    break;
                }
            }
        }
        let Some((section_name, snapshot)) = found else {
            self.emit_fail(
                "deps",
                &format!(
                    "No decoded {} instruction at {address:#x}; provide the address used by disassembly (section VA for mapped binaries, file offset for raw files)",
                    arch.label()
                ),
            );
            return;
        };
        if self.json_now {
            let mut value = snapshot.to_json();
            if let Some(object) = value.as_object_mut() {
                object.insert("arch".into(), json!(arch.label()));
                object.insert("section".into(), json!(section_name));
            }
            emit_json(value);
        } else {
            println!(
                "{} {:#x}  {}  [reads: {} | writes: {}]",
                arch.label(),
                snapshot.selected_address,
                snapshot.selected_text,
                if snapshot.reads.is_empty() {
                    "-".to_string()
                } else {
                    snapshot.reads.join(", ")
                },
                if snapshot.writes.is_empty() {
                    "-".to_string()
                } else {
                    snapshot.writes.join(", ")
                }
            );
            if !snapshot.filter_matched {
                println!(
                    "  register filter '{}' did not match any register in {}",
                    snapshot.filter.as_deref().unwrap_or(""),
                    section_name
                );
            }
            let print_links = |title: &str, links: &[crate::dependencies::DependencyLink]| {
                println!("  {title}: {}", links.len());
                for link in links {
                    println!(
                        "    {:#010x}  {:<8}  {}{}",
                        link.address,
                        link.register,
                        link.text,
                        if link.branch_merge { "  [merge]" } else { "" }
                    );
                }
            };
            print_links("definitions reaching selected uses", &snapshot.backward);
            print_links("uses reached by selected writes", &snapshot.forward);
            print_links("overwritten definitions", &snapshot.overwritten);
        }
    }

    pub(super) fn compare_command(&mut self, args: &[String]) {
        if args.is_empty() {
            self.emit_fail("compare", "Usage: compare <other-file>");
            return;
        }
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("compare", "No file open");
            return;
        };
        let raw_path = args.join(" ");
        let other_path = match crate::util::resolve_path(&raw_path) {
            Ok(path) => path,
            Err(err) => {
                self.emit_fail("compare", &err);
                return;
            }
        };
        let other_buffer = match DocumentBuffer::open(&other_path) {
            Ok(buffer) => buffer,
            Err(err) => {
                self.emit_fail(
                    "compare",
                    &format!("Could not open {}: {err}", other_path.display()),
                );
                return;
            }
        };
        let first_label = self
            .path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "current buffer".to_string());
        let second_label = other_path.display().to_string();
        let first_info = self.parse_info().ok().flatten();
        let mut second_info = crate::compare::parse_buffer_info(&other_buffer)
            .ok()
            .flatten();
        if let Some(info) = second_info.as_mut() {
            crate::binary::attach_external_debug(info, Some(other_path.as_path()));
        }
        let comparison = crate::compare::compare_buffers(
            &first_label,
            buffer,
            first_info.as_ref(),
            &second_label,
            &other_buffer,
            second_info.as_ref(),
        );
        if self.json_now {
            emit_json(comparison.to_json());
            return;
        }
        println!(
            "{} vs {} — {}",
            first_label,
            second_label,
            crate::compare::summary_line(&comparison)
        );
        for section in &comparison.sections {
            if section.status != crate::compare::SectionStatus::Identical {
                println!(
                    "  section {:<20} {:<9} {} change(s){}",
                    section.name,
                    section.status.label(),
                    section.changes.len(),
                    if section.executable { "  [code]" } else { "" }
                );
            }
        }
        for change in &comparison.changes {
            println!("  {}", crate::compare::change_label(change));
        }
        if let Some(semantic) = &comparison.semantic {
            println!(
                "semantic: functions +{} -{} ~{}; imports +{} -{}; strings +{} -{}",
                semantic.functions_added.len(),
                semantic.functions_removed.len(),
                semantic.functions_changed.len(),
                semantic.imports_added.len(),
                semantic.imports_removed.len(),
                semantic.strings_added,
                semantic.strings_removed,
            );
            for name in semantic.functions_added.iter().take(24) {
                println!("  function added   {name}");
            }
            for name in semantic.functions_removed.iter().take(24) {
                println!("  function removed {name}");
            }
            for name in semantic.functions_changed.iter().take(24) {
                println!("  function changed {name}");
            }
            for name in semantic.imports_added.iter().take(24) {
                println!("  import added     {name}");
            }
            for name in semantic.imports_removed.iter().take(24) {
                println!("  import removed   {name}");
            }
            for value in semantic.string_samples_added.iter().take(8) {
                println!("  string added     {value:?}");
            }
            for value in semantic.string_samples_removed.iter().take(8) {
                println!("  string removed   {value:?}");
            }
        }
    }

    pub(super) fn project_command(&self) {
        let Some(path) = self.path.as_deref() else {
            self.emit_fail("project", "No file open");
            return;
        };
        let (annotations, status) = crate::annotations::Annotations::load_checked(path);
        let counts = json!({
            "labels": annotations.label_count(),
            "notes": annotations.note_count(),
            "tags": annotations.tag_count(),
            "functions": annotations.function_count(),
            "structures": annotations.structure_count(),
            "interpretations": annotations.interpretation_count(),
        });
        if self.json_now {
            let mut value = status.json();
            if let Some(object) = value.as_object_mut() {
                object.insert("command".into(), json!("project"));
                object.insert("ok".into(), json!(true));
                object.insert("path".into(), json!(path.display().to_string()));
                object.insert(
                    "sidecar".into(),
                    json!(
                        crate::annotations::Annotations::sidecar_path(path)
                            .display()
                            .to_string()
                    ),
                );
                object.insert("status".into(), json!(status.label()));
                object.insert("counts".into(), counts);
            }
            emit_json(value);
        } else {
            println!(
                "Project {}: {}",
                crate::annotations::Annotations::sidecar_path(path).display(),
                status.label()
            );
            if let Some(warning) = status.warning() {
                println!("warning: {warning}");
            }
            println!(
                "  {} label(s), {} note(s), {} tag(s), {} function(s), {} structure(s), {} interpretation(s){}",
                annotations.label_count(),
                annotations.note_count(),
                annotations.tag_count(),
                annotations.function_count(),
                annotations.structure_count(),
                annotations.interpretation_count(),
                if status.applied() {
                    ""
                } else {
                    " (not applied)"
                }
            );
        }
    }

    pub(super) fn trace_command(&mut self, args: &[String]) {
        let action = args.first().map(String::as_str).unwrap_or("show");
        let json_mode = self.json_now;
        match action {
            "import" | "load" => {
                let raw_path = args.get(1..).unwrap_or(&[]).join(" ");
                if raw_path.trim().is_empty() {
                    self.emit_fail("trace", "Usage: trace import <trace.json>");
                    return;
                }
                let path = match crate::util::resolve_path(&raw_path) {
                    Ok(path) => path,
                    Err(err) => {
                        self.emit_fail("trace", &format!("Bad trace path: {err}"));
                        return;
                    }
                };
                let contents = match std::fs::read_to_string(&path) {
                    Ok(contents) => contents,
                    Err(err) => {
                        self.emit_fail("trace", &format!("Could not read trace {}: {err}", path.display()));
                        return;
                    }
                };
                let parsed = match crate::trace::ParsedTrace::parse(&contents) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        self.emit_fail("trace", &format!("Invalid trace: {err}"));
                        return;
                    }
                };
                let (sections, image_base) = match self.buffer.as_ref() {
                    Some(buffer) => {
                        let len = buffer.len();
                        match self.parse_info() {
                            Ok(Some(info)) => {
                                let sections = if info.sections.is_empty() {
                                    vec![binary::raw_section(len)]
                                } else {
                                    info.sections
                                };
                                (sections, info.image_base)
                            }
                            Ok(None) => (vec![binary::raw_section(len)], 0),
                            Err(err) => {
                                self.emit_fail("trace", &format!("Could not parse binary: {err}"));
                                return;
                            }
                        }
                    }
                    None => {
                        self.emit_fail("trace", "No file open");
                        return;
                    }
                };
                let import = crate::trace::map_trace(&parsed, &sections, image_base);
                let summary = crate::trace::summary_json(&import);
                let status = import.status_line();
                let incomplete = import.summary.is_incomplete();
                self.trace = Some(import);
                self.trace_path = Some(path.display().to_string());
                if json_mode {
                    emit_json(json!({
                        "command": "trace",
                        "ok": true,
                        "action": "import",
                        "path": path.display().to_string(),
                        "status": status,
                        "incomplete": incomplete,
                        "summary": summary,
                    }));
                } else {
                    println!("{status}");
                    if incomplete {
                        println!("warning: incomplete trace — unmapped events were skipped");
                    }
                }
            }
            "clear" => {
                let had_trace = self.trace.take().is_some();
                self.trace_path = None;
                if json_mode {
                    emit_json(json!({
                        "command": "trace",
                        "ok": true,
                        "action": "clear",
                        "cleared": had_trace,
                    }));
                } else if had_trace {
                    println!("Cleared execution trace");
                } else {
                    println!("No execution trace loaded");
                }
            }
            "show" | "status" => {
                if let Some(trace) = self.trace.as_ref() {
                    let status = trace.status_line();
                    if json_mode {
                        emit_json(json!({
                            "command": "trace",
                            "ok": true,
                            "loaded": true,
                            "path": self.trace_path,
                            "status": status,
                            "incomplete": trace.summary.is_incomplete(),
                            "summary": crate::trace::summary_json(trace),
                        }));
                    } else {
                        if let Some(path) = &self.trace_path {
                            println!("trace: {path}");
                        }
                        println!("{status}");
                    }
                } else if json_mode {
                    emit_json(json!({
                        "command": "trace",
                        "ok": true,
                        "loaded": false,
                    }));
                } else {
                    println!("No execution trace loaded");
                }
            }
            other => self.emit_fail(
                "trace",
                &format!("Unknown trace subcommand '{other}'. Usage: trace import <trace.json> | show | clear"),
            ),
        }
    }
}
