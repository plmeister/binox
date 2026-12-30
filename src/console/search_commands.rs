use super::*;

impl Console {
    pub(super) fn search_references(&mut self, args: &[String]) {
        let Some(raw_target) = args.first() else {
            self.emit_fail("search", "Usage: search refs <address> [arch] [max]");
            return;
        };
        let Some(target) = parse_number(raw_target) else {
            self.emit_fail("search", &format!("Bad address: {raw_target}"));
            return;
        };
        let arch_raw = args.get(1).map(String::as_str).unwrap_or("x86-64");
        let Some(arch) = disasm::Arch::parse(arch_raw) else {
            self.emit_fail("search", &format!("Unknown architecture: {arch_raw}"));
            return;
        };
        let max_instructions = args
            .get(2)
            .and_then(|raw| parse_number(raw))
            .unwrap_or(100_000) as usize;
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("search", "No file open");
            return;
        };
        let info = self.parse_info().ok().flatten();
        let image_base = info.as_ref().map(|info| info.image_base).unwrap_or(0);
        let targets: Vec<u64> = [Some(target), target.checked_sub(image_base).filter(|_| image_base != 0)]
            .into_iter()
            .flatten()
            .collect();
        let sections = info
            .as_ref()
            .map(|info| {
                let mut executable: Vec<_> = info
                    .sections
                    .iter()
                    .filter(|section| section.executable && section.size > 0)
                    .cloned()
                    .collect();
                executable.sort_by_key(|section| section.offset);
                if executable.is_empty() {
                    vec![binary::raw_section(buffer.len())]
                } else {
                    executable
                }
            })
            .unwrap_or_else(|| vec![binary::raw_section(buffer.len())]);
        let mut found: Vec<(String, u64, u64, ReferenceKind)> = Vec::new();
        for section in sections {
            let take = section.size.min(8 * 1024 * 1024) as usize;
            let bytes = buffer.slice(section.offset, take);
            let base = if section.address != 0 {
                section.address
            } else {
                section.offset
            };
            let Ok(instructions) = disasm::disassemble_with_options(
                arch,
                &bytes,
                base,
                max_instructions,
                self.options,
            ) else {
                continue;
            };
            let xrefs = build_xrefs(&instructions);
            for &wanted in &targets {
                for reference in xrefs.references_to(wanted) {
                    found.push((
                        section.name.clone(),
                        reference.from,
                        reference.to,
                        reference.kind,
                    ));
                }
            }
        }
        let names = info
            .as_ref()
            .map(binary::BinaryInfo::named_addresses)
            .unwrap_or_default();
        if self.json_now {
            let entries: Vec<Value> = found
                .iter()
                .map(|(section, from, to, kind)| {
                    json!({
                        "section": section,
                        "from": from,
                        "to": to,
                        "kind": reference_kind_label(*kind),
                        "target_name": names.get(to),
                    })
                })
                .collect();
            emit_json(json!({
                "command": "search",
                "ok": true,
                "mode": "refs",
                "arch": arch.label(),
                "count": found.len(),
                "matches": entries,
            }));
        } else {
            println!(
                "{} reference(s) to {target:#x} ({}):",
                found.len(),
                arch.label()
            );
            for (section, from, to, kind) in found.iter().take(64) {
                let name = names
                    .get(to)
                    .map(|name| format!(" -> {name}"))
                    .unwrap_or_default();
                println!(
                    "  {section} from {from:#x} to {to:#x}{name} ({})",
                    reference_kind_label(*kind)
                );
            }
            if found.len() > 64 {
                println!("  … {} more references", found.len() - 64);
            }
        }
    }

    pub(super) fn search(&mut self, args: &[String]) {
        let Some(mode_name) = args.first().map(String::as_str) else {
            self.emit_fail(
                "search",
                "Usage: search <text|utf16|utf16le|utf16be|hex|imm> <query>",
            );
            return;
        };
        if matches!(mode_name, "ref" | "refs" | "reference" | "references") {
            self.search_references(&args[1..]);
            return;
        }
        let rest = &args[1..];
        let mode = match mode_name {
            "text" | "utf8" => {
                let query = rest.join(" ");
                if query.is_empty() {
                    self.emit_fail("search", "Usage: search text <text>");
                    return;
                }
                SearchMode::Text(query)
            }
            "utf16" => {
                let query = rest.join(" ");
                if query.is_empty() {
                    self.emit_fail("search", "Usage: search utf16 <text>");
                    return;
                }
                SearchMode::Utf16(query)
            }
            "utf16le" => {
                let query = rest.join(" ");
                if query.is_empty() {
                    self.emit_fail("search", "Usage: search utf16le <text>");
                    return;
                }
                SearchMode::Utf16Le(query)
            }
            "utf16be" => {
                let query = rest.join(" ");
                if query.is_empty() {
                    self.emit_fail("search", "Usage: search utf16be <text>");
                    return;
                }
                SearchMode::Utf16Be(query)
            }
            "hex" => match crate::util::parse_hex_pattern(&rest.join(" ")) {
                Ok(bytes) => SearchMode::Hex(bytes),
                Err(err) => {
                    self.emit_fail("search", &err);
                    return;
                }
            },
            "imm" | "immediate" => {
                let Some(value_raw) = rest.first() else {
                    self.emit_fail("search", "Usage: search imm <value> [width] [be]");
                    return;
                };
                let Some(value) = parse_number(value_raw) else {
                    self.emit_fail("search", &format!("Bad number: {value_raw}"));
                    return;
                };
                let mut width = 0usize;
                let mut big_endian = false;
                for arg in &rest[1..] {
                    match arg.as_str() {
                        "be" | "big" => big_endian = true,
                        "le" | "little" => big_endian = false,
                        other => match other.parse::<usize>() {
                            Ok(parsed) => width = parsed,
                            Err(_) => {
                                self.emit_fail("search", &format!("Bad width/flags: {other}"));
                                return;
                            }
                        },
                    }
                }
                SearchMode::Immediate {
                    value,
                    width,
                    big_endian,
                }
            }
            other => {
                self.emit_fail(
                    "search",
                    &format!("Unknown search mode: {other} (use text, utf16, utf16le, utf16be, hex or imm)"),
                );
                return;
            }
        };
        let needles = match mode.needles() {
            Ok(needles) => needles,
            Err(err) => {
                self.emit_fail("search", &err);
                return;
            }
        };
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("search", "No file open");
            return;
        };
        let matches = search::find_matches(buffer, &needles, search::MAX_MATCHES);
        let info = self.parse_info().ok().flatten();
        let address_of = |offset: u64| {
            info.as_ref()
                .and_then(|info| info.offset_to_address(offset))
        };
        if self.json_now {
            let entries: Vec<Value> = matches
                .iter()
                .map(|&offset| {
                    json!({
                        "offset": offset,
                        "address": address_of(offset),
                    })
                })
                .collect();
            emit_json(json!({
                "command": "search",
                "ok": true,
                "mode": mode.label(),
                "query": mode.describe(),
                "count": matches.len(),
                "matches": entries,
            }));
        } else {
            println!(
                "{} match(es) for {}",
                matches.len(),
                mode.describe()
            );
            for offset in matches.iter().take(64) {
                match address_of(*offset) {
                    Some(address) => println!(
                        "  file {offset:#x}  address {address:#x}"
                    ),
                    None => println!("  file {offset:#x}"),
                }
            }
            if matches.len() > 64 {
                println!("  … {} more matches", matches.len() - 64);
            }
        }
    }

    pub(super) fn instruction_search_command(&mut self, args: &[String]) {
        if args.is_empty() {
            self.emit_fail(
                "isearch",
                "Usage: isearch [arch] <imm <value> [width=<bits>] | seq <insn> | <insn> ... | reg <register> [read|write|readwrite] | target <address> [any|call|branch]> [reads:<reg>] [writes:<reg>]",
            );
            return;
        }
        let (arch, query_args): (disasm::Arch, &[String]) =
            if let Some(arch) = disasm::Arch::parse(&args[0]) {
                if args.len() < 2 {
                    self.emit_fail("isearch", "Missing instruction search query");
                    return;
                }
                (arch, &args[1..])
            } else {
                (disasm::Arch::default(), args)
            };
        let raw_query = query_args.join(" ");
        let query = match crate::instruction_search::InstructionQuery::parse(&raw_query) {
            Ok(query) => query,
            Err(err) => {
                self.emit_fail("isearch", &err);
                return;
            }
        };
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("isearch", "No file open");
            return;
        };
        let len = buffer.len();
        let info = self.parse_info().ok().flatten();
        let (sections, _) = crate::instruction_search::collect_sections(
            info.as_ref(),
            len,
            |offset, read_len| buffer.slice(offset, read_len),
        );
        let report = crate::instruction_search::search_sections(
            arch,
            &sections,
            &query,
            self.options,
            crate::instruction_search::SearchLimits::default(),
        );
        if self.json_now {
            emit_json(report.to_json());
        } else {
            println!(
                "{} {}: {} match(es) · scanned {} instruction(s) in {} section(s){}",
                report.arch,
                report.query,
                report.hits.len(),
                report.instructions_scanned,
                report.sections_scanned,
                if report.truncated { " (truncated)" } else { "" }
            );
            for error in &report.errors {
                println!("  warning: {error}");
            }
            for hit in &report.hits {
                println!(
                    "  {:>10}  {:>2}  {:<40}  {}",
                    format!("{:#x}", hit.address),
                    hit.size,
                    hit.text,
                    hit.detail
                );
            }
        }
    }
}
