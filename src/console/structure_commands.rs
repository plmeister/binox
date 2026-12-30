use super::*;

impl Console {
    pub(super) fn structure_command(&mut self, args: &[String]) {
        let Some(sub) = args.first().map(String::as_str) else {
            self.emit_fail(
                "struct",
                "Usage: struct add <file> | list | show <name> [base] | remove <name> | clear",
            );
            return;
        };
        match sub {
            "add" | "load" => {
                let raw_path = args[1..].join(" ");
                if raw_path.trim().is_empty() {
                    self.emit_fail("struct", "Usage: struct add <file.json>");
                    return;
                }
                let path = match crate::util::resolve_path(&raw_path) {
                    Ok(path) => path,
                    Err(err) => {
                        self.emit_fail("struct", &err);
                        return;
                    }
                };
                let text = match std::fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(err) => {
                        self.emit_fail(
                            "struct",
                            &format!("Could not read {}: {err}", path.display()),
                        );
                        return;
                    }
                };
                let defs = match crate::structures::parse_structure_json(&text) {
                    Ok(defs) => defs,
                    Err(err) => {
                        self.emit_fail("struct", &err);
                        return;
                    }
                };
                let Some(doc_path) = self.path.clone() else {
                    self.emit_fail("struct", "No file open (structures are stored in its sidecar)");
                    return;
                };
                let mut annotations = crate::annotations::Annotations::load(&doc_path);
                let mut names = Vec::new();
                let mut changed = false;
                for def in &defs {
                    changed |= annotations.set_structure(def);
                    names.push(def.name.clone());
                }
                if changed {
                    if let Err(err) = annotations.save(&doc_path) {
                        self.emit_fail("struct", &format!("Could not save annotations: {err}"));
                        return;
                    }
                }
                if self.json_now {
                    emit_json(json!({
                        "command": "struct",
                        "ok": true,
                        "action": "add",
                        "structures": names,
                        "changed": changed,
                        "source": path.display().to_string(),
                    }));
                } else {
                    println!(
                        "Loaded {} structure definition(s) from {}: {}",
                        names.len(),
                        path.display(),
                        names.join(", ")
                    );
                }
            }
            "list" | "ls" => {
                let Some(doc_path) = self.path.clone() else {
                    self.emit_fail("struct", "No file open");
                    return;
                };
                let annotations = crate::annotations::Annotations::load(&doc_path);
                let names: Vec<String> = annotations.structures().keys().cloned().collect();
                if self.json_now {
                    let items: Vec<Value> = annotations
                        .structures()
                        .iter()
                        .map(|(name, value)| {
                            let fields = value
                                .get("fields")
                                .and_then(Value::as_array)
                                .map(Vec::len)
                                .unwrap_or(0);
                            json!({"name": name, "fields": fields})
                        })
                        .collect();
                    emit_json(json!({
                        "command": "struct",
                        "ok": true,
                        "action": "list",
                        "structures": items,
                    }));
                } else if names.is_empty() {
                    println!("No structure definitions in the sidecar");
                } else {
                    for (name, value) in annotations.structures() {
                        let fields = value
                            .get("fields")
                            .and_then(Value::as_array)
                            .map(Vec::len)
                            .unwrap_or(0);
                        println!("{name} ({fields} field(s))");
                    }
                }
            }
            "show" | "parse" => {
                let Some(name) = args.get(1) else {
                    self.emit_fail("struct", "Usage: struct show <name> [base_offset]");
                    return;
                };
                let base = match args.get(2) {
                    Some(raw) => match crate::util::parse_offset(raw) {
                        Ok(base) => base,
                        Err(err) => {
                            self.emit_fail("struct", &err);
                            return;
                        }
                    },
                    None => 0,
                };
                let Some(doc_path) = self.path.clone() else {
                    self.emit_fail("struct", "No file open");
                    return;
                };
                let annotations = crate::annotations::Annotations::load(&doc_path);
                let def = match annotations.structure_def(name) {
                    Ok(Some(def)) => def,
                    Ok(None) => {
                        self.emit_fail("struct", &format!("No structure named '{name}'"));
                        return;
                    }
                    Err(err) => {
                        self.emit_fail("struct", &err);
                        return;
                    }
                };
                let info = self.parse_info().ok().flatten();
                let len = self.buffer.as_ref().map(DocumentBuffer::len).unwrap_or(0);
                let rebase = self.rebase;
                let resolver = |space, target| {
                    crate::structures::resolve_reference(
                        info.as_ref(),
                        len,
                        rebase,
                        space,
                        target,
                    )
                };
                let parsed = {
                    let Some(buffer) = self.buffer.as_ref() else {
                        self.emit_fail("struct", "No file open");
                        return;
                    };
                    crate::structures::parse_structure_with(
                        &def,
                        base,
                        len,
                        |offset, read_len| {
                            let end = offset.checked_add(read_len as u64)?;
                            (end <= len).then(|| buffer.slice(offset, read_len))
                        },
                        &resolver,
                    )
                };
                if self.json_now {
                    let mut value = parsed.to_json();
                    if let Value::Object(ref mut object) = value {
                        object.insert("command".into(), Value::String("struct".into()));
                        object.insert("ok".into(), Value::Bool(true));
                        object.insert("action".into(), Value::String("show".into()));
                    }
                    emit_json(value);
                } else {
                    println!(
                        "{} @ {:#x} ({} bytes{})",
                        parsed.name,
                        parsed.base_offset,
                        parsed.size,
                        if parsed.truncated { ", truncated" } else { "" }
                    );
                    for field in &parsed.fields {
                        print_parsed_field(field, 0);
                    }
                }
            }
            "remove" | "delete" | "rm" => {
                let Some(name) = args.get(1) else {
                    self.emit_fail("struct", "Usage: struct remove <name>");
                    return;
                };
                let Some(doc_path) = self.path.clone() else {
                    self.emit_fail("struct", "No file open");
                    return;
                };
                let mut annotations = crate::annotations::Annotations::load(&doc_path);
                let removed = annotations.remove_structure(name);
                if removed {
                    if let Err(err) = annotations.save(&doc_path) {
                        self.emit_fail("struct", &format!("Could not save annotations: {err}"));
                        return;
                    }
                }
                if self.json_now {
                    emit_json(json!({
                        "command": "struct",
                        "ok": true,
                        "action": "remove",
                        "name": name,
                        "removed": removed,
                    }));
                } else if removed {
                    println!("Removed structure '{name}'");
                } else {
                    println!("No structure named '{name}'");
                }
            }
            "clear" => {
                let Some(doc_path) = self.path.clone() else {
                    self.emit_fail("struct", "No file open");
                    return;
                };
                let mut annotations = crate::annotations::Annotations::load(&doc_path);
                let cleared = annotations.clear_structures();
                if cleared {
                    if let Err(err) = annotations.save(&doc_path) {
                        self.emit_fail("struct", &format!("Could not save annotations: {err}"));
                        return;
                    }
                }
                if self.json_now {
                    emit_json(json!({
                        "command": "struct",
                        "ok": true,
                        "action": "clear",
                        "cleared": cleared,
                    }));
                } else if cleared {
                    println!("Cleared all structure definitions");
                } else {
                    println!("No structure definitions to clear");
                }
            }
            other => {
                self.emit_fail(
                    "struct",
                    &format!(
                        "Unknown struct subcommand '{other}'. Usage: struct add <file> | list | show <name> [base] | remove <name> | clear"
                    ),
                );
            }
        }
    }
}
