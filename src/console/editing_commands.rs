use super::*;

impl Console {
    pub(super) fn patch_bytes(&mut self, args: &[String]) {
        let Some(offset_raw) = args.first() else {
            self.emit_fail("patch", "Usage: patch <offset> <hex bytes>");
            return;
        };
        let Some(offset) = parse_number(offset_raw) else {
            self.emit_fail("patch", &format!("Bad offset: {offset_raw}"));
            return;
        };
        let bytes = match crate::util::parse_hex_pattern(&args[1..].join(" ")) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.emit_fail("patch", &err);
                return;
            }
        };
        let Some(buffer) = self.buffer.as_mut() else {
            self.emit_fail("patch", "No file open");
            return;
        };
        match patch::apply_overwrite(buffer, offset, &bytes) {
            Ok(len) => {
                if self.json_now {
                    emit_json(json!({
                        "command": "patch",
                        "ok": true,
                        "offset": offset,
                        "length": len,
                        "bytes": hex_bytes(&bytes),
                        "dirty": buffer.is_dirty(),
                    }));
                } else {
                    println!("Patched {len} byte(s) at {offset:#x} (unsaved)");
                }
            }
            Err(err) => self.emit_fail("patch", &err),
        }
    }

    pub(super) fn patch_nop(&mut self, args: &[String]) {
        let Some(arch_raw) = args.first() else {
            self.emit_fail("nop", "Usage: nop <arch> <offset> [length]");
            return;
        };
        let Some(arch) = disasm::Arch::parse(arch_raw) else {
            self.emit_fail("nop", &format!("Unknown architecture: {arch_raw}"));
            return;
        };
        let Some(offset_raw) = args.get(1) else {
            self.emit_fail("nop", "Usage: nop <arch> <offset> [length]");
            return;
        };
        let Some(offset) = parse_number(offset_raw) else {
            self.emit_fail("nop", &format!("Bad offset: {offset_raw}"));
            return;
        };
        let (_, instruction_width) = patch::nop_encoding(arch);
        let length = match args.get(2) {
            Some(raw) => match parse_number(raw) {
                Some(value) => value,
                None => {
                    self.emit_fail("nop", &format!("Bad length: {raw}"));
                    return;
                }
            },
            None => instruction_width as u64,
        };
        let Some(buffer) = self.buffer.as_mut() else {
            self.emit_fail("nop", "No file open");
            return;
        };
        match patch::apply_nop(buffer, arch, offset, length) {
            Ok(bytes) => {
                if self.json_now {
                    emit_json(json!({
                        "command": "nop",
                        "ok": true,
                        "arch": arch.label(),
                        "offset": offset,
                        "length": bytes.len(),
                        "bytes": hex_bytes(&bytes),
                        "dirty": buffer.is_dirty(),
                    }));
                } else {
                    println!(
                        "NOP-filled {} byte(s) at {offset:#x} for {} (unsaved)",
                        bytes.len(),
                        arch.label()
                    );
                }
            }
            Err(err) => self.emit_fail("nop", &err),
        }
    }

    pub(super) fn save_buffer(&mut self, args: &[String]) {
        let path = match args.first() {
            Some(raw) => match crate::util::resolve_path(raw) {
                Ok(path) => path,
                Err(err) => {
                    self.emit_fail("save", &format!("Bad path: {err}"));
                    return;
                }
            },
            None => match self.path.clone() {
                Some(path) => path,
                None => {
                    self.emit_fail("save", "Usage: save <path> (no path is associated with this document)");
                    return;
                }
            },
        };
        let Some(buffer) = self.buffer.as_mut() else {
            self.emit_fail("save", "No file open");
            return;
        };
        match buffer.save(&path) {
            Ok(written) => {
                self.path = Some(path.clone());
                if self.json_now {
                    emit_json(json!({
                        "command": "save",
                        "ok": true,
                        "path": path.display().to_string(),
                        "bytes": written,
                    }));
                } else {
                    println!("Saved {written} byte(s) to {}", path.display());
                }
            }
            Err(err) => self.emit_fail("save", &format!("Could not save: {err}")),
        }
    }
}
