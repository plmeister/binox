//! Symbol name demangling for C++ (Itanium/MSVC), Rust (legacy/v0), and
//! plain C names. Returns the original string unchanged when it is not a
//! recognised mangled symbol.

use std::borrow::Cow;

/// Demangle a symbol name, returning the original text when unrecognised.
pub fn demangle(raw: &str) -> Cow<'_, str> {
    match demangle_opt(raw) {
        Some(name) => Cow::Owned(name),
        None => Cow::Borrowed(raw),
    }
}

/// Demangle a symbol name, returning `None` if nothing changed.
pub fn demangle_opt(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }

    // MSVC: ?func@@...
    if let Some(name) = raw.strip_prefix('?') {
        let _ = name;
        if let Ok(out) = msvc_demangler::demangle(raw, msvc_demangler::DemangleFlags::llvm()) {
            let out = out.trim().to_string();
            if !out.is_empty() && out != raw {
                return Some(out);
            }
        }
    }

    // Rust v0: _R...
    if raw.starts_with("_R") || raw.starts_with("__R") {
        if let Some(out) = rust_demangle(raw) {
            return Some(out);
        }
    }

    // Rust legacy names share Itanium `_ZN..E` syntax but end in a 17-char
    // `h<16 hex>` hash component; use rustc-demangle so the hash is stripped.
    if raw.starts_with("_ZN") || raw.starts_with("__ZN") {
        let is_rust = looks_like_rust_legacy(raw);
        if is_rust {
            if let Some(out) = rust_demangle(raw) {
                return Some(out);
            }
        }
        if let Some(out) = cpp_demangle(raw) {
            return Some(out);
        }
        if let Some(out) = rust_demangle(raw) {
            return Some(out);
        }
        return None;
    }

    if raw.starts_with("_Z") || raw.starts_with("__Z") {
        if let Some(out) = cpp_demangle(raw) {
            return Some(out);
        }
    }

    // Mach-O leading underscore before an Itanium name, e.g. `__ZN...`.
    if let Some(stripped) = raw.strip_prefix('_') {
        if stripped.starts_with("_Z") {
            if let Some(out) = cpp_demangle(stripped) {
                return Some(out);
            }
            if let Some(out) = rust_demangle(stripped) {
                return Some(out);
            }
        }
    }

    None
}

fn cpp_demangle(raw: &str) -> Option<String> {
    let symbol = cpp_demangle::Symbol::new(raw).ok()?;
    let out = symbol
        .demangle_with_options(&cpp_demangle::DemangleOptions::default())
        .ok()?;
    (!out.is_empty() && out != raw).then_some(out)
}

fn rust_demangle(raw: &str) -> Option<String> {
    let symbol = rustc_demangle::try_demangle(raw).ok()?;
    let out = format!("{symbol:#}");
    (!out.is_empty() && out != raw).then_some(out)
}

fn looks_like_rust_legacy(raw: &str) -> bool {
    let Some(body) = raw.strip_suffix('E') else {
        return false;
    };
    // Encoded hash component is `17h` followed by 16 hex digits.
    let Some(pos) = body.rfind("17h") else {
        return false;
    };
    let tail = &body[pos + 3..];
    tail.len() == 16 && tail.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_itanium_cpp_names() {
        let out = demangle("_ZN5space3fooEibc");
        assert_eq!(out, "space::foo(int, bool, char)");
    }

    #[test]
    fn demangles_rust_v0_and_legacy_names() {
        let legacy = demangle("_ZN4core3fmt3num17h0123456789abcdefE");
        assert_eq!(legacy, "core::fmt::num");
        let v0 = demangle("_RNvCs1234_7example4main");
        assert!(v0.contains("example::main"), "got {v0}");
    }

    #[test]
    fn demangles_msvc_names() {
        let out = demangle("?cc_cdecl@@YAHXZ");
        assert!(out.contains("cc_cdecl"), "got {out}");
        assert!(!out.starts_with('?'));
    }

    #[test]
    fn plain_names_are_unchanged() {
        assert_eq!(demangle("main"), "main");
        assert_eq!(demangle("System.Console::WriteLine"), "System.Console::WriteLine");
        assert!(demangle_opt("main").is_none());
    }
}
