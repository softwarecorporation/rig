use crate::manifest::lock;
use anyhow::{Context, Result};
use std::path::Path;

/// Idempotently ensure `mod rig_bindings;` exists in lib.rs or main.rs.
pub fn ensure_rust_mod_decl(root: &Path) -> Result<()> {
    for candidate in ["src/lib.rs", "src/main.rs"] {
        let path = root.join(candidate);
        if !path.is_file() {
            continue;
        }
        let text = lock::read(&path)?;
        if text.contains("mod rig_bindings") || text.contains("pub mod rig_bindings") {
            return Ok(());
        }
        let decl = "mod rig_bindings;\n";
        let new_text = if text.starts_with("//!") {
            // after module docs
            let mut lines = text.lines().peekable();
            let mut out = String::new();
            while let Some(line) = lines.peek() {
                if line.starts_with("//!") || line.trim().is_empty() {
                    out.push_str(lines.next().unwrap());
                    out.push('\n');
                } else {
                    break;
                }
            }
            out.push_str(decl);
            for line in lines {
                out.push_str(line);
                out.push('\n');
            }
            out
        } else {
            format!("{decl}{text}")
        };
        lock::write(&path, new_text).with_context(|| format!("update {}", path.display()))?;
        return Ok(());
    }
    Ok(())
}

/// Add or update a dependency in the host Cargo.toml using toml_edit.
pub fn cargo_add_dep(
    cargo_toml: &Path,
    name: &str,
    version: &str,
    git: Option<&str>,
    features: Option<&[String]>,
    default_features: Option<bool>,
) -> Result<()> {
    let text = lock::read(cargo_toml).with_context(|| format!("read {}", cargo_toml.display()))?;
    let mut doc: toml_edit::DocumentMut = text.parse().context("parse Cargo.toml")?;
    let deps = doc
        .entry("dependencies")
        .or_insert(toml_edit::Item::Table(toml_edit::Table::new()))
        .as_table_mut()
        .context("dependencies table")?;

    if let Some(git) = git {
        let mut table = toml_edit::InlineTable::new();
        table.insert("git", git.into());
        if version != "git" && version != "*" && !version.is_empty() {
            table.insert("rev", version.into());
        }
        if let Some(feats) = features {
            let mut arr = toml_edit::Array::new();
            for f in feats {
                arr.push(f.as_str());
            }
            table.insert("features", arr.into());
        }
        if default_features == Some(false) {
            table.insert("default-features", false.into());
        }
        deps[name] = toml_edit::Item::Value(toml_edit::Value::InlineTable(table));
    } else if let Some(feats) = features {
        let mut table = toml_edit::InlineTable::new();
        table.insert("version", version.into());
        let mut arr = toml_edit::Array::new();
        for f in feats {
            arr.push(f.as_str());
        }
        table.insert("features", arr.into());
        if default_features == Some(false) {
            table.insert("default-features", false.into());
        }
        deps[name] = toml_edit::Item::Value(toml_edit::Value::InlineTable(table));
    } else if default_features == Some(false) {
        let mut table = toml_edit::InlineTable::new();
        table.insert("version", version.into());
        table.insert("default-features", false.into());
        deps[name] = toml_edit::Item::Value(toml_edit::Value::InlineTable(table));
    } else {
        deps[name] = toml_edit::value(version);
    }

    lock::write(cargo_toml, doc.to_string())
        .with_context(|| format!("write {}", cargo_toml.display()))?;
    Ok(())
}

pub fn cargo_remove_dep(cargo_toml: &Path, name: &str) -> Result<bool> {
    if !cargo_toml.is_file() {
        return Ok(false);
    }
    let text = lock::read(cargo_toml)?;
    let mut doc: toml_edit::DocumentMut = text.parse()?;
    let Some(deps) = doc.get_mut("dependencies").and_then(|i| i.as_table_mut()) else {
        return Ok(false);
    };
    let removed = deps.remove(name).is_some();
    if removed {
        lock::write(cargo_toml, doc.to_string())?;
    }
    Ok(removed)
}

/// Idempotent build.zig patch: link the rig-built cdylib (Zig 0.14+ / 0.16 API).
///
/// Inserts **per-package** markers and wires `root_module.addLibraryPath` +
/// `linkSystemLibrary` + `addRPath` + `addIncludePath` for the façade under
/// `lib_hint`. Multiple `rig add` / `rig sync` calls accumulate without clobbering.
pub fn patch_build_zig_link(
    build_zig: &Path,
    pkg: &str,
    lib_hint: &str,
    lib_name: &str,
) -> Result<()> {
    let begin = format!("// rig-expose-begin:{pkg}");
    let end = format!("// rig-expose-end:{pkg}");
    let mut text = match lock::read(build_zig) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };

    // Migrate legacy single unscoped region once (first multi-pkg sync).
    const LEGACY_BEGIN: &str = "// rig-expose-begin";
    const LEGACY_END: &str = "// rig-expose-end";
    let has_scoped = text
        .lines()
        .any(|l| l.trim().starts_with("// rig-expose-begin:"));
    if !has_scoped {
        let legacy = text.lines().any(|l| l.trim() == LEGACY_BEGIN)
            && text.lines().any(|l| l.trim() == LEGACY_END);
        if legacy {
            // Drop the entire legacy block; per-pkg blocks replace it.
            if let (Some(s), Some(e)) = (text.find(LEGACY_BEGIN), text.find(LEGACY_END)) {
                let s = text[..s].rfind('\n').map(|i| i + 1).unwrap_or(0);
                let end_idx = e + LEGACY_END.len();
                let end_idx = if text[end_idx..].starts_with('\n') {
                    end_idx + 1
                } else {
                    end_idx
                };
                text.replace_range(s..end_idx, "");
            }
        }
    }

    let block = format!(
        "    {begin}\n    // rig: link `{pkg}` façade `{lib_name}` from {lib_hint}\n    exe.root_module.addLibraryPath(b.path(\"{lib_hint}\"));\n    exe.root_module.addRPath(b.path(\"{lib_hint}\"));\n    exe.root_module.addIncludePath(b.path(\"{lib_hint}\"));\n    exe.root_module.linkSystemLibrary(\"{lib_name}\", .{{}});\n    {end}\n"
    );

    let has_region =
        text.lines().any(|l| l.trim() == begin) && text.lines().any(|l| l.trim() == end);
    if has_region {
        if let (Some(s), Some(e)) = (text.find(&begin), text.find(&end)) {
            let s = text[..s].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let end_idx = e + end.len();
            text.replace_range(s..end_idx, block.trim_end());
            if !text[s..].starts_with('\n') && s > 0 {
                // keep surrounding newlines tidy
            }
            if !text[end_idx.min(text.len())..].starts_with('\n') {
                // replace_range already removed old end; ensure newline after block
            }
            // Ensure a trailing newline after the replaced block
            let after = s + block.trim_end().len();
            if after >= text.len() || !text[after..].starts_with('\n') {
                text.insert(after.min(text.len()), '\n');
            }
        }
    } else if let Some(idx) = text.find("b.installArtifact(exe);") {
        text.insert_str(idx, &format!("\n{block}\n    "));
    } else {
        text.push('\n');
        text.push_str(&block);
    }
    lock::write(build_zig, text)?;
    Ok(())
}

/// The package's build script: `[package] build = "…"`, else `build.rs`.
/// `None` when the manifest sets `build = false`.
fn build_script_path(root: &Path) -> Result<Option<std::path::PathBuf>> {
    let cargo = lock::read(&root.join("Cargo.toml")).unwrap_or_default();
    let doc: toml::Table = cargo.parse().unwrap_or_default();
    match doc.get("package").and_then(|p| p.get("build")) {
        Some(toml::Value::String(s)) => Ok(Some(root.join(s))),
        Some(toml::Value::Boolean(false)) => Ok(None),
        _ => Ok(Some(root.join("build.rs"))),
    }
}

fn build_rs_markers(name: &str) -> (String, String) {
    (
        format!("\n    // rig-link-begin:{name}\n"),
        format!("    // rig-link-end:{name}\n"),
    )
}

/// Idempotently add link-search and Unix rpath lines for a rig-built native library
/// to the Rust host's build script (created when absent), between
/// per-package `rig-link` markers at the top of each top-level `fn main`.
/// Cargo applies `rustc-link-arg` only to the host package's own link targets.
/// Downstream binaries using a Rust library host need their own rpath or loader search path.
pub fn patch_build_rs_link(root: &Path, name: &str, native_rel: &str) -> Result<()> {
    let Some(path) = build_script_path(root)? else {
        anyhow::bail!(
            "Cargo.toml sets `build = false`; rig needs a build script to link `{name}` \
             (add `cargo:rustc-link-search=native={native_rel}` yourself or enable build.rs)"
        );
    };
    let text = match lock::read(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            "// Build script — rig manages the rig-link blocks.\nfn main() {\n}\n".into()
        }
        Err(e) => return Err(e.into()),
    };
    let text = strip_build_rs_link(&text, name);
    let script = syn::parse_file(&text).with_context(|| format!("parse {}", path.display()))?;
    let mains: Vec<_> = script
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Fn(f) if f.sig.ident == "main" => Some(f),
            _ => None,
        })
        .collect();
    if mains.is_empty() {
        anyhow::bail!(
            "{} needs at least one top-level main to link `{name}`",
            path.display()
        );
    }
    // syn strips the BOM and shebang before computing spans.
    let prefix_len = text.len() - text.trim_start_matches('\u{feff}').len()
        + script.shebang.as_ref().map_or(0, String::len);
    let rel = native_rel.replace('\\', "/").replace('"', "\\\"");
    let (begin, end) = build_rs_markers(name);
    let block = format!(
        r#"{begin}    {{
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("{rel}");
        println!("cargo:rustc-link-search=native={{}}", dir.display());
        if std::env::var_os("CARGO_CFG_UNIX").is_some() {{
            println!("cargo:rustc-link-arg=-Xlinker");
            println!("cargo:rustc-link-arg=-rpath");
            println!("cargo:rustc-link-arg=-Xlinker");
            println!("cargo:rustc-link-arg={{}}", dir.display());
        }}
    }}
{end}"#
    );
    let mut out = text;
    let block = if out.contains("\r\n") {
        block.replace('\n', "\r\n")
    } else {
        block
    };
    // Work backwards so earlier insertions cannot shift later entry points.
    for main in mains.into_iter().rev() {
        // syn includes `//!` and `/*! ... */` in the function's inner attributes.
        // With none, insert right after the brace so `fn main() {}` works too.
        let anchor = main
            .attrs
            .iter()
            .rfind(|attr| matches!(attr.style, syn::AttrStyle::Inner(_)))
            .map_or_else(
                || main.block.brace_token.span.open(),
                |attr| attr.bracket_token.span.close(),
            );
        let mut at = prefix_len + anchor.byte_range().end;
        // proc_macro2 includes the CR but not the LF in a `//!` span.
        if out[..at].ends_with('\r') && out[at..].starts_with('\n') {
            at -= 1;
        }
        out.insert_str(at, &block);
    }
    lock::write(&path, out).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Remove `name`'s rig-link block from the build script, if present.
pub fn unpatch_build_rs_link(root: &Path, name: &str) -> Result<()> {
    let Some(path) = build_script_path(root)? else {
        return Ok(());
    };
    let text = match lock::read(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let stripped = strip_build_rs_link(&text, name);
    if stripped != text {
        lock::write(&path, stripped)?;
    }
    Ok(())
}

fn strip_build_rs_link(text: &str, name: &str) -> String {
    let (begin, end) = build_rs_markers(name);
    strip_blocks(text, &begin, &end, true)
}

pub(crate) fn strip_blocks(text: &str, begin: &str, end: &str, leading_newline: bool) -> String {
    let mut body = String::new();
    let mut offset = 0;
    let mut start = None;
    let mut keep = 0;
    for line in text.split_inclusive('\n') {
        if line.trim() == begin.trim() {
            start = Some(offset);
        } else if line.trim() == end.trim()
            && let Some(at) = start.take()
        {
            let prefix = &text[keep..at];
            body.push_str(if leading_newline {
                prefix
                    .strip_suffix("\r\n")
                    .or_else(|| prefix.strip_suffix('\n'))
                    .unwrap_or(prefix)
            } else {
                prefix
            });
            keep = offset + line.len();
        }
        offset += line.len();
    }
    body.push_str(&text[keep..]);
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_rs_link_block_goes_inside_an_empty_main_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let original =
            "// Example: fn main() {}\nconst EXAMPLE: &str = \"fn main() {}\";\nfn main () {}\n";
        std::fs::write(dir.path().join("build.rs"), original).unwrap();
        patch_build_rs_link(dir.path(), "foo", "target/rig/foo").unwrap();
        patch_build_rs_link(dir.path(), "foo", "target/rig/foo").unwrap();
        let patched = std::fs::read_to_string(dir.path().join("build.rs")).unwrap();
        syn::parse_file(&patched).unwrap();
        assert!(patched.starts_with(original.trim_end_matches("}\n")));
        assert_eq!(
            patched.matches("rig-link-begin:foo").count(),
            1,
            "{patched}"
        );
        assert!(
            patched.find("rig-link-end:foo").unwrap() < patched.rfind('}').unwrap(),
            "block escaped main:\n{patched}"
        );
        unpatch_build_rs_link(dir.path(), "foo").unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("build.rs")).unwrap(),
            original
        );
    }
    use std::fs;

    #[test]
    fn build_rs_crlf_round_trip_preserves_unrelated_markers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("build.rs");
        let original =
            "fn main() {\r\n    // rig-link-begin:foobar\r\n    // rig-link-end:foobar\r\n}\r\n";
        fs::write(&path, original).unwrap();
        for _ in 0..2 {
            patch_build_rs_link(dir.path(), "foo", "target/rig/foo").unwrap();
        }
        assert_eq!(
            fs::read_to_string(&path)
                .unwrap()
                .matches("rig-link-begin:foo\r\n")
                .count(),
            1
        );
        unpatch_build_rs_link(dir.path(), "foo").unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), original);
    }

    #[test]
    fn build_rs_conditional_mains_each_get_repeatable_link_blocks() {
        let source = r##"// Example: fn main() {}
/* fn main() {} */
const EXAMPLE: &str = r#"fn main() {}"#;
mod helper { pub fn main() {} }
#[cfg(unix)]
fn main() {}
#[cfg(not(unix))]
fn main() {
    #![allow(unused_variables)]
    /*! Build without Unix tools. */
    //! Keep all inner docs before the link blocks.
    println!("unchanged");
}
"##;
        for newline in ["\n", "\r\n"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("build.rs");
            let original = source.replace('\n', newline);
            fs::write(&path, &original).unwrap();
            patch_build_rs_link(dir.path(), "foobar", "target/rig/foobar").unwrap();
            let other_package = fs::read_to_string(&path).unwrap();
            patch_build_rs_link(dir.path(), "foo", "target/rig/old").unwrap();
            patch_build_rs_link(dir.path(), "foo", "target/rig/foo").unwrap();
            let patched = fs::read_to_string(&path).unwrap();
            patch_build_rs_link(dir.path(), "foo", "target/rig/foo").unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), patched);
            assert!(!patched.contains("target/rig/old"));
            assert_eq!(
                patched
                    .matches(&format!("// rig-link-begin:foo{newline}"))
                    .count(),
                2
            );
            if newline == "\r\n" {
                assert!(!patched.replace("\r\n", "").contains('\n'));
            }
            let script = syn::parse_file(&patched).unwrap();
            let mains: Vec<_> = script
                .items
                .iter()
                .filter_map(|item| match item {
                    syn::Item::Fn(f) if f.sig.ident == "main" => Some(f),
                    _ => None,
                })
                .collect();
            assert_eq!(mains.len(), 2);
            for main in mains {
                let body = &patched[main.block.brace_token.span.open().byte_range().end
                    ..main.block.brace_token.span.close().byte_range().start];
                for package in ["foo", "foobar"] {
                    assert_eq!(
                        body.matches(&format!("// rig-link-begin:{package}{newline}"))
                            .count(),
                        1
                    );
                    assert_eq!(
                        body.matches(&format!("// rig-link-end:{package}{newline}"))
                            .count(),
                        1
                    );
                }
                assert!(body.contains("target/rig/foo"));
            }
            unpatch_build_rs_link(dir.path(), "foo").unwrap();
            unpatch_build_rs_link(dir.path(), "foo").unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), other_package);
            unpatch_build_rs_link(dir.path(), "foobar").unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), original);
        }
    }

    #[test]
    fn patch_build_zig_accumulates_packages() {
        let dir = tempfile::tempdir().unwrap();
        let build = dir.path().join("build.zig");
        fs::write(
            &build,
            r#"const std = @import("std");
pub fn build(b: *std.Build) void {
    const exe = b.addExecutable(.{ .name = "demo", .root_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = b.graph.host,
        .optimize = .Debug,
    })});
    b.installArtifact(exe);
}
"#,
        )
        .unwrap();
        patch_build_zig_link(&build, "sha2", "target/rig/sha2", "sha2_ffi").unwrap();
        patch_build_zig_link(&build, "rx4", "target/rig/rx4", "rx4_ffi").unwrap();
        let text = fs::read_to_string(&build).unwrap();
        assert!(text.contains("// rig-expose-begin:sha2"));
        assert!(text.contains("// rig-expose-begin:rx4"));
        assert!(text.contains("linkSystemLibrary(\"sha2_ffi\""));
        assert!(text.contains("linkSystemLibrary(\"rx4_ffi\""));
        // Idempotent update
        patch_build_zig_link(&build, "sha2", "target/rig/sha2", "sha2_ffi").unwrap();
        let text2 = fs::read_to_string(&build).unwrap();
        assert_eq!(
            text2.matches("// rig-expose-begin:sha2").count(),
            1,
            "sha2 block should remain unique"
        );
    }
}
