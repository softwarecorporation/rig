//! Minimal C header scanner for simple exported function declarations.
//!
//! Intentional limits: prototypes without `{` bodies; no varargs; no macros;
//! `__attribute__(...)` / storage-class noise is stripped when present.

use crate::expose::api_scan::{ExportFn, ExportKind, FfiType, Param, TypeAdapt};
use std::path::{Path, PathBuf};

/// Scan header text for `ret name(args);` style prototypes.
pub fn scan_header_text(text: &str) -> Vec<ExportFn> {
    unambiguous_exports(scan_declarations(text, None))
}

fn scan_declarations(text: &str, cpp: Option<bool>) -> Vec<ExportFn> {
    let masked = mask_comments_and_literals(text);
    // Infer the language only from reachable linkage specs. Resolve __cplusplus
    // consistently for both halves of a guarded extern block in either pass.
    let mut declarations = active_declarations(&masked, cpp.unwrap_or(true));
    if cpp.is_none() && !declarations.explicit_c {
        declarations = active_declarations(&masked, false);
    }
    declarations.exports
}

pub fn scan_headers(paths: &[PathBuf]) -> Vec<ExportFn> {
    scan_paths(paths, None)
}

pub(super) fn scan_headers_for(paths: &[PathBuf], ecosystem: &str) -> Vec<ExportFn> {
    scan_paths(paths, Some(ecosystem == "cpp"))
}

fn scan_paths(paths: &[PathBuf], cpp: Option<bool>) -> Vec<ExportFn> {
    let mut out = Vec::new();
    for p in paths {
        let Ok(text) = std::fs::read_to_string(p) else {
            continue;
        };
        let language = match p.extension().and_then(|s| s.to_str()) {
            Some("hpp" | "hxx" | "hh") => Some(true),
            _ => cpp,
        };
        out.extend(scan_declarations(&text, language));
    }
    unambiguous_exports(out)
}

// Resolve each name once across all headers. Parameter names don't affect the ABI.
fn unambiguous_exports(exports: Vec<ExportFn>) -> Vec<ExportFn> {
    let mut by_name = std::collections::BTreeMap::<String, usize>::new();
    let mut out: Vec<Option<ExportFn>> = Vec::new();
    for export in exports {
        let Some(&index) = by_name.get(&export.export_name) else {
            by_name.insert(export.export_name.clone(), out.len());
            out.push(Some(export));
            continue;
        };
        if let Some(first) = &out[index]
            && (first.ret.native_abi() != export.ret.native_abi()
                || first
                    .params
                    .iter()
                    .map(|p| p.ty.native_abi())
                    .ne(export.params.iter().map(|p| p.ty.native_abi())))
        {
            out[index] = None;
        }
    }
    out.into_iter().flatten().collect()
}

#[derive(Default)]
struct Declarations {
    exports: Vec<ExportFn>,
    explicit_c: bool,
}

type Guard<'a> = (&'a str, &'a str);

#[derive(Clone)]
struct Linkage<'a> {
    scopes: Vec<bool>,
    // A repeated guard can close an optional scope without popping its parent
    // on the other arm. Keep at most one such pair, not every flag combination.
    alternative: Option<(Guard<'a>, Vec<bool>)>,
    // None when alternative arms supplied different prefixes for the same statement.
    pending: Option<String>,
}

impl<'a> Linkage<'a> {
    fn join(left: Option<Self>, right: Option<Self>, guard: Option<Guard<'a>>) -> Option<Self> {
        let (mut left, mut right) = match (left, right) {
            (Some(a), Some(b)) => (a, b),
            (a, b) => return a.or(b),
        };
        if left.pending != right.pending {
            left.pending = None;
        }
        if left.scopes == right.scopes && left.alternative == right.alternative {
            return Some(left);
        }
        left.collapse_alternative();
        right.collapse_alternative();
        if let Some(guard) = guard
            && left.scopes.len() != right.scopes.len()
        {
            left.alternative = Some((guard, right.scopes));
        } else {
            left.intersect_scopes(right.scopes);
        }
        Some(left)
    }

    fn collapse_alternative(&mut self) {
        if let Some((_, other)) = self.alternative.take() {
            self.intersect_scopes(other);
        }
    }

    fn intersect_scopes(&mut self, mut other: Vec<bool>) {
        // Align at the next brace to pop. A scope grants C linkage only if
        // every reachable arm has a C scope at that depth from the top.
        if self.scopes.len() < other.len() {
            std::mem::swap(&mut self.scopes, &mut other);
        }
        for c in self.scopes.iter_mut().rev() {
            *c &= other.pop().unwrap_or(false);
        }
    }

    fn scan_line(&mut self, line: &str, cpp: bool, out: &mut Declarations) {
        for part in line.split_inclusive(['{', '}', ';']) {
            let text = part.trim_end_matches(['{', '}', ';']);
            if let Some(pending) = &mut self.pending {
                for word in text.split_whitespace() {
                    if !pending.is_empty() {
                        pending.push(' ');
                    }
                    pending.push_str(word);
                }
                out.explicit_c |= pending.starts_with("extern \"C\"");
            }
            if text.len() == part.len() {
                continue;
            }

            // C++ linkage specs: `extern "C" {` … `}` blocks and `extern "C" int f(void);`.
            // Other braces (e.g. function bodies and classes) are not export scopes.
            let pending = self.pending.get_or_insert_default();
            let head = pending.as_str();
            let mut stacks = std::iter::once(&mut self.scopes)
                .chain(self.alternative.as_mut().map(|(_, scopes)| scopes));
            if part.ends_with('{') {
                let namespace = head.strip_prefix("inline ").unwrap_or(head);
                for scopes in stacks {
                    let inherited =
                        namespace.starts_with("namespace ") && scopes.last() == Some(&true);
                    scopes.push(head == "extern \"C\"" || inherited);
                }
            } else if part.ends_with('}') {
                for scopes in stacks {
                    scopes.pop();
                }
            } else {
                let in_c = stacks.all(|scopes| scopes.last().copied().unwrap_or(!cpp));
                let prototype = head.strip_prefix("extern \"C\"").or(in_c.then_some(head));
                if let Some(export) = prototype.and_then(parse_prototype_line) {
                    out.exports.push(export);
                }
            }
            pending.clear();
        }
    }
}

fn active_declarations(masked: &str, cpp: bool) -> Declarations {
    let mut out = Declarations::default();
    let mut branches = Vec::new();
    let mut active = Some(Linkage {
        scopes: Vec::new(),
        alternative: None,
        pending: Some(String::new()),
    });
    for line in masked.lines() {
        let Some(directive) = line.trim_start().strip_prefix('#') else {
            if let Some(linkage) = &mut active {
                linkage.scan_line(line, cpp, &mut out);
            }
            continue;
        };
        let directive = directive.trim_start();
        let (kind, expr) = directive.split_at(
            directive
                .find(|c: char| !c.is_ascii_alphabetic())
                .unwrap_or(directive.len()),
        );
        let key = (kind, expr.trim());
        let skipped_scopes = active
            .as_mut()
            .and_then(|state| state.alternative.take_if(|(guard, _)| *guard == key));
        // Each conditional keeps just its entry state and the joined exits,
        // rather than enumerating combinations of unknown feature flags.
        let (mut remaining, merged, guard) = match kind {
            "if" | "ifdef" | "ifndef" => (active, None, Some(key)),
            "elif" | "else" | "endif" => {
                let Some((remaining, merged, guard)) = branches.pop() else {
                    continue;
                };
                let guard = if kind == "elif" { None } else { guard };
                (remaining, Linkage::join(merged, active, guard), guard)
            }
            _ => {
                // A definition or include inside an arm may change its guard.
                if let Some(state) = &mut active {
                    state.collapse_alternative();
                }
                for (_, _, guard) in &mut branches {
                    *guard = None;
                }
                continue;
            }
        };
        if kind == "endif" {
            // Without an exhaustive arm, the entire group may have been skipped.
            active = Linkage::join(merged, remaining, guard);
            continue;
        }
        let condition = match key {
            ("else", _) => Some(true),
            ("ifdef", "__cplusplus")
            | ("if" | "elif", "__cplusplus" | "defined(__cplusplus)" | "defined __cplusplus") => {
                Some(cpp)
            }
            ("ifndef", "__cplusplus")
            | ("if" | "elif", "!defined(__cplusplus)" | "!defined __cplusplus") => Some(!cpp),
            ("if" | "elif", value) => value
                .trim_matches(['(', ')', ' ', '\t'])
                .parse::<u64>()
                .ok()
                .map(|n| n != 0),
            _ => None,
        };
        // An unknown condition leaves both this arm and later alternatives possible.
        active = match condition {
            Some(true) => remaining.take(),
            Some(false) => None,
            None => remaining.clone(),
        };
        if let (Some(skipped), Some((_, scopes))) = (&mut remaining, skipped_scopes) {
            skipped.scopes = scopes;
        }
        branches.push((remaining, merged, guard));
    }
    out
}

fn mask_comments_and_literals(text: &str) -> String {
    // C splices physical lines before recognizing comments or directives.
    let text = text.replace("\\\r\n", "").replace("\\\n", "");
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        let rest = chars.as_str();
        match ch {
            '/' if rest.starts_with('/') => {
                chars.find(|&c| c == '\n');
                out.push('\n');
            }
            '/' if rest.starts_with('*') => {
                let Some((_, tail)) = rest[1..].split_once("*/") else {
                    break;
                };
                chars = tail.chars();
                out.push(' ');
            }
            '"' | '\'' => {
                // Only the exact linkage literal has meaning to the prototype parser.
                out.push_str(if ch == '"' && rest.starts_with("C\"") {
                    "\"C\""
                } else {
                    "\"\""
                });
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        chars.next();
                    } else if c == ch {
                        break;
                    } else if c == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

fn parse_prototype_line(line: &str) -> Option<ExportFn> {
    let mut owned = line.trim().trim_end_matches(';').trim().to_string();
    if owned.contains('{')
        || owned.contains('=')
        || owned.contains("typedef")
        || owned.split_whitespace().any(|word| word == "static")
    {
        return None;
    }
    for prefix in [
        "extern ",
        "inline ",
        "__inline ",
        "__inline__ ",
        "RIG_API ",
        "API ",
    ] {
        if let Some(rest) = owned.strip_prefix(prefix) {
            owned = rest.trim().to_string();
        }
    }
    while let Some(start) = owned.find("__attribute__") {
        if let Some(rel) = find_matching_paren(&owned[start..]) {
            let abs = start + rel + 1;
            owned = format!("{}{}", &owned[..start], &owned[abs..]);
            owned = owned.split_whitespace().collect::<Vec<_>>().join(" ");
        } else {
            break;
        }
    }
    while let Some(start) = owned.find("__declspec") {
        if let Some(rel) = find_matching_paren(&owned[start..]) {
            let abs = start + rel + 1;
            owned = format!("{}{}", &owned[..start], &owned[abs..]);
            owned = owned.split_whitespace().collect::<Vec<_>>().join(" ");
        } else {
            break;
        }
    }

    let open = owned.rfind('(')?;
    let close = matching_close(&owned, open)?;
    if !owned[close + 1..].trim().is_empty() {
        return None;
    }
    let head = owned[..open].trim();
    let args_raw = owned[open + 1..close].trim();
    let (ret_raw, name) = split_ret_name(head)?;
    if matches!(name, "if" | "for" | "while" | "switch" | "return") {
        return None;
    }
    let ret = parse_c_type(ret_raw)?;
    let params = parse_c_params(args_raw)?;
    Some(ExportFn {
        export_name: name.to_string(),
        rust_callee: None,
        params,
        ret,
        ret_adapt: TypeAdapt::Identity,
        kind: ExportKind::UpstreamExternC,
        is_unsafe: false,
    })
}

fn find_matching_paren(s: &str) -> Option<usize> {
    let start = s.find('(')?;
    matching_close(s, start)
}

fn matching_close(s: &str, open: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_ret_name(head: &str) -> Option<(&str, &str)> {
    let head = head.trim();
    let bytes = head.as_bytes();
    let mut i = bytes.len();
    while i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        i -= 1;
    }
    if i == bytes.len() || i == 0 {
        return None;
    }
    let name = head[i..].trim();
    let ret = head[..i].trim();
    let first = name.chars().next()?;
    if !(first.is_ascii_alphabetic() || first == '_') || ret.is_empty() {
        return None;
    }
    Some((ret, name))
}

fn parse_c_params(args_raw: &str) -> Option<Vec<Param>> {
    let args_raw = args_raw.trim();
    if args_raw.is_empty() || args_raw == "void" {
        return Some(vec![]);
    }
    if args_raw.contains("...") {
        return None;
    }
    let mut out = Vec::new();
    for (idx, part) in split_top_level(args_raw, ',').into_iter().enumerate() {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (ty, name) = if let Some(ty) = parse_c_type(part) {
            (ty, format!("arg{idx}"))
        } else {
            let (ty, n) = split_ret_name(part)?;
            (parse_c_type(ty)?, n.to_string())
        };
        let name = match name.as_str() {
            // A trailing top-level qualifier doesn't change the parameter ABI.
            "const" | "volatile" | "restrict" => format!("arg{idx}"),
            // Never salvage an unsupported type by treating its last word as a name.
            "void" | "bool" | "_Bool" | "char" | "short" | "int" | "long" | "float" | "double"
            | "signed" | "unsigned" | "_Complex" | "_Imaginary" | "_Atomic" | "__int128" => {
                return None;
            }
            "type" | "in" | "out" | "string" | "mod" | "fn" | "let" | "pub" => format!("{name}_"),
            _ => name,
        };
        out.push(Param {
            name,
            ty,
            adapt: TypeAdapt::Identity,
        });
    }
    Some(out)
}

fn split_top_level(s: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in s.chars() {
        match ch {
            '(' | '[' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' => {
                depth -= 1;
                cur.push(ch);
            }
            c if c == sep && depth == 0 => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

fn parse_c_type(raw: &str) -> Option<FfiType> {
    let compact = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let compact = compact.replace(" *", "*").replace("* ", "*");

    // Normalize common pointer spellings first.
    match compact.as_str() {
        "const char*" | "char const*" => return Some(FfiType::ConstCChar),
        "char*" => return Some(FfiType::MutCChar),
        "const void*" | "void const*" => return Some(FfiType::ConstVoid),
        "void*" => return Some(FfiType::MutVoid),
        _ => {}
    }
    if let Some(rest) = compact.strip_suffix('*') {
        let rest = rest.trim();
        let (inner, is_const) = if let Some(r) = rest.strip_prefix("const ") {
            (r.trim(), true)
        } else if let Some(r) = rest.strip_suffix(" const") {
            (r.trim(), true)
        } else {
            (rest, false)
        };
        // multi-star: recurse
        let inner_ty = if inner.ends_with('*') {
            parse_c_type(inner)?
        } else {
            parse_c_base(inner)?
        };
        return Some(if is_const {
            FfiType::ConstPtr(Box::new(inner_ty))
        } else {
            FfiType::MutPtr(Box::new(inner_ty))
        });
    }
    parse_c_base(&compact)
}

fn parse_c_base(base: &str) -> Option<FfiType> {
    let base = base.trim();
    Some(match base {
        "void" => FfiType::Void,
        "bool" | "_Bool" => FfiType::Bool,
        "char" | "signed char" => FfiType::I8,
        "unsigned char" | "uint8_t" => FfiType::U8,
        "short" | "short int" | "signed short" | "signed short int" | "int16_t" => FfiType::I16,
        "unsigned short" | "unsigned short int" | "uint16_t" => FfiType::U16,
        "int" | "signed" | "signed int" | "int32_t" => FfiType::I32,
        "unsigned" | "unsigned int" | "uint32_t" => FfiType::U32,
        "long long" | "long long int" | "signed long long" | "int64_t" => FfiType::I64,
        "unsigned long long" | "unsigned long long int" | "uint64_t" => FfiType::U64,
        "size_t" => FfiType::Usize,
        "ptrdiff_t" | "ssize_t" => FfiType::Isize,
        "float" => FfiType::F32,
        "double" => FfiType::F64,
        "long" | "long int" | "signed long" | "signed long int" => FfiType::CLong,
        "unsigned long" | "unsigned long int" => FfiType::CULong,
        _ => return None,
    })
}

#[allow(dead_code)]
pub fn headers_under(root: &Path) -> Vec<PathBuf> {
    let mut headers = Vec::new();
    let walker = walkdir::WalkDir::new(root).max_depth(2);
    for ent in walker.into_iter().filter_map(|e| e.ok()) {
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) == Some("h") {
            headers.push(p.to_path_buf());
        }
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_declarations_cannot_shadow_the_active_signature() {
        let exports = scan_header_text(
            r#"
            #ifndef API_H
            #define API_H
            #ifdef __cplusplus
            extern "C" {
            #endif
            #if 0 /* old ABI */
            int api(int value);
            #if 1
            int disabled(void);
            #endif
            #else
            int api(int *value);
            #endif
            #ifdef __cplusplus
            }
            #endif
            #endif
            "#,
        );
        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].export_name, "api");
        assert_eq!(
            exports[0].params[0].ty,
            FfiType::MutPtr(Box::new(FfiType::I32))
        );
    }

    #[test]
    fn native_integer_aliases_agree_only_at_the_same_width_and_signedness() {
        let exports = scan_header_text(
            "long wide(unsigned long *x); int64_t wide(uint64_t *y);\n\
             long narrow(unsigned long *x); int32_t narrow(uint32_t *y);\n\
             size_t sizes(ptrdiff_t); uint64_t sizes(int64_t);\n\
             size_t short_sizes(ptrdiff_t); uint32_t short_sizes(int32_t);\n\
             long signedness(void); unsigned long signedness(void);\n\
             int params(long); int params(unsigned long);\n\
             int qual(long *x); int qual(const long *x);",
        );
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        let long = if size_of::<std::ffi::c_long>() == 8 {
            "wide"
        } else {
            "narrow"
        };
        let size = if usize::BITS == 64 {
            "sizes"
        } else {
            "short_sizes"
        };
        assert_eq!(names, [long, size]);
        assert_eq!(exports[0].ret, FfiType::CLong);
    }

    #[test]
    fn unresolved_branches_withhold_only_conflicting_signatures() {
        let exports = scan_header_text(
            r#"
            #if 0
            extern "C" int disabled(void);
            #endif
            #if FEATURE
            int api(int value);
            int result(void);
            int stable(int x);
            #elif (1)
            int api(int *value);
            double result(void);
            int stable(int y);
            #else
            int stable(double unreachable);
            #endif
            int after(void);
            "#,
        );
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        assert_eq!(names, ["stable", "after"]);
    }

    #[test]
    fn conditional_linkage_withholds_the_shared_prototype() {
        let exports = scan_header_text(
            r#"
            extern "C" int before(void);
            #if FEATURE
            extern "C++" {
            #else
            extern "C" {
            #endif
            int api(int x);
            #if FEATURE
            }
            #else
            }
            #endif
            extern "C" int after(void);
            "#,
        );
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        assert_eq!(names, ["before", "after"]);
    }

    #[test]
    fn conditional_linkage_restores_the_enclosing_c_scope() {
        let exports = scan_header_text(
            r#"
            #if defined(__cplusplus)
            extern "C" {
            #endif
            int before(void);
            #if FEATURE
            namespace api {
            #elif OTHER
            extern "C++" {
            #else
            extern "C" {
            #endif
            int uncertain(void);
            }
            int after(void);
            #ifdef __cplusplus
            }
            #endif
            int cpp_only(void);
            "#,
        );
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        assert_eq!(names, ["before", "after"]);
    }

    #[test]
    fn optional_namespace_preserves_enclosing_c_linkage() {
        for body in ["int inside(void);", "#if OTHER\nint inside(void);\n#endif"] {
            let exports = scan_header_text(&format!(
                r#"
                extern "C" {{
                #if FEATURE
                namespace api {{
                #endif
                {body}
                #if FEATURE
                }}
                #endif
                int after(void);
                }}
                int cpp_only(void);
                "#,
            ));
            let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
            assert_eq!(names, ["inside", "after"], "{body}");
        }
    }

    #[test]
    fn unconditional_close_after_optional_namespace_can_end_c_linkage() {
        let exports = scan_header_text(
            r#"
            extern "C" {
            #if FEATURE
            namespace api {
            #endif
            int inside(void);
            }
            int uncertain(void);
            #if FEATURE
            }
            #endif
            "#,
        );
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        assert_eq!(names, ["inside"]);
    }

    #[test]
    fn redefined_guard_cannot_prove_c_linkage() {
        let exports = scan_header_text(
            r#"
            #ifdef FEATURE
            extern "C" {
            #else
            #define FEATURE
            #define NO_BLOCK
            #endif
            #ifdef FEATURE
            int uncertain(void);
            #endif
            #ifndef NO_BLOCK
            }
            #endif
            extern "C" int after(void);
            "#,
        );
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        assert_eq!(names, ["after"]);
    }

    #[test]
    fn conditional_linkage_equivalent_arms_open_only_one_scope() {
        let exports = scan_header_text(
            r#"
            #if FEATURE
            extern "C" {
            #else
            int branch_cpp_only(void);
            extern "C" {
            #endif
            int shared(void);
            }
            int cpp_only(void);
            "#,
        );
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        assert_eq!(names, ["shared"]);
    }

    #[test]
    fn conditional_linkage_honors_the_selected_header_language() {
        let dir = tempfile::tempdir().unwrap();
        let paths = [dir.path().join("api.h")];
        std::fs::write(
            &paths[0],
            r#"
            #if defined __cplusplus
            extern "C" {
            #else
            int c_only(void);
            #endif
            int shared(void);
            #ifdef __cplusplus
            }
            #endif
            int plain(void);
            "#,
        )
        .unwrap();
        for (language, expected) in [
            ("cpp", &["shared"][..]),
            ("c", &["c_only", "shared", "plain"][..]),
        ] {
            let exports = scan_headers_for(&paths, language);
            let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
            assert_eq!(names, expected, "{language}");
        }
    }

    #[test]
    fn conditional_linkage_accounts_for_an_implicit_else_and_split_prefixes() {
        let exports = scan_header_text(
            r#"
            #if FEATURE
            extern "C" {
            #endif
            int uncertain_block(void);
            #if FEATURE
            }
            #endif
            #if OTHER
            extern "C"
            #endif
            int uncertain_single(void);
            #if FEATURE
            extern "C"
            #else
            extern "C"
            #endif
            int shared(void);
            "#,
        );
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        assert_eq!(names, ["shared"]);
    }

    #[test]
    fn quoted_delimiters_and_comment_markers_do_not_change_scope() {
        let exports = scan_header_text(
            r#"
            static const char *brace = "{";
            int api(int value);
            static const char *noise = "\"; int fake(void); // /*"; int next(void);
            static const char quote = '\''; int quoted(void);
            static const char open = '{';
            /* " } int hidden(void); */
            static const char *slash = "\\"; // ' } \
            int still_commented(void);
            int last(void);
            "#,
        );
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        assert_eq!(names, ["api", "next", "quoted", "last"]);
    }

    #[test]
    fn cpp_requires_c_linkage_even_in_h_files() {
        let dir = tempfile::tempdir().unwrap();
        let paths = [dir.path().join("a.h"), dir.path().join("b.hpp")];
        std::fs::write(
            &paths[0],
            r#"
            int before(); extern "C" { int c_api();
                namespace api { int first(); inline namespace v2 { int second(); }
                    class Hidden { int method(); }; }
                extern "C++" { int inner(); } int also_c(); }
            namespace other { int hidden(); }
            int cpp_only(); extern "C" int single(); int after();
        "#,
        )
        .unwrap();
        std::fs::write(&paths[1], "int only_cpp();").unwrap();
        let exports = scan_headers_for(&paths, "cpp");
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        assert_eq!(names, ["c_api", "first", "second", "also_c", "single"]);
        std::fs::write(&paths[0], "int plain(); static int local();").unwrap();
        assert!(scan_headers_for(&paths, "cpp").is_empty());
        let c = scan_headers_for(&paths, "c");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].export_name, "plain");
    }

    #[test]
    fn scans_prototypes_inside_extern_c_blocks() {
        let text = "#ifdef __cplusplus\nextern \"C\" {\n#endif\nint cxx_add(int a, int b);\n#ifdef __cplusplus\n}\n#endif\nextern \"C\" double cxx_half(double x);\n";
        let names: Vec<_> = scan_header_text(text)
            .into_iter()
            .map(|e| e.export_name)
            .collect();
        assert_eq!(names, vec!["cxx_add", "cxx_half"]);
        for spacing in ["", "  ", "\n", "\n\t"] {
            let header = format!("extern \"C\"{spacing}{{\nint add(int a, int b);\n}}");
            assert_eq!(scan_header_text(&header)[0].export_name, "add");
        }
    }

    #[test]
    fn unsupported_type_specifiers_are_not_parameter_names() {
        for param in [
            "long double",
            "long double x",
            "double _Complex",
            "unsigned __int128",
            "long unsigned",
            "char unsigned",
        ] {
            let header = format!(r#"extern "C" {{ int f({param}); }}"#);
            assert!(scan_header_text(&header).is_empty(), "{param}");
        }
    }

    #[test]
    fn named_and_const_qualified_parameters_keep_their_types() {
        let exports = scan_header_text(r#"extern "C" { int f(long long x, int const); }"#);
        let params: Vec<_> = exports[0]
            .params
            .iter()
            .map(|p| (p.name.as_str(), &p.ty))
            .collect();
        assert_eq!(params, [("x", &FfiType::I64), ("arg1", &FfiType::I32)]);
    }

    #[test]
    fn scans_simple_prototypes() {
        let hdr = r#"
#pragma once
/* comment */
int flatlib_add(int a, int b);
const char *flatlib_name(void);
void flatlib_touch(uint8_t *data, size_t len);
int flatlib_scale(
    int value,
    int factor
);
"#;
        let exports = scan_header_text(hdr);
        let names: Vec<_> = exports.iter().map(|e| e.export_name.as_str()).collect();
        assert!(names.contains(&"flatlib_add"), "{names:?}");
        assert!(names.contains(&"flatlib_name"), "{names:?}");
        assert!(names.contains(&"flatlib_touch"), "{names:?}");
        assert!(names.contains(&"flatlib_scale"), "{names:?}");
        let add = exports
            .iter()
            .find(|e| e.export_name == "flatlib_add")
            .unwrap();
        assert_eq!(add.ret, FfiType::I32);
        assert_eq!(add.params.len(), 2);
        let name = exports
            .iter()
            .find(|e| e.export_name == "flatlib_name")
            .unwrap();
        assert_eq!(name.ret, FfiType::ConstCChar);
    }
}
