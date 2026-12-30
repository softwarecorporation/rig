//! Public-API scan for simple extern-C-friendly Rust functions.
//!
//! Parses crate sources with `syn`, following the module tree from the lib
//! entry point, and collects:
//! 1. Existing `#[no_mangle] extern "C"` / `extern "C"` exports (re-exported as-is).
//! 2. Plain `pub fn` / `pub const fn` with only FFI-safe scalar/pointer types
//!    (wrapped as `{crate}_{fn}`).
//!
//! Honest skips: generics, traits/`impl` methods, `async`, tuples/arrays,
//! `&mut str` / `&mut [u8]` / `&[T]` (`T != u8`) / other refs, owned `String`/`Vec`,
//! bare `str` as a return, non-`repr(C)` structs, `f16`/`f128`, `Option<scalar>`
//! (non-niche), `dyn Trait`.
//! Wrapped: `&str` / `&[u8]` (elided / `'a` / `'static` / `'_`) as (`*const u8`,
//! `usize` len). Niches: `Option<*T>` / `Option<NonNull<_>>` / `NonNull` / `NonZero*`.
//! `extern "C-unwind"` ≈ `extern "C"`. Frontiers: `docs/AUTOWRAP.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use syn::ext::IdentExt;

/// Canonical FFI type used across façade + host binders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FfiType {
    Void,
    U8,
    U16,
    U32,
    U64,
    Usize,
    I8,
    I16,
    I32,
    I64,
    Isize,
    CLong,
    CULong,
    F32,
    F64,
    Bool,
    /// `*const c_char` / C string
    ConstCChar,
    MutCChar,
    ConstVoid,
    MutVoid,
    ConstPtr(Box<FfiType>),
    MutPtr(Box<FfiType>),
}

impl FfiType {
    pub fn rust_ty(&self) -> String {
        match self {
            Self::CLong => "core::ffi::c_long".into(),
            Self::CULong => "core::ffi::c_ulong".into(),
            Self::Void => "()".into(),
            Self::U8 => "u8".into(),
            Self::U16 => "u16".into(),
            Self::U32 => "u32".into(),
            Self::U64 => "u64".into(),
            Self::Usize => "usize".into(),
            Self::I8 => "i8".into(),
            Self::I16 => "i16".into(),
            Self::I32 => "i32".into(),
            Self::I64 => "i64".into(),
            Self::Isize => "isize".into(),
            Self::F32 => "f32".into(),
            Self::F64 => "f64".into(),
            Self::Bool => "bool".into(),
            Self::ConstCChar => "*const c_char".into(),
            Self::MutCChar => "*mut c_char".into(),
            Self::ConstVoid => "*const c_void".into(),
            Self::MutVoid => "*mut c_void".into(),
            Self::ConstPtr(inner) => format!("*const {}", inner.rust_ty()),
            Self::MutPtr(inner) => format!("*mut {}", inner.rust_ty()),
        }
    }

    pub fn c_ty(&self) -> String {
        match self {
            Self::CLong => "long".into(),
            Self::CULong => "unsigned long".into(),
            Self::Void => "void".into(),
            Self::U8 => "uint8_t".into(),
            Self::U16 => "uint16_t".into(),
            Self::U32 => "uint32_t".into(),
            Self::U64 => "uint64_t".into(),
            Self::Usize => "size_t".into(),
            Self::I8 => "int8_t".into(),
            Self::I16 => "int16_t".into(),
            Self::I32 => "int32_t".into(),
            Self::I64 => "int64_t".into(),
            Self::Isize => "ptrdiff_t".into(),
            Self::F32 => "float".into(),
            Self::F64 => "double".into(),
            Self::Bool => "bool".into(),
            Self::ConstCChar => "const char *".into(),
            Self::MutCChar => "char *".into(),
            Self::ConstVoid => "const void *".into(),
            Self::MutVoid => "void *".into(),
            Self::ConstPtr(inner) => format!("const {} *", inner.c_ty_base()),
            Self::MutPtr(inner) => format!("{} *", inner.c_ty_base()),
        }
    }

    fn c_ty_base(&self) -> String {
        match self {
            Self::ConstPtr(_)
            | Self::MutPtr(_)
            | Self::ConstCChar
            | Self::MutCChar
            | Self::ConstVoid
            | Self::MutVoid => self.c_ty(),
            other => other.c_ty(),
        }
    }

    pub fn zig_ty(&self) -> String {
        match self {
            Self::CLong => "c_long".into(),
            Self::CULong => "c_ulong".into(),
            Self::Void => "void".into(),
            Self::U8 => "u8".into(),
            Self::U16 => "u16".into(),
            Self::U32 => "u32".into(),
            Self::U64 => "u64".into(),
            Self::Usize => "usize".into(),
            Self::I8 => "i8".into(),
            Self::I16 => "i16".into(),
            Self::I32 => "i32".into(),
            Self::I64 => "i64".into(),
            Self::Isize => "isize".into(),
            Self::F32 => "f32".into(),
            Self::F64 => "f64".into(),
            Self::Bool => "bool".into(),
            Self::ConstCChar => "[*:0]const u8".into(),
            Self::MutCChar => "[*:0]u8".into(),
            Self::ConstVoid => "?*const anyopaque".into(),
            Self::MutVoid => "?*anyopaque".into(),
            Self::ConstPtr(inner) => format!("[*]const {}", inner.zig_ty()),
            Self::MutPtr(inner) => format!("[*]{}", inner.zig_ty()),
        }
    }

    pub fn nim_ty(&self) -> String {
        match self {
            Self::CLong => "clong".into(),
            Self::CULong => "culong".into(),
            Self::Void => "".into(),
            Self::U8 => "uint8".into(),
            Self::U16 => "uint16".into(),
            Self::U32 => "uint32".into(),
            Self::U64 => "uint64".into(),
            Self::Usize => "csize_t".into(),
            Self::I8 => "int8".into(),
            Self::I16 => "int16".into(),
            Self::I32 => "cint".into(),
            Self::I64 => "int64".into(),
            Self::Isize => "csize_t".into(),
            Self::F32 => "cfloat".into(),
            Self::F64 => "cdouble".into(),
            Self::Bool => "bool".into(),
            Self::ConstCChar | Self::MutCChar => "cstring".into(),
            Self::ConstVoid | Self::MutVoid => "pointer".into(),
            Self::ConstPtr(inner) | Self::MutPtr(inner) => format!("ptr {}", inner.nim_ty()),
        }
    }

    pub fn csharp_ty(&self) -> String {
        match self {
            Self::CLong => "CLong".into(),
            Self::CULong => "CULong".into(),
            Self::Void => "void".into(),
            Self::U8 => "byte".into(),
            Self::U16 => "ushort".into(),
            Self::U32 => "uint".into(),
            Self::U64 => "ulong".into(),
            Self::Usize => "UIntPtr".into(),
            Self::I8 => "sbyte".into(),
            Self::I16 => "short".into(),
            Self::I32 => "int".into(),
            Self::I64 => "long".into(),
            Self::Isize => "IntPtr".into(),
            Self::F32 => "float".into(),
            Self::F64 => "double".into(),
            Self::Bool => "bool".into(),
            Self::ConstCChar | Self::MutCChar => "string".into(),
            Self::ConstVoid | Self::MutVoid => "IntPtr".into(),
            Self::ConstPtr(inner) if matches!(inner.as_ref(), Self::U8) => "byte[]".into(),
            Self::MutPtr(inner) if matches!(inner.as_ref(), Self::U8) => "byte[]".into(),
            Self::ConstPtr(_) | Self::MutPtr(_) => "IntPtr".into(),
        }
    }

    pub fn d_ty(&self) -> String {
        match self {
            Self::CLong => "core.stdc.config.c_long".into(),
            Self::CULong => "core.stdc.config.c_ulong".into(),
            Self::Void => "void".into(),
            Self::U8 => "ubyte".into(),
            Self::U16 => "ushort".into(),
            Self::U32 => "uint".into(),
            Self::U64 => "ulong".into(),
            Self::Usize => "size_t".into(),
            Self::I8 => "byte".into(),
            Self::I16 => "short".into(),
            Self::I32 => "int".into(),
            Self::I64 => "long".into(),
            Self::Isize => "ptrdiff_t".into(),
            Self::F32 => "float".into(),
            Self::F64 => "double".into(),
            Self::Bool => "bool".into(),
            Self::ConstCChar => "const(char)*".into(),
            Self::MutCChar => "char*".into(),
            Self::ConstVoid => "const(void)*".into(),
            Self::MutVoid => "void*".into(),
            Self::ConstPtr(inner) => format!("const({})*", inner.d_ty()),
            Self::MutPtr(inner) => format!("{}*", inner.d_ty()),
        }
    }

    // V and Hare have no built-in C long alias. These binders target the
    // native library built on this host.
    fn native_long(unsigned: bool) -> Self {
        match (size_of::<core::ffi::c_long>(), unsigned) {
            (4, false) => Self::I32,
            (4, true) => Self::U32,
            (_, false) => Self::I64,
            (_, true) => Self::U64,
        }
    }

    pub fn v_ty(&self) -> String {
        match self {
            Self::CLong => Self::native_long(false).v_ty(),
            Self::CULong => Self::native_long(true).v_ty(),
            Self::Void => "".into(),
            Self::U8 => "u8".into(),
            Self::U16 => "u16".into(),
            Self::U32 => "u32".into(),
            Self::U64 => "u64".into(),
            Self::Usize => "usize".into(),
            Self::I8 => "i8".into(),
            Self::I16 => "i16".into(),
            Self::I32 => "int".into(),
            Self::I64 => "i64".into(),
            Self::Isize => "isize".into(),
            Self::F32 => "f32".into(),
            Self::F64 => "f64".into(),
            Self::Bool => "bool".into(),
            Self::ConstCChar | Self::MutCChar => "&char".into(),
            Self::ConstVoid | Self::MutVoid => "voidptr".into(),
            Self::ConstPtr(inner) | Self::MutPtr(inner) => format!("&{}", inner.v_ty()),
        }
    }

    pub fn odin_ty(&self) -> String {
        match self {
            Self::CLong => "c.long".into(),
            Self::CULong => "c.ulong".into(),
            Self::Void => "".into(),
            Self::U8 => "u8".into(),
            Self::U16 => "u16".into(),
            Self::U32 => "u32".into(),
            Self::U64 => "u64".into(),
            Self::Usize => "uint".into(),
            Self::I8 => "i8".into(),
            Self::I16 => "i16".into(),
            Self::I32 => "i32".into(),
            Self::I64 => "i64".into(),
            Self::Isize => "int".into(),
            Self::F32 => "f32".into(),
            Self::F64 => "f64".into(),
            Self::Bool => "bool".into(),
            Self::ConstCChar => "cstring".into(),
            Self::MutCChar => "cstring".into(),
            Self::ConstVoid => "rawptr".into(),
            Self::MutVoid => "rawptr".into(),
            Self::ConstPtr(inner) => format!("^{}", inner.odin_ty()),
            Self::MutPtr(inner) => format!("^{}", inner.odin_ty()),
        }
    }

    pub fn hare_ty(&self) -> String {
        match self {
            Self::CLong => Self::native_long(false).hare_ty(),
            Self::CULong => Self::native_long(true).hare_ty(),
            Self::Void => "void".into(),
            Self::U8 => "u8".into(),
            Self::U16 => "u16".into(),
            Self::U32 => "u32".into(),
            Self::U64 => "u64".into(),
            Self::Usize => "size".into(),
            Self::I8 => "i8".into(),
            Self::I16 => "i16".into(),
            Self::I32 => "i32".into(),
            Self::I64 => "i64".into(),
            Self::Isize => "size".into(),
            Self::F32 => "f32".into(),
            Self::F64 => "f64".into(),
            Self::Bool => "bool".into(),
            Self::ConstCChar => "*const char".into(),
            Self::MutCChar => "*char".into(),
            Self::ConstVoid => "*const void".into(),
            Self::MutVoid => "*void".into(),
            Self::ConstPtr(inner) => format!("*const {}", inner.hare_ty()),
            Self::MutPtr(inner) => format!("*{}", inner.hare_ty()),
        }
    }

    pub fn needs_stddef(&self) -> bool {
        matches!(self, Self::Usize | Self::Isize)
            || matches!(self, Self::ConstPtr(inner) | Self::MutPtr(inner) if inner.needs_stddef())
    }

    pub fn needs_stdbool(&self) -> bool {
        matches!(self, Self::Bool)
            || matches!(self, Self::ConstPtr(inner) | Self::MutPtr(inner) if inner.needs_stdbool())
    }
}

/// How a Rust source type maps across the C façade boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TypeAdapt {
    /// Same representation on both sides.
    #[default]
    Identity,
    /// `Option<*T>` ↔ nullable raw pointer.
    OptionPtr,
    /// `Option<NonNull<T>>` ↔ nullable raw pointer.
    OptionNonNull,
    /// `NonNull<T>` ↔ non-null `*mut T` (null in → early-return zero/null).
    NonNull,
    /// `NonZero*` ↔ integer (zero in → zero/nullish out).
    NonZero,
    /// `&str` ↔ (`*const u8`, `usize` len). This param is the pointer; the next
    /// synthetic `{name}_len` param supplies the byte length (UTF-8).
    StrSlice,
    /// `&[u8]` ↔ (`*const u8`, `usize` len). Same pairing as [`TypeAdapt::StrSlice`].
    ByteSlice,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub ty: FfiType,
    pub adapt: TypeAdapt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    /// Discovery markers (`_abi_version`, `_version`, `_name`).
    Marker,
    /// Hand-written known enrichment (rx4 / sha2).
    Enrichment,
    /// Re-export of an upstream `extern "C"` symbol (same name).
    UpstreamExternC,
    /// Auto-generated wrap of a plain Rust `pub fn`.
    AutoWrap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportFn {
    pub export_name: String,
    /// Path used in the façade body, e.g. `libm::sqrt` or empty for markers.
    pub rust_callee: Option<String>,
    pub params: Vec<Param>,
    pub ret: FfiType,
    pub ret_adapt: TypeAdapt,
    pub kind: ExportKind,
    pub is_unsafe: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    pub exports: Vec<ExportFn>,
    /// Explicit linker names, including definitions the façade cannot call.
    pub(crate) upstream_symbols: std::collections::HashSet<String>,
    pub skipped_generics: usize,
    pub skipped_async: usize,
    pub skipped_unfriendly: usize,
    pub skipped_impl_methods: usize,
    /// `pub fn`s in private modules that are not re-exported at the crate root.
    pub skipped_private: usize,
    /// Source files `syn` could not parse (their items are not exported).
    pub parse_errors: usize,
    pub source_root: Option<PathBuf>,
}

fn crate_ident(name: &str) -> String {
    name.replace('-', "_")
}

/// Parse a single Rust type token into [`FfiType`].
pub fn parse_ffi_type(raw: &str) -> Option<FfiType> {
    parse_ffi_type_adapted(raw).map(|(ty, _)| ty)
}

/// Parse a Rust type into an FFI type plus boundary adaptation.
pub fn parse_ffi_type_adapted(raw: &str) -> Option<(FfiType, TypeAdapt)> {
    let t = raw
        .trim()
        .trim_start_matches("mut ")
        .trim()
        .replace(' ', "");
    let t = t.as_str();

    // `Option<T>` is FFI-safe iff `T` has a niche matching C nullability /
    // NonZero layout (raw pointers, NonNull, NonZero*). Scalars like
    // `Option<i32>` are rejected.
    if let Some(inner) = strip_wrapped(t, "Option") {
        return parse_option_inner(inner);
    }
    if let Some(inner) = strip_wrapped(t, "core::option::Option") {
        return parse_option_inner(inner);
    }
    if let Some(inner) = strip_wrapped(t, "std::option::Option") {
        return parse_option_inner(inner);
    }

    // `NonNull<T>` ≡ `*mut T` for C ABI purposes.
    if let Some(inner) = strip_wrapped(t, "NonNull")
        .or_else(|| strip_wrapped(t, "core::ptr::NonNull"))
        .or_else(|| strip_wrapped(t, "std::ptr::NonNull"))
    {
        let (inner_ty, _) = parse_ffi_type_adapted(inner)?;
        return Some((FfiType::MutPtr(Box::new(inner_ty)), TypeAdapt::NonNull));
    }

    // `*const ()` / `*mut ()` are common opaque void-pointer spellings; handle
    // before the blanket `(` reject (which exists to skip tuples).
    if t == "*const()" {
        return Some((FfiType::ConstVoid, TypeAdapt::Identity));
    }
    if t == "*mut()" {
        return Some((FfiType::MutVoid, TypeAdapt::Identity));
    }

    if matches!(t, "f16" | "f128" | "str" | "String" | "char")
        || t.contains('<')
        || t.contains('(')
        || t.contains('[')
        || t.contains('&')
        || t.contains("impl")
    {
        return None;
    }
    let ty = match t {
        "()" | "void" => FfiType::Void,
        "u8" | "core::ffi::c_uchar" | "std::os::raw::c_uchar" | "libc::c_uchar" => FfiType::U8,
        "u16" | "core::ffi::c_ushort" | "std::os::raw::c_ushort" | "libc::c_ushort" => FfiType::U16,
        "u32" | "core::ffi::c_uint" | "std::os::raw::c_uint" | "libc::c_uint" => FfiType::U32,
        "u64" | "core::ffi::c_ulonglong" | "std::os::raw::c_ulonglong" | "libc::c_ulonglong" => {
            FfiType::U64
        }
        "usize" | "core::ffi::c_size_t" | "libc::size_t" => FfiType::Usize,
        "i8" | "core::ffi::c_schar" | "std::os::raw::c_schar" | "libc::c_schar" => FfiType::I8,
        "i16" | "core::ffi::c_short" | "std::os::raw::c_short" | "libc::c_short" => FfiType::I16,
        "i32" | "core::ffi::c_int" | "std::os::raw::c_int" | "libc::c_int" => FfiType::I32,
        "i64" | "core::ffi::c_longlong" | "std::os::raw::c_longlong" | "libc::c_longlong" => {
            FfiType::I64
        }
        "isize" | "core::ffi::c_ssize_t" | "libc::ssize_t" => FfiType::Isize,
        "f32" | "core::ffi::c_float" | "std::os::raw::c_float" | "libc::c_float" => FfiType::F32,
        "f64" | "core::ffi::c_double" | "std::os::raw::c_double" | "libc::c_double" => FfiType::F64,
        "bool" => FfiType::Bool,
        // NonZero* share ABI with the inner integer (and with Option<NonZero*>).
        "NonZeroU8" | "core::num::NonZeroU8" | "std::num::NonZeroU8" => FfiType::U8,
        "NonZeroU16" | "core::num::NonZeroU16" | "std::num::NonZeroU16" => FfiType::U16,
        "NonZeroU32" | "core::num::NonZeroU32" | "std::num::NonZeroU32" => FfiType::U32,
        "NonZeroU64" | "core::num::NonZeroU64" | "std::num::NonZeroU64" => FfiType::U64,
        "NonZeroUsize" | "core::num::NonZeroUsize" | "std::num::NonZeroUsize" => FfiType::Usize,
        "NonZeroI8" | "core::num::NonZeroI8" | "std::num::NonZeroI8" => FfiType::I8,
        "NonZeroI16" | "core::num::NonZeroI16" | "std::num::NonZeroI16" => FfiType::I16,
        "NonZeroI32" | "core::num::NonZeroI32" | "std::num::NonZeroI32" => FfiType::I32,
        "NonZeroI64" | "core::num::NonZeroI64" | "std::num::NonZeroI64" => FfiType::I64,
        "NonZeroIsize" | "core::num::NonZeroIsize" | "std::num::NonZeroIsize" => FfiType::Isize,
        "*constc_char"
        | "*constcore::ffi::c_char"
        | "*conststd::os::raw::c_char"
        | "*conststd::ffi::c_char"
        | "*constlibc::c_char"
        | "*consti8" => FfiType::ConstCChar,
        "*mutc_char"
        | "*mutcore::ffi::c_char"
        | "*mutstd::os::raw::c_char"
        | "*mutstd::ffi::c_char"
        | "*mutlibc::c_char"
        | "*muti8" => FfiType::MutCChar,
        "*constc_void"
        | "*constcore::ffi::c_void"
        | "*conststd::os::raw::c_void"
        | "*conststd::ffi::c_void"
        | "*constlibc::c_void"
        | "*const()" => FfiType::ConstVoid,
        "*mutc_void"
        | "*mutcore::ffi::c_void"
        | "*mutstd::os::raw::c_void"
        | "*mutstd::ffi::c_void"
        | "*mutlibc::c_void"
        | "*mut()" => FfiType::MutVoid,
        other if other.starts_with("*const") => {
            let (inner, _) = parse_ffi_type_adapted(&other["*const".len()..])?;
            FfiType::ConstPtr(Box::new(inner))
        }
        other if other.starts_with("*mut") => {
            let (inner, _) = parse_ffi_type_adapted(&other["*mut".len()..])?;
            FfiType::MutPtr(Box::new(inner))
        }
        _ => return None,
    };
    let adapt = if is_nonzero_name(t) {
        TypeAdapt::NonZero
    } else {
        TypeAdapt::Identity
    };
    Some((ty, adapt))
}

fn strip_wrapped<'a>(t: &'a str, wrapper: &str) -> Option<&'a str> {
    let prefix = format!("{wrapper}<");
    let rest = t.strip_prefix(&prefix)?;
    let mut depth = 1i32;
    for (i, ch) in rest.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    let end = i + ch.len_utf8();
                    if end == rest.len() {
                        return Some(&rest[..i]);
                    }
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_option_inner(inner: &str) -> Option<(FfiType, TypeAdapt)> {
    let (ty, inner_adapt) = parse_ffi_type_adapted(inner)?;
    match (ty, inner_adapt) {
        (
            ty @ (FfiType::ConstCChar
            | FfiType::MutCChar
            | FfiType::ConstVoid
            | FfiType::MutVoid
            | FfiType::ConstPtr(_)
            | FfiType::MutPtr(_)),
            TypeAdapt::NonNull,
        ) => Some((ty, TypeAdapt::OptionNonNull)),
        (
            ty @ (FfiType::ConstCChar
            | FfiType::MutCChar
            | FfiType::ConstVoid
            | FfiType::MutVoid
            | FfiType::ConstPtr(_)
            | FfiType::MutPtr(_)),
            _,
        ) => Some((ty, TypeAdapt::OptionPtr)),
        // NonZero* already collapsed to integers; Option<NonZeroU32> ≡ u32.
        (ty, TypeAdapt::NonZero) => Some((ty, TypeAdapt::NonZero)),
        _ => None,
    }
}

fn is_nonzero_name(t: &str) -> bool {
    let base = t.rsplit("::").next().unwrap_or(t);
    base.starts_with("NonZero")
}

enum SharedBorrow {
    Str,
    Bytes,
}

/// Shared `&str` / `&[u8]` after space-stripping. Lifetimes may glue to the
/// type (`&'a str` → `&'astr`). Any `mut` after `&` is rejected.
fn parse_shared_str_or_bytes(ty_norm: &str) -> Option<SharedBorrow> {
    let rest = ty_norm.strip_prefix('&')?;
    if rest.starts_with("mut") {
        return None;
    }
    if let Some(after_lt) = rest.strip_prefix('\'') {
        if let Some(mid) = after_lt.strip_suffix("[u8]") {
            if mid.is_empty() || mid.contains("mut") {
                return None;
            }
            if mid.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Some(SharedBorrow::Bytes);
            }
            return None;
        }
        if let Some(mid) = after_lt
            .strip_suffix("str")
            .filter(|_| !after_lt.contains('['))
        {
            if mid.is_empty() || mid.contains("mut") {
                return None;
            }
            if mid.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Some(SharedBorrow::Str);
            }
            return None;
        }
        return None;
    }
    match rest {
        "str" => Some(SharedBorrow::Str),
        "[u8]" => Some(SharedBorrow::Bytes),
        _ => None,
    }
}

/// Append one Rust parameter (expanding `&str` / `&[u8]` into ptr + len).
fn push_param(out: &mut Vec<Param>, name: &str, ty_raw: &str) -> Option<()> {
    // Avoid C/Rust keyword collisions in generated headers
    let mut name = match name {
        raw if raw.starts_with("r#") => format!("{}_", plain_ident(raw)),
        "type" | "in" | "out" | "string" | "mod" | "fn" | "let" | "pub" => format!("{name}_"),
        _ => name.to_string(),
    };
    // Expand shared `&str` / `&[u8]` (any lifetime) into (ptr, len).
    // `&mut str` / `&mut [u8]` / `&[T]` (T != u8) stay unfriendly skips.
    let ty_norm = ty_raw.replace(' ', "");
    let borrow = parse_shared_str_or_bytes(&ty_norm);
    while out.iter().any(|param| {
        param.name == name
            || (borrow.is_some() && param.name.strip_suffix("_len") == Some(name.as_str()))
    }) {
        name.push('_');
    }
    if let Some(kind) = borrow {
        let adapt = match kind {
            SharedBorrow::Str => TypeAdapt::StrSlice,
            SharedBorrow::Bytes => TypeAdapt::ByteSlice,
        };
        out.push(Param {
            name: name.clone(),
            ty: FfiType::ConstPtr(Box::new(FfiType::U8)),
            adapt,
        });
        out.push(Param {
            name: format!("{name}_len"),
            ty: FfiType::Usize,
            adapt: TypeAdapt::Identity,
        });
        return Some(());
    }
    let (ty, adapt) = parse_ffi_type_adapted(ty_raw)?;
    out.push(Param { name, ty, adapt });
    Some(())
}

/// Scan a crate source root (`Cargo.toml` + lib entry) by parsing it with `syn`.
///
/// Follows the module tree from the library entry point (`[lib] path`, else
/// `src/lib.rs`, else `lib.rs`) so callee paths are real (`crate::a::b::f`).
/// Exports only free `pub fn`s reachable from outside the crate: through a
/// chain of `pub mod`s, or via a `pub use` of a function or module. Items under
/// `#[cfg(..)]` can reserve names but never supply wrappers. Skips `impl`/trait
/// methods, `extern` import blocks, and macro bodies as callable exports.
pub fn scan_crate_sources(crate_root: &Path, package_name: &str) -> ScanReport {
    let (lib, bare_imports) = lib_entry(crate_root);
    let mut scan = SynScan {
        report: ScanReport {
            source_root: Some(crate_root.to_path_buf()),
            ..Default::default()
        },
        safe: crate_ident(package_name),
        bare_imports,
        fns: Vec::new(),
        other_values: Vec::new(),
        uses: Vec::new(),
        bindings: BTreeMap::new(),
        types: BTreeMap::new(),
        public_types: Vec::new(),
        active: BTreeSet::new(),
    };
    let Some(lib) = lib else {
        return scan.report;
    };
    scan.walk_file(&lib, &[], Scope::Public, lib.parent().unwrap_or(crate_root));
    scan.resolve_imports();

    // Two distinct values reaching the same glob name make that Rust path
    // ambiguous. A suffixed C symbol cannot fix an ambiguous Rust callee.
    let modules = scan.public_modules();
    let mut claims = BTreeMap::new();
    let functions = std::mem::take(&mut scan.fns);
    for (path, depth) in scan
        .other_values
        .iter()
        .map(|(path, depth)| (path, *depth))
        .chain(functions.iter().map(|f| (&f.path, 0)))
    {
        for alias in scan.aliases(path, Namespace::Value, true, &path[..depth]) {
            *claims.entry(path_key(&alias)).or_insert(0) += 1;
        }
    }
    let mut candidates = Vec::new();
    for found in functions {
        let mut path = found.path;
        let mut callable = found.public_chain;
        if !callable {
            if let Some(alias) = scan
                .aliases(&path, Namespace::Value, false, &[])
                .into_iter()
                .filter(|alias| claims[&path_key(alias)] == 1)
                .filter_map(|alias| {
                    let (leaf, module) = alias.split_last()?;
                    Some(child_path(modules.get(module)?, leaf))
                })
                .min_by_key(Vec::len)
            {
                path = alias;
                callable = true;
            } else if found.item.sig.abi.is_none()
                || exported_symbol(&found.item.attrs, &found.item.sig.ident.to_string()).is_none()
            {
                scan.report.skipped_private += 1;
                continue;
            }
        }
        let callee = format!("{}::{}", scan.safe, path.join("::"));
        let export_stem = path
            .iter()
            .map(|s| plain_ident(s))
            .collect::<Vec<_>>()
            .join("_");
        if let Some(export) = classify_item_fn(
            &found.item,
            &scan.safe,
            &export_stem,
            callee,
            &mut scan.report,
        ) && (callable || export.kind == ExportKind::UpstreamExternC)
        {
            candidates.push((path.len(), export));
        }
    }
    // A real symbol cannot be renamed. Give the next claim to the shallowest
    // Rust path, and never use a suffix already claimed by another declaration.
    candidates.sort_by_key(|(depth, e)| (e.kind != ExportKind::UpstreamExternC, *depth));
    let mut reserved: BTreeSet<_> = candidates
        .iter()
        .map(|(_, e)| e.export_name.clone())
        .collect();
    let mut seen = BTreeSet::new();
    let upstream = &scan.report.upstream_symbols;
    for (_, mut export) in candidates {
        if !seen.insert(export.export_name.clone())
            || (export.kind != ExportKind::UpstreamExternC
                && upstream.contains(&export.export_name))
        {
            if export.kind == ExportKind::UpstreamExternC {
                continue;
            }
            for i in 2.. {
                let name = format!("{}_{i}", export.export_name);
                if !upstream.contains(&name) && reserved.insert(name.clone()) {
                    export.export_name = name;
                    break;
                }
            }
        }
        scan.report.exports.push(export);
    }
    scan.report
}

fn plain_ident(name: &str) -> &str {
    name.strip_prefix("r#").unwrap_or(name)
}

fn child_path(module: &[String], leaf: impl Into<String>) -> Vec<String> {
    let mut path = module.to_vec();
    path.push(leaf.into());
    path
}

fn path_key(path: &[String]) -> Vec<String> {
    path.iter().map(|s| plain_ident(s).to_owned()).collect()
}

fn binding_key(module: &[String], name: &str) -> Vec<String> {
    let mut key = path_key(module);
    key.push(plain_ident(name).to_owned());
    key
}

fn same_path(left: &[String], right: &[String]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(a, b)| plain_ident(a) == plain_ident(b))
}

struct FoundFn {
    path: Vec<String>,
    public_chain: bool,
    item: syn::ItemFn,
}

#[derive(Clone, Copy, PartialEq)]
enum Namespace {
    Type,
    Value,
}

enum BareImports {
    CrateRoot,
    CurrentModule,
    Unknown,
}

#[derive(Clone, Copy, PartialEq)]
enum Scope {
    Public,
    Private,
    // Conditional contents can compete for a path, never supply a wrapper.
    Conditional,
}

impl Scope {
    fn nested(self, public: bool, attrs: &[syn::Attribute]) -> Self {
        if self == Self::Conditional || has_cfg(attrs) {
            Self::Conditional
        } else if self == Self::Public && public {
            Self::Public
        } else {
            Self::Private
        }
    }
}

struct SynScan {
    report: ScanReport,
    safe: String,
    bare_imports: BareImports,
    fns: Vec<FoundFn>,
    // Declaration path and the length of its visible ancestor prefix.
    other_values: Vec<(Vec<String>, usize)>,
    uses: Vec<Reexport>,
    // A possible binding blocks a callable glob, but only a definite one
    // rules out competitors from the glob in every configuration.
    bindings: BTreeMap<Vec<String>, BTreeMap<String, bool>>,
    types: BTreeMap<Vec<String>, bool>,
    // Public types compete for a name, but only modules expose descendants.
    public_types: Vec<(Vec<String>, bool)>,
    active: BTreeSet<PathBuf>,
}

#[derive(Clone)]
struct Reexport {
    // Compare sources as keys; keep the destination spelling for Rust callees.
    source: Vec<String>,
    module: Vec<String>,
    public: bool,
    conditional: bool,
    type_only: bool,
    // A glob preserves the leaf name of each direct child.
    alias: Option<String>,
}

impl SynScan {
    fn walk_file(
        &mut self,
        path: &Path,
        module: &[String],
        scope: Scope,
        dir: &Path,
    ) -> Option<Scope> {
        let text = std::fs::read_to_string(path).ok()?;
        let key = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        if !self.active.insert(key.clone()) {
            self.report.parse_errors += 1;
            return None;
        }
        let result = match syn::parse_file(&text) {
            Ok(f) if !cfg_disabled(&f.attrs) => {
                let scope = scope.nested(true, &f.attrs);
                self.walk_items(&f.items, module, scope, dir, path.parent().unwrap_or(dir));
                Some(scope)
            }
            Ok(_) => None,
            Err(_) => {
                self.report.parse_errors += 1;
                None
            }
        };
        self.active.remove(&key);
        result
    }

    // Explicit value bindings win over globs, even if private or declared later.
    fn bind(&mut self, module: &[String], name: String, definite: bool) {
        *self
            .bindings
            .entry(path_key(module))
            .or_default()
            .entry(name)
            .or_default() |= definite;
    }

    fn bind_unresolved(&mut self, module: &[String], name: &str) {
        self.types.entry(binding_key(module, name)).or_default();
        self.bind(module, plain_ident(name).to_owned(), false);
    }

    fn bind_other_value(
        &mut self,
        module: &[String],
        ident: &syn::Ident,
        public: bool,
        attrs: &[syn::Attribute],
        scope: Scope,
    ) {
        if cfg_disabled(attrs) {
            return;
        }
        self.bind(
            module,
            ident.unraw().to_string(),
            scope != Scope::Conditional && !has_cfg(attrs),
        );
        // A feature can introduce a competing value even though we cannot
        // generate a wrapper that depends on that feature being enabled.
        if public {
            self.other_values
                .push((child_path(module, ident.to_string()), 0));
        }
    }

    fn bind_type(
        &mut self,
        module: &[String],
        ident: &syn::Ident,
        public: bool,
        definite: bool,
        is_module: bool,
    ) {
        let path = child_path(module, ident.to_string());
        *self.types.entry(path_key(&path)).or_default() |= definite;
        if public {
            self.public_types.push((path, is_module && definite));
        }
    }

    fn record_symbol(&mut self, attrs: &[syn::Attribute], ident: &syn::Ident) {
        if !attrs.is_empty() && !cfg_disabled(attrs) {
            self.report.upstream_symbols.extend(linker_names(
                attrs,
                &ident.unraw().to_string(),
                true,
            ));
        }
    }

    fn walk_items(
        &mut self,
        items: &[syn::Item],
        module: &[String],
        scope: Scope,
        dir: &Path,
        source_dir: &Path,
    ) {
        let definite = |attrs: &[syn::Attribute]| scope != Scope::Conditional && !has_cfg(attrs);
        for item in items {
            let ty = match item {
                syn::Item::Struct(s) => Some((&s.ident, &s.vis, &s.attrs)),
                syn::Item::Type(t) => Some((&t.ident, &t.vis, &t.attrs)),
                syn::Item::Trait(t) => Some((&t.ident, &t.vis, &t.attrs)),
                syn::Item::TraitAlias(t) => Some((&t.ident, &t.vis, &t.attrs)),
                syn::Item::Union(u) => Some((&u.ident, &u.vis, &u.attrs)),
                syn::Item::Enum(e) => Some((&e.ident, &e.vis, &e.attrs)),
                _ => None,
            };
            if let Some((ident, vis, attrs)) = ty {
                if cfg_disabled(attrs) {
                    continue;
                }
                self.bind_type(module, ident, is_public(vis), definite(attrs), false);
            }
            match item {
                syn::Item::Use(u) if !cfg_disabled(&u.attrs) => {
                    self.collect_use_tree(&u.tree, module, Vec::new(), u, !definite(&u.attrs));
                }
                syn::Item::Fn(f) if !cfg_disabled(&f.attrs) => {
                    self.record_symbol(&f.attrs, &f.sig.ident);
                    if !is_public(&f.vis) || !definite(&f.attrs) {
                        self.bind_other_value(
                            module,
                            &f.sig.ident,
                            is_public(&f.vis),
                            &f.attrs,
                            scope,
                        );
                        continue;
                    }
                    self.bind(module, f.sig.ident.unraw().to_string(), true);
                    self.fns.push(FoundFn {
                        path: child_path(module, f.sig.ident.to_string()),
                        public_chain: scope == Scope::Public,
                        item: f.clone(),
                    });
                }
                syn::Item::Const(c) => {
                    self.bind_other_value(module, &c.ident, is_public(&c.vis), &c.attrs, scope);
                }
                syn::Item::Static(s) => {
                    self.record_symbol(&s.attrs, &s.ident);
                    self.bind_other_value(module, &s.ident, is_public(&s.vis), &s.attrs, scope);
                }
                syn::Item::Struct(s) if !matches!(s.fields, syn::Fields::Named(_)) => {
                    // A pub(crate) constructor can make a public glob ambiguous
                    // even though the consumer cannot call the constructor.
                    // A conditional private field may disappear and expose the constructor.
                    let mut depth = visibility_depth(&s.vis, module.len());
                    for field in &s.fields {
                        if !field_may_be_absent(&field.attrs) {
                            depth = depth.max(visibility_depth(&field.vis, module.len()));
                        }
                    }
                    self.bind(module, s.ident.unraw().to_string(), definite(&s.attrs));
                    self.other_values
                        .push((child_path(module, s.ident.to_string()), depth));
                }
                syn::Item::Enum(e) => {
                    let variants = child_path(module, e.ident.to_string());
                    let public = is_public(&e.vis);
                    for variant in &e.variants {
                        if cfg_disabled(&variant.attrs) {
                            continue;
                        }
                        self.bind_type(
                            &variants,
                            &variant.ident,
                            public,
                            definite(&e.attrs) && !has_cfg(&variant.attrs),
                            false,
                        );
                        if !matches!(variant.fields, syn::Fields::Named(_)) {
                            self.bind_other_value(
                                &variants,
                                &variant.ident,
                                public,
                                &variant.attrs,
                                scope.nested(public, &e.attrs),
                            );
                        }
                    }
                }
                syn::Item::ForeignMod(block) if !cfg_disabled(&block.attrs) => {
                    let block_scope = scope.nested(true, &block.attrs);
                    for item in &block.items {
                        match item {
                            syn::ForeignItem::Fn(f) => self.bind_other_value(
                                module,
                                &f.sig.ident,
                                is_public(&f.vis),
                                &f.attrs,
                                block_scope,
                            ),
                            syn::ForeignItem::Static(s) => self.bind_other_value(
                                module,
                                &s.ident,
                                is_public(&s.vis),
                                &s.attrs,
                                block_scope,
                            ),
                            syn::ForeignItem::Type(t) if !cfg_disabled(&t.attrs) => self.bind_type(
                                module,
                                &t.ident,
                                is_public(&t.vis),
                                block_scope != Scope::Conditional && !has_cfg(&t.attrs),
                                false,
                            ),
                            _ => {}
                        }
                    }
                }
                syn::Item::Impl(imp) => {
                    let enabled = !cfg_disabled(&imp.attrs);
                    for item in &imp.items {
                        if let syn::ImplItem::Fn(m) = item {
                            if enabled {
                                self.record_symbol(&m.attrs, &m.sig.ident);
                            }
                            if is_public(&m.vis) {
                                self.report.skipped_impl_methods += 1;
                            }
                        }
                    }
                }
                syn::Item::Mod(m) => {
                    if cfg_disabled(&m.attrs) {
                        continue;
                    }
                    if m.attrs.iter().any(|a| cfg_attr_has(&a.meta, "path")) {
                        self.bind_type(module, &m.ident, is_public(&m.vis), false, true);
                        self.report.skipped_unfriendly += 1;
                        continue;
                    }
                    let name = m.ident.unraw().to_string();
                    let child = child_path(module, m.ident.to_string());
                    let child_scope = scope.nested(is_public(&m.vis), &m.attrs);
                    let child_dir = dir.join(&name);
                    let effective = if let Some((_, items)) = &m.content {
                        let inline = path_attr(&m.attrs).map_or(child_dir, |p| dir.join(p));
                        self.walk_items(items, &child, child_scope, &inline, &inline);
                        Some(child_scope)
                    } else if let Some(p) = path_attr(&m.attrs) {
                        let file = source_dir.join(p);
                        self.walk_file(
                            &file,
                            &child,
                            child_scope,
                            file.parent().unwrap_or(source_dir),
                        )
                    } else if let Some(file) =
                        [dir.join(format!("{name}.rs")), child_dir.join("mod.rs")]
                            .into_iter()
                            .find(|p| p.is_file())
                    {
                        self.walk_file(&file, &child, child_scope, &child_dir)
                    } else {
                        None
                    };
                    if let Some(effective) = effective {
                        self.bind_type(
                            module,
                            &m.ident,
                            is_public(&m.vis),
                            effective != Scope::Conditional,
                            true,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_use_tree(
        &mut self,
        tree: &syn::UseTree,
        module: &[String],
        mut prefix: Vec<String>,
        item: &syn::ItemUse,
        conditional: bool,
    ) {
        let (alias, type_only) = match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.collect_use_tree(&p.tree, module, prefix, item, conditional);
                return;
            }
            syn::UseTree::Group(g) => {
                for t in &g.items {
                    self.collect_use_tree(t, module, prefix.clone(), item, conditional);
                }
                return;
            }
            // A `self` leaf in a group imports only the type namespace.
            syn::UseTree::Name(n) if n.ident == "self" => {
                let Some(name) = prefix.last() else { return };
                (Some(name.clone()), true)
            }
            syn::UseTree::Name(n) => {
                prefix.push(n.ident.to_string());
                (Some(n.ident.to_string()), false)
            }
            syn::UseTree::Rename(r) => {
                if r.rename == "_" {
                    return;
                }
                if r.ident != "self" || prefix.is_empty() {
                    prefix.push(r.ident.to_string());
                }
                (
                    Some(r.rename.to_string()),
                    r.ident == "self" || r.ident == "super" || r.ident == "crate",
                )
            }
            syn::UseTree::Glob(_) => (None, false),
        };
        if type_only && let Some(name) = &alias {
            *self.types.entry(binding_key(module, name)).or_default() |= !conditional;
        }
        // Since 2018, a leading `::` names an external crate.
        if item.leading_colon.is_some() && !matches!(self.bare_imports, BareImports::CrateRoot) {
            if !type_only && let Some(name) = alias {
                self.bind_unresolved(module, &name);
            }
            return;
        }
        // A private glob can supply the module prefix of a public re-export.
        // Keep it for resolution only; resolve_imports drops non-public edges.
        let public = is_public(&item.vis);

        // Resolve each branch of a group separately: `use {a::f, self::b::g}`
        // has two different starting points in Rust 2015.
        let mut source = match prefix.first().map(String::as_str) {
            Some("self" | "super") => module.to_vec(),
            Some("crate") => Vec::new(),
            _ if module.is_empty() => Vec::new(),
            _ => match self.bare_imports {
                BareImports::CrateRoot => Vec::new(),
                BareImports::CurrentModule => module.to_vec(),
                BareImports::Unknown => {
                    if !type_only && let Some(name) = alias {
                        self.bind_unresolved(module, &name);
                    }
                    return;
                }
            },
        };
        for segment in prefix {
            match segment.as_str() {
                "self" | "crate" => {}
                "super" => {
                    if source.pop().is_none() {
                        return;
                    }
                }
                _ => source.push(segment),
            }
        }
        self.uses.push(Reexport {
            source: path_key(&source),
            module: module.to_vec(),
            public,
            conditional,
            type_only,
            alias,
        });
    }

    fn resolve_imports(&mut self) {
        // A named module import shadows glob prefixes, but a function of the
        // same name does not. Follow chains of named aliases in either order.
        loop {
            let mut changed = false;
            for edge in &self.uses {
                if let Some(alias) = &edge.alias
                    && let Some(&definite) = self.types.get(&edge.source)
                {
                    let target = binding_key(&edge.module, alias);
                    let definite = definite && !edge.conditional;
                    if self.types.get(&target).is_none_or(|old| definite && !old) {
                        self.types.insert(target, definite);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // Only real module paths can supply children. Resolve indirect globs
        // against those paths, not arbitrary permutations of other globs.
        let modules: BTreeSet<_> = self
            .bindings
            .keys()
            .cloned()
            .chain(self.types.keys().map(|p| p[..p.len() - 1].to_vec()))
            .chain(self.uses.iter().map(|edge| path_key(&edge.module)))
            .collect();
        let indirect: Vec<_> = self
            .uses
            .extract_if(.., |edge| {
                edge.alias.is_none()
                    && (!modules.contains(&edge.source)
                        || self.types.get(&edge.source) == Some(&false))
            })
            .collect();
        let direct = self.uses.len();
        self.resolve_globs(&indirect, &modules);

        // Resolve all sources against the same declarations, independent of
        // source order. Unknown imports may bind either or both namespaces.
        let glob_targets: BTreeSet<_> = self
            .uses
            .iter()
            .filter(|edge| edge.alias.is_none())
            .map(|edge| &edge.module)
            .collect();
        let mut types = Vec::new();
        let mut values = Vec::new();
        for edge in &self.uses {
            if let Some(alias) = &edge.alias
                && !edge.type_only
                && glob_targets.contains(&edge.module)
            {
                let mut ty = None;
                let mut value = None;
                for (path, definite) in self.import_paths(&edge.source, Namespace::Value) {
                    let Some((leaf, module)) = path.split_last() else {
                        continue;
                    };
                    if let Some(&known) = self.types.get(&path) {
                        *ty.get_or_insert(false) |= known && definite;
                    }
                    if let Some(&known) =
                        self.bindings.get(module).and_then(|names| names.get(leaf))
                    {
                        *value.get_or_insert(false) |= known && definite;
                    }
                }
                // A merely possible value does not rule out a type in other builds.
                if ty.is_some() || value != Some(true) {
                    types.push((
                        binding_key(&edge.module, alias),
                        ty == Some(true) && !edge.conditional,
                    ));
                }
                if value.is_some() || ty != Some(true) {
                    values.push((
                        edge.module.clone(),
                        plain_ident(alias).to_owned(),
                        value == Some(true) && !edge.conditional,
                    ));
                }
            }
        }
        for (path, definite) in types {
            *self.types.entry(path).or_default() |= definite;
        }
        for (module, name, definite) in values {
            self.bind(&module, name, definite);
        }

        // Recheck prefixes with the named shadows in place, including private
        // imports used by public edges. Count each declaration only once in aliases.
        self.uses.truncate(direct);
        self.resolve_globs(&indirect, &modules);
        let mut resolved = Vec::new();
        for edge in self.uses.iter().filter(|edge| edge.public) {
            let (Some(_), Some((leaf, module))) = (&edge.alias, edge.source.split_last()) else {
                resolved.push(edge.clone());
                continue;
            };
            for (mut source, definite) in self.import_paths(module, Namespace::Type) {
                if !modules.contains(&source) {
                    continue;
                }
                source.push(leaf.clone());
                resolved.push(Reexport {
                    source,
                    conditional: edge.conditional || !definite,
                    ..edge.clone()
                });
            }
        }
        self.uses = resolved;
    }

    fn resolve_globs(&mut self, globs: &[Reexport], modules: &BTreeSet<Vec<String>>) {
        let mut seen = BTreeSet::new();
        loop {
            let before = self.uses.len();
            for (index, edge) in globs.iter().enumerate() {
                for (source, definite) in self.import_paths(&edge.source, Namespace::Type) {
                    let conditional = edge.conditional || !definite;
                    if modules.contains(&source)
                        && seen.insert((index, source.clone(), conditional))
                    {
                        self.uses.push(Reexport {
                            source,
                            conditional,
                            ..edge.clone()
                        });
                    }
                }
            }
            if self.uses.len() == before {
                break;
            }
        }
    }

    // Follow named and glob imports backwards. An unconditional route to a
    // path supersedes any conditional route encountered earlier.
    fn import_paths(&self, source: &[String], namespace: Namespace) -> BTreeMap<Vec<String>, bool> {
        let mut todo = vec![(source.to_vec(), true, Vec::new())];
        let mut seen = BTreeMap::new();
        while let Some((path, definite, prefixes)) = todo.pop() {
            if seen.get(&path).is_some_and(|&old| old || !definite) {
                continue;
            }
            seen.insert(path.clone(), definite);
            for (index, edge) in self.uses.iter().enumerate() {
                let Some((segment, suffix)) = path
                    .split_at_checked(edge.module.len())
                    .filter(|(module, _)| same_path(module, &edge.module))
                    .and_then(|(_, rest)| rest.split_first())
                else {
                    continue;
                };
                let prefix = namespace == Namespace::Type || !suffix.is_empty();
                if edge.type_only && !prefix {
                    continue;
                }
                let mut definite = definite && !edge.conditional;
                let mut next = match &edge.alias {
                    Some(alias) if plain_ident(alias) == segment => edge.source.clone(),
                    Some(_) => continue,
                    // A local module shadows a glob in the type namespace. At the
                    // leaf, a type may still coexist with a glob-imported value.
                    None => {
                        if prefix && let Some(&bound) = self.types.get(&path[..=edge.module.len()])
                        {
                            if bound {
                                continue;
                            }
                            definite = false;
                        }
                        child_path(&edge.source, segment)
                    }
                };
                if suffix.is_empty() {
                    todo.push((next, definite, Vec::new()));
                    continue;
                }
                // `use a::b as a` can grow a path forever without repeating
                // it in `seen`. Reuse a prefix only after consuming a suffix.
                if prefixes
                    .iter()
                    .any(|&(i, len)| i == index && len <= suffix.len())
                {
                    continue;
                }
                next.extend_from_slice(suffix);
                let mut chain = prefixes.clone();
                chain.push((index, suffix.len()));
                todo.push((next, definite, chain));
            }
        }
        seen
    }

    // Resolve each public module once, from the crate root outwards. This
    // keeps recursive re-exports finite and prefers the shortest usable path.
    fn public_modules(&self) -> BTreeMap<Vec<String>, Vec<String>> {
        let mut claims = BTreeMap::new();
        let mut children = BTreeMap::new();
        for (source, is_module) in &self.public_types {
            for alias in self.aliases(source, Namespace::Type, true, &[]) {
                *claims.entry(path_key(&alias)).or_insert(0) += 1;
            }
            if *is_module {
                for alias in self.aliases(source, Namespace::Type, false, &[]) {
                    let parent = alias[..alias.len() - 1].to_vec();
                    children
                        .entry(parent)
                        .or_insert_with(Vec::new)
                        .push((alias, source));
                }
            }
        }
        let mut paths = BTreeMap::from([(Vec::new(), Vec::new())]);
        let mut queue = std::collections::VecDeque::from([Vec::new()]);
        while let Some(parent) = queue.pop_front() {
            for (alias, source) in children.remove(&parent).into_iter().flatten() {
                if paths.contains_key(source) || claims[&path_key(&alias)] != 1 {
                    continue;
                }
                let path = child_path(&paths[&parent], &alias[alias.len() - 1]);
                paths.insert(source.clone(), path);
                queue.push_back(source.clone());
            }
        }
        paths
    }

    /// Local and re-exported bindings of one declaration, before prefix resolution.
    fn aliases(
        &self,
        path: &[String],
        namespace: Namespace,
        include_conditional: bool,
        visible_in: &[String],
    ) -> Vec<Vec<String>> {
        let mut aliases = Vec::new();
        let mut todo = vec![path.to_vec()];
        let mut seen = BTreeSet::new();
        while let Some(path) = todo.pop() {
            if !seen.insert(path_key(&path)) {
                continue;
            }
            let Some((leaf, module)) = path.split_last() else {
                continue;
            };
            for edge in &self.uses {
                if (edge.conditional && !include_conditional)
                    || (edge.type_only && namespace == Namespace::Value)
                    || !edge.module.starts_with(visible_in)
                {
                    continue;
                }
                let name = match &edge.alias {
                    Some(alias) if same_path(&edge.source, &path) => alias,
                    None if same_path(&edge.source, module) => {
                        let binding = match namespace {
                            Namespace::Type => self.types.get(&binding_key(&edge.module, leaf)),
                            Namespace::Value => self
                                .bindings
                                .get(&path_key(&edge.module))
                                .and_then(|names| names.get(plain_ident(leaf))),
                        };
                        if binding.is_some_and(|definite| *definite || !include_conditional) {
                            continue;
                        }
                        leaf
                    }
                    _ => continue,
                };
                todo.push(child_path(&edge.module, name));
            }
            aliases.push(path);
        }
        aliases
    }
}

fn lib_entry(crate_root: &Path) -> (Option<PathBuf>, BareImports) {
    let manifest = std::fs::read_to_string(crate_root.join("Cargo.toml"))
        .ok()
        .and_then(|t| t.parse::<toml::Table>().ok());
    let lib = manifest.as_ref().and_then(|t| t.get("lib"));
    let package = manifest.as_ref().and_then(|t| t.get("package"));
    let edition = lib
        .and_then(|l| l.get("edition"))
        .or_else(|| package?.get("edition"));
    let bare_imports = match edition.and_then(toml::Value::as_str) {
        Some("2015") => BareImports::CrateRoot,
        Some("2018" | "2021" | "2024") => BareImports::CurrentModule,
        // Cargo defaults an omitted edition to 2015, not an unresolved inherited one.
        None if edition.is_none() && package.is_some() => BareImports::CrateRoot,
        _ => BareImports::Unknown,
    };
    let entry = lib
        .and_then(|l| l.get("path")?.as_str())
        .map(|p| crate_root.join(p))
        .into_iter()
        .chain([crate_root.join("src/lib.rs"), crate_root.join("lib.rs")])
        .find(|p| p.is_file());
    (entry, bare_imports)
}

fn is_public(vis: &syn::Visibility) -> bool {
    matches!(vis, syn::Visibility::Public(_))
}

// Rust restricts visibility to an ancestor of the declaring module.
fn visibility_depth(vis: &syn::Visibility, module_depth: usize) -> usize {
    let restricted = match vis {
        syn::Visibility::Public(_) => return 0,
        syn::Visibility::Inherited => return module_depth,
        syn::Visibility::Restricted(v) => &v.path.segments,
    };
    let mut depth = 0;
    for (index, segment) in restricted.iter().enumerate() {
        match segment.ident.to_string().as_str() {
            "crate" => depth = 0,
            "self" => depth = module_depth,
            "super" => depth = (if index == 0 { module_depth } else { depth }).saturating_sub(1),
            _ => depth += 1,
        }
    }
    depth.min(module_depth)
}

fn has_cfg(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") || cfg_attr_has(&a.meta, "cfg"))
}

fn field_may_be_absent(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("cfg") {
            attr.parse_args::<syn::Meta>()
                .ok()
                .as_ref()
                .and_then(cfg_constant)
                != Some(true)
        } else {
            cfg_attr_has(&attr.meta, "cfg")
        }
    })
}

// Only discard a binding when it is absent for every target and feature set.
// An unknown predicate can still enable a declaration that shadows a glob.
fn cfg_disabled(attrs: &[syn::Attribute]) -> bool {
    fn disables(meta: &syn::Meta) -> bool {
        let syn::Meta::List(list) = meta else {
            return false;
        };
        if list.path.is_ident("cfg") {
            return list
                .parse_args::<syn::Meta>()
                .ok()
                .as_ref()
                .and_then(cfg_constant)
                == Some(false);
        }
        list.path.is_ident("cfg_attr")
            && list
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .is_ok_and(|args| {
                    args.first().and_then(cfg_constant) == Some(true)
                        && args.iter().skip(1).any(disables)
                })
    }
    attrs.iter().any(|attr| disables(&attr.meta))
}

fn cfg_constant(meta: &syn::Meta) -> Option<bool> {
    let syn::Meta::List(list) = meta else {
        return None;
    };
    let args = list
        .parse_args_with(syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .ok()?;
    if list.path.is_ident("not") && args.len() == 1 {
        return cfg_constant(args.first()?).map(|value| !value);
    }
    let all = list.path.is_ident("all");
    if !all && !list.path.is_ident("any") {
        return None;
    }
    let mut result = Some(all);
    for arg in &args {
        match cfg_constant(arg) {
            Some(value) if value != all => return Some(value),
            None => result = None,
            _ => {}
        }
    }
    result
}

fn cfg_attr_has(meta: &syn::Meta, name: &str) -> bool {
    let syn::Meta::List(list) = meta else {
        return false;
    };
    // Only the attributes following the predicate can remove the item.
    list.path.is_ident("cfg_attr")
        && list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .map_or(true, |args| {
                args.iter()
                    .skip(1)
                    .any(|arg| arg.path().is_ident(name) || cfg_attr_has(arg, name))
            })
}

fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("path"))
        .find_map(|a| path_attr_value(&a.meta))
}

/// `#[no_mangle]`, `#[unsafe(no_mangle)]`, or `#[export_name = ".."]` (edition 2024 form included).
fn exported_symbol(attrs: &[syn::Attribute], ident: &str) -> Option<String> {
    linker_names(attrs, ident, false).into_iter().next()
}

// Reserve all possible names, but only advertise a direct C export if the
// attribute that supplies its linker name is definitely enabled.
fn linker_names(attrs: &[syn::Attribute], ident: &str, include_conditional: bool) -> Vec<String> {
    fn collect(meta: &syn::Meta, ident: &str, include_conditional: bool, names: &mut Vec<String>) {
        if meta.path().is_ident("no_mangle") {
            names.push(ident.to_owned());
        } else if meta.path().is_ident("export_name") {
            names.extend(path_attr_value(meta));
        } else if let syn::Meta::List(list) = meta {
            if list.path.is_ident("unsafe")
                && let Ok(inner) = list.parse_args::<syn::Meta>()
            {
                collect(&inner, ident, include_conditional, names);
            }
            if list.path.is_ident("cfg_attr")
                && let Ok(args) = list.parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                && args
                    .first()
                    .and_then(cfg_constant)
                    .unwrap_or(include_conditional)
            {
                for attr in args.iter().skip(1) {
                    collect(attr, ident, include_conditional, names);
                }
            }
        }
    }
    let mut names = Vec::new();
    for attr in attrs {
        collect(&attr.meta, ident, include_conditional, &mut names);
    }
    names
}

fn path_attr_value(meta: &syn::Meta) -> Option<String> {
    match meta {
        syn::Meta::NameValue(nv) => match &nv.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) => Some(s.value()),
            _ => None,
        },
        _ => None,
    }
}

fn tokens(t: &impl quote::ToTokens) -> String {
    t.to_token_stream().to_string()
}

fn classify_item_fn(
    f: &syn::ItemFn,
    crate_safe: &str,
    export_stem: &str,
    callee: String,
    report: &mut ScanReport,
) -> Option<ExportFn> {
    let sig = &f.sig;
    if sig.asyncness.is_some() {
        report.skipped_async += 1;
        return None;
    }
    if sig
        .generics
        .params
        .iter()
        .any(|p| !matches!(p, syn::GenericParam::Lifetime(_)))
    {
        report.skipped_generics += 1;
        return None;
    }
    if sig.generics.where_clause.is_some()
        || sig.variadic.is_some()
        || f.attrs
            .iter()
            .any(|a| a.path().is_ident("target_feature") || cfg_attr_has(&a.meta, "target_feature"))
    {
        report.skipped_unfriendly += 1;
        return None;
    }
    let name = sig.ident.unraw().to_string();
    if name == "main" {
        return None;
    }
    let abi = sig.abi.as_ref().map(|a| {
        a.name
            .as_ref()
            .map_or_else(|| "C".to_string(), syn::LitStr::value)
    });
    let symbol = match abi.as_deref() {
        None | Some("Rust") => None,
        Some("C" | "C-unwind") => exported_symbol(&f.attrs, &name),
        Some(_) => {
            report.skipped_unfriendly += 1;
            return None;
        }
    };
    // A non-unwinding C callee aborts on panic before the wrapper can catch it.
    if abi.as_deref() == Some("C") && symbol.is_none() {
        report.skipped_unfriendly += 1;
        return None;
    }

    let mut params = Vec::new();
    for (idx, arg) in sig.inputs.iter().enumerate() {
        let syn::FnArg::Typed(pt) = arg else {
            report.skipped_unfriendly += 1;
            return None;
        };
        // The active cfg determines the arity, even for an unmangled C export.
        if has_cfg(&pt.attrs) {
            report.skipped_unfriendly += 1;
            return None;
        }
        let pname = match pt.pat.as_ref() {
            syn::Pat::Ident(pi) => pi.ident.to_string(),
            _ => format!("arg{idx}"),
        };
        if push_param(&mut params, &pname, &tokens(&pt.ty)).is_none() {
            report.skipped_unfriendly += 1;
            return None;
        }
    }
    let Some((ret, ret_adapt)) = (match &sig.output {
        syn::ReturnType::Default => Some((FfiType::Void, TypeAdapt::Identity)),
        syn::ReturnType::Type(_, t) if matches!(t.as_ref(), syn::Type::Tuple(tuple) if tuple.elems.is_empty()) => {
            Some((FfiType::Void, TypeAdapt::Identity))
        }
        syn::ReturnType::Type(_, t) => parse_ffi_type_adapted(&tokens(t)),
    }) else {
        report.skipped_unfriendly += 1;
        return None;
    };
    let is_unsafe = sig.unsafety.is_some();

    // Upstream already exports an unmangled C symbol: the façade links it through.
    if let Some(symbol) = symbol {
        return Some(ExportFn {
            export_name: symbol,
            rust_callee: Some(callee),
            params,
            ret,
            ret_adapt,
            kind: ExportKind::UpstreamExternC,
            is_unsafe,
        });
    }

    let export_name = if export_stem.starts_with(&format!("{crate_safe}_")) {
        export_stem.to_string()
    } else {
        format!("{crate_safe}_{export_stem}")
    };
    Some(ExportFn {
        export_name,
        rust_callee: Some(callee),
        params,
        ret,
        ret_adapt,
        kind: ExportKind::AutoWrap,
        is_unsafe,
    })
}

/// Locate unpacked crate sources: path dep, cargo registry, or download into cache.
pub fn locate_or_fetch_sources(
    package_name: &str,
    version: &str,
    path_hint: Option<&Path>,
    cache_dir: &Path,
    expected_checksum: Option<&str>,
) -> Option<PathBuf> {
    if let Some(p) = path_hint
        && p.join("Cargo.toml").is_file()
    {
        return Some(p.to_path_buf());
    }
    if version == "*" || version == "git" || version == "path" {
        return None;
    }
    if let Some(p) = find_cargo_registry(package_name, version) {
        return Some(p);
    }
    fetch_crates_io_crate(package_name, version, cache_dir, expected_checksum).ok()
}

fn find_cargo_registry(name: &str, version: &str) -> Option<PathBuf> {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".cargo")))?;
    let src = cargo_home.join("registry").join("src");
    if !src.is_dir() {
        return None;
    }
    let needle = format!("{name}-{version}");
    for ent in std::fs::read_dir(&src).ok()?.flatten() {
        let cand = ent.path().join(&needle);
        if cand.join("Cargo.toml").is_file() {
            return Some(cand);
        }
    }
    None
}

fn fetch_crates_io_crate(
    name: &str,
    version: &str,
    cache_dir: &Path,
    expected_checksum: Option<&str>,
) -> anyhow::Result<PathBuf> {
    if !crate::util::paths::is_valid_crate_name(name) {
        anyhow::bail!("invalid crate name `{name}`");
    }
    if !crate::util::paths::is_valid_crate_version(version) {
        anyhow::bail!("invalid crate version `{version}`");
    }
    let dest = cache_dir.join(format!("{name}-{version}"));
    if dest.join("Cargo.toml").is_file() {
        return Ok(dest);
    }
    std::fs::create_dir_all(cache_dir)?;
    let url = format!("https://static.crates.io/crates/{name}/{name}-{version}.crate");
    let agent = crate::resolve::http::agent();
    let resp = agent.get(&url).call().map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut reader = resp.into_reader();
    let crate_path = cache_dir.join(format!("{name}-{version}.crate"));
    let mut file = std::fs::File::create(&crate_path)?;
    std::io::copy(&mut reader, &mut file)?;
    drop(file);
    let looked_up = expected_checksum
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| crate::resolve::cargo::checksum_for(name, version).ok());
    verify_crate_checksum(&crate_path, looked_up.as_deref())?;
    // Prefer system tar (available on macOS/Linux).
    let status = std::process::Command::new("tar")
        .args([
            "xzf",
            crate_path.to_str().unwrap_or_default(),
            "-C",
            cache_dir.to_str().unwrap_or_default(),
        ])
        .status()?;
    let _ = std::fs::remove_file(&crate_path);
    if !status.success() {
        anyhow::bail!("tar extract failed for {name}-{version}");
    }
    if !dest.join("Cargo.toml").is_file() {
        anyhow::bail!("extracted crate missing Cargo.toml at {}", dest.display());
    }
    Ok(dest)
}

fn sha256_hex_file(path: &Path) -> anyhow::Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn verify_crate_checksum(crate_path: &Path, expected: Option<&str>) -> anyhow::Result<()> {
    let Some(expected) = expected.filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let actual = sha256_hex_file(crate_path)?;
    if actual.eq_ignore_ascii_case(expected) {
        return Ok(());
    }
    let _ = std::fs::remove_file(crate_path);
    anyhow::bail!(
        "checksum mismatch for {} (expected {expected}, got {actual})",
        crate_path.display()
    )
}

/// Optional cbindgen: when `cbindgen` is on PATH and the crate has `cbindgen.toml`,
/// run it into `out_header`. Returns true on success.
pub fn try_cbindgen(crate_root: &Path, out_header: &Path) -> bool {
    if !crate_root.join("cbindgen.toml").is_file() {
        return false;
    }
    let Ok(status) = std::process::Command::new("cbindgen")
        .args([
            "--crate",
            crate_root
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("crate"),
            "-o",
        ])
        .arg(out_header)
        .current_dir(crate_root)
        .status()
    else {
        return false;
    };
    status.success() && out_header.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_rejects_path_injection_in_crate_name() {
        let dir = tempfile::tempdir().unwrap();
        let err = fetch_crates_io_crate("../sha2", "0.10.9", dir.path(), None).unwrap_err();
        assert!(format!("{err:#}").contains("invalid crate name"));
        let err = fetch_crates_io_crate("sha2", "../0.10.9", dir.path(), None).unwrap_err();
        assert!(format!("{err:#}").contains("invalid crate version"));
    }

    #[test]
    fn checksum_mismatch_rejects() {
        let dir = tempfile::tempdir().unwrap();
        let crate_path = dir.path().join("pkg-1.0.0.crate");
        std::fs::write(&crate_path, b"not-a-real-crate").unwrap();
        let err = verify_crate_checksum(&crate_path, Some("deadbeef")).unwrap_err();
        assert!(format!("{err:#}").contains("checksum mismatch"));
        assert!(!crate_path.exists(), "mismatched crate should be deleted");
    }

    #[test]
    fn checksum_match_ok() {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let crate_path = dir.path().join("pkg-1.0.0.crate");
        std::fs::write(&crate_path, b"abc").unwrap();
        let sum = hex::encode(Sha256::digest(b"abc"));
        verify_crate_checksum(&crate_path, Some(&sum)).unwrap();
        assert!(crate_path.exists());
    }

    #[test]
    fn parses_scalar_types() {
        assert_eq!(parse_ffi_type("f64"), Some(FfiType::F64));
        assert_eq!(parse_ffi_type("i32"), Some(FfiType::I32));
        assert_eq!(
            parse_ffi_type("*const u8"),
            Some(FfiType::ConstPtr(Box::new(FfiType::U8)))
        );
        assert!(parse_ffi_type("(f64, i32)").is_none());
        assert!(parse_ffi_type("&str").is_none());
        assert!(parse_ffi_type("Vec<u8>").is_none());
        assert!(parse_ffi_type("f16").is_none());
    }

    #[test]
    fn parses_option_pointer_and_nonzero_niches() {
        assert_eq!(parse_ffi_type("*const c_void"), Some(FfiType::ConstVoid));
        assert_eq!(
            parse_ffi_type("Option<*mut u8>"),
            Some(FfiType::MutPtr(Box::new(FfiType::U8)))
        );
        assert_eq!(
            parse_ffi_type("Option<*const c_void>"),
            Some(FfiType::ConstVoid)
        );
        assert_eq!(
            parse_ffi_type("NonNull<u8>"),
            Some(FfiType::MutPtr(Box::new(FfiType::U8)))
        );
        assert_eq!(
            parse_ffi_type("Option<NonNull<u32>>"),
            Some(FfiType::MutPtr(Box::new(FfiType::U32)))
        );
        assert_eq!(parse_ffi_type("NonZeroU32"), Some(FfiType::U32));
        assert_eq!(
            parse_ffi_type("Option<core::num::NonZeroU64>"),
            Some(FfiType::U64)
        );
        assert_eq!(parse_ffi_type("*const ()"), Some(FfiType::ConstVoid));
        assert_eq!(parse_ffi_type("*mut ()"), Some(FfiType::MutVoid));
        assert_eq!(parse_ffi_type("c_longlong"), None); // needs path prefix or i64
        assert_eq!(parse_ffi_type("core::ffi::c_longlong"), Some(FfiType::I64));
        assert_eq!(parse_ffi_type("core::ffi::c_ushort"), Some(FfiType::U16));
        // Option around plain scalars is NOT niche-safe for C.
        assert!(parse_ffi_type("Option<i32>").is_none());
        assert!(parse_ffi_type("Option<bool>").is_none());
    }

    #[test]
    fn push_param_expands_str_and_byte_slices() {
        let mut params = Vec::new();
        for (name, ty) in [("s", "&str"), ("b", "&[u8]"), ("n", "i32")] {
            push_param(&mut params, name, ty).unwrap();
        }
        assert_eq!(params.len(), 5);
        assert_eq!(params[0].name, "s");
        assert!(matches!(params[0].adapt, TypeAdapt::StrSlice));
        assert_eq!(params[1].name, "s_len");
        assert!(matches!(params[1].ty, FfiType::Usize));
        assert_eq!(params[2].name, "b");
        assert!(matches!(params[2].adapt, TypeAdapt::ByteSlice));
        assert_eq!(params[3].name, "b_len");
        assert_eq!(params[4].name, "n");
        assert!(matches!(params[4].ty, FfiType::I32));
    }

    #[test]
    fn scans_str_and_byte_slice_params() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "slice_api"
version = "0.1.0"
edition = "2021"
[lib]
path = "src/lib.rs"
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"
pub fn greet_len(s: &str) -> usize { s.len() }
pub fn bytes_len(b: &[u8]) -> usize { b.len() }
"#,
        )
        .unwrap();
        let report = scan_crate_sources(root, "slice_api");
        let names: Vec<_> = report
            .exports
            .iter()
            .map(|e| e.export_name.as_str())
            .collect();
        assert!(names.contains(&"slice_api_greet_len"), "{names:?}");
        assert!(names.contains(&"slice_api_bytes_len"), "{names:?}");
        let greet = report
            .exports
            .iter()
            .find(|e| e.export_name == "slice_api_greet_len")
            .unwrap();
        assert_eq!(greet.params.len(), 2);
        assert!(matches!(greet.params[0].adapt, TypeAdapt::StrSlice));
    }

    #[test]
    fn scans_root_lib_rs_without_src_dir() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "flat_api"
version = "0.1.0"
edition = "2021"
[lib]
path = "lib.rs"
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }
",
        )
        .unwrap();
        let report = scan_crate_sources(root, "flat_api");
        assert!(
            report
                .exports
                .iter()
                .any(|e| e.export_name == "flat_api_add"),
            "{:?}",
            report.exports
        );
    }

    #[test]
    fn scans_option_pointer_and_c_unwind() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "niche_api"
version = "0.1.0"
edition = "2021"
[lib]
path = "src/lib.rs"
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"
use std::ptr::NonNull;
use std::num::NonZeroU32;

pub fn take_opt(p: Option<*mut u8>) -> Option<*mut u8> { p }
pub fn take_nn(p: NonNull<u8>) -> u8 { unsafe { *p.as_ptr() } }
pub fn take_nz(n: NonZeroU32) -> u32 { n.get() }

#[no_mangle]
pub extern "C-unwind" fn niche_api_raw(x: u32) -> u32 { x }
"#,
        )
        .unwrap();
        let report = scan_crate_sources(root, "niche_api");
        let names: Vec<_> = report
            .exports
            .iter()
            .map(|e| e.export_name.as_str())
            .collect();
        assert!(names.contains(&"niche_api_take_opt"), "{names:?}");
        assert!(names.contains(&"niche_api_take_nn"), "{names:?}");
        assert!(names.contains(&"niche_api_take_nz"), "{names:?}");
        assert!(names.contains(&"niche_api_raw"), "{names:?}");
    }

    fn scan_lib(name: &str, files: &[(&str, &str)]) -> ScanReport {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        )
        .unwrap();
        for (rel, text) in files {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        scan_crate_sources(root, name)
    }

    fn callees(report: &ScanReport) -> Vec<(String, String)> {
        report
            .exports
            .iter()
            .map(|e| {
                (
                    e.export_name.clone(),
                    e.rust_callee.clone().unwrap_or_default(),
                )
            })
            .collect()
    }

    #[test]
    fn scanner_records_explicit_definitions_even_when_not_callable() {
        let report = scan_lib(
            "probe",
            &[
                (
                    "src/lib.rs",
                    r#"
mod private;
pub use private::plain as renamed;
#[no_mangle] pub extern "C" fn r#yield() {}
#[unsafe(export_name = "platform")] pub extern "system" fn native() {}
#[export_name = "opaque"] pub extern "C" fn unsupported(_: [u8; 4]) {}
#[cfg(any())] #[no_mangle] fn disabled() {}
extern "C" { pub fn imported(); pub static DECL: u32; }
"#,
                ),
                (
                    "src/private.rs",
                    r#"
pub fn plain() {}
#[unsafe(no_mangle)] fn r#type() {}
#[export_name = "data"] static STORAGE: u32 = 0;
mod nested {
    #[no_mangle] static HIDDEN: u8 = 1;
    struct S;
    impl S { #[unsafe(export_name = "method")] fn associated() {} }
}
"#,
                ),
            ],
        );
        assert_eq!(
            report.upstream_symbols,
            std::collections::HashSet::from(
                [
                    "yield", "platform", "opaque", "type", "data", "HIDDEN", "method"
                ]
                .map(String::from)
            )
        );
    }

    #[test]
    fn scanner_skips_entire_signatures_with_conditional_parameters() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
pub fn variable(x: u32, #[cfg(feature = "extra")] y: u32) {}
#[no_mangle] pub extern "C" fn raw(#[cfg_attr(unix, cfg(test))] x: i32) {}
pub fn nested(#[cfg_attr(unix, cfg_attr(test, cfg(any())))] x: u8) {}
pub fn fixed(#[cfg_attr(test, allow(unused_variables))] x: u32) {}
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [("probe_fixed".into(), "probe::fixed".into())]
        );
        assert_eq!(report.skipped_unfriendly, 3);
        assert!(report.upstream_symbols.contains("raw"));
    }

    #[test]
    fn scanner_does_not_generate_calls_requiring_cpu_features() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
#[target_feature(enable = "avx2")] pub fn fast(x: u32) -> u32 { x }
#[cfg_attr(unix, target_feature(enable = "avx2"))] pub fn maybe() {}
pub fn portable() {}
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [("probe_portable".into(), "probe::portable".into())]
        );
        assert_eq!(report.skipped_unfriendly, 2);
    }

    #[test]
    fn scanner_ignores_test_modules_macros_comments_and_foreign_blocks() {
        let report = scan_lib(
            "tricky",
            &[(
                "src/lib.rs",
                r#"
pub fn real(x: i32) -> i32 { x }

/*
pub fn commented_out(x: i32) -> i32 { x }
*/

macro_rules! make {
    ($n:ident) => {
        pub fn $n() -> i32 { 0 }
    };
}

extern "C" {
    pub fn imported_from_c(x: i32) -> i32;
}

#[cfg(test)]
mod tests {
    pub fn test_helper(x: i32) -> i32 { x }
}
"#,
            )],
        );
        let names: Vec<_> = report
            .exports
            .iter()
            .map(|e| e.export_name.as_str())
            .collect();
        assert_eq!(names, vec!["tricky_real"], "{names:?}");
    }

    #[test]
    fn scanner_is_not_confused_by_braces_in_strings() {
        // A `}` inside a string used to close the impl early, turning the
        // associated fn below into a bogus free-function export.
        let report = scan_lib(
            "braces",
            &[(
                "src/lib.rs",
                r#"
pub struct S;
impl S {
    pub fn first(x: i32) -> i32 { let _ = "}"; x }
    pub fn assoc(y: i32) -> i32 { y }
}
pub fn free(z: i32) -> i32 { let _ = '{'; z }
"#,
            )],
        );
        let names: Vec<_> = report
            .exports
            .iter()
            .map(|e| e.export_name.as_str())
            .collect();
        assert_eq!(names, vec!["braces_free"], "{names:?}");
        assert_eq!(report.skipped_impl_methods, 2);
    }

    #[test]
    fn scanner_uses_real_module_paths_and_visibility() {
        let report = scan_lib(
            "modded",
            &[
                (
                    "src/lib.rs",
                    r#"
pub mod util;
mod hidden;
mod private_inline { pub fn unreachable(x: u8) -> u8 { x } }
pub mod inline { pub fn nested(x: u16) -> u16 { x } }
pub use hidden::helper as public_helper;
"#,
                ),
                (
                    "src/util.rs",
                    "pub fn twice(x: u32) -> u32 { x * 2 }
",
                ),
                (
                    "src/hidden.rs",
                    "pub fn helper(x: u64) -> u64 { x }
pub fn not_reexported(x: u64) -> u64 { x }
",
                ),
            ],
        );
        let got = callees(&report);
        let has = |export: &str, callee: &str| got.iter().any(|(e, c)| e == export && c == callee);
        assert!(has("modded_util_twice", "modded::util::twice"), "{got:?}");
        assert!(
            has("modded_inline_nested", "modded::inline::nested"),
            "{got:?}"
        );
        assert!(
            has("modded_public_helper", "modded::public_helper"),
            "{got:?}"
        );
        assert!(
            !got.iter()
                .any(|(e, _)| e.contains("unreachable") || e.contains("not_reexported")),
            "{got:?}"
        );
    }

    #[test]
    fn scanner_reserves_upstream_data_and_unsupported_symbols_for_wrapper_suffixes() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
#[cfg_attr(all(), unsafe(no_mangle))] pub static probe_api_f: u8 = 7;
#[unsafe(export_name = "probe_api_f_2")] fn private() {}
#[unsafe(export_name = "probe_api_f_3")] pub extern "C" fn native() {}
#[cfg_attr(unix, cfg_attr(feature = "extra", unsafe(export_name = "probe_api_f_4")))]
#[cfg_attr(windows, export_name = "probe_api_f_5")]
#[cfg_attr(any(), no_mangle)]
fn probe_api_f_6() {}
pub mod api { pub fn f() -> u8 { crate::probe_api_f } }
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_api_f_3".into(), "probe::native".into()),
                ("probe_api_f_6".into(), "probe::api::f".into()),
            ]
        );
    }

    #[test]
    fn scanner_keeps_raw_callees_but_normalizes_wrapper_names_before_collisions() {
        let report = scan_lib(
            "probe",
            &[
                (
                    "src/lib.rs",
                    r#"
pub fn r#type(r#match: u32, match_: u32) -> u32 { r#match + match_ }
pub mod r#async;
pub fn async_match() {}
pub fn async_match_2() {}
mod imp { pub fn hidden() {} }
pub use imp::hidden as r#loop;
#[export_name = "real_symbol"] pub extern "C" fn r#move() {}
#[unsafe(no_mangle)] pub extern "C" fn r#yield() {}
"#,
                ),
                ("src/async.rs", "pub fn r#match() {}"),
            ],
        );
        let got = callees(&report);
        for (symbol, callee) in [
            ("probe_type", "probe::r#type"),
            ("probe_loop", "probe::r#loop"),
            ("probe_async_match", "probe::async_match"),
            ("probe_async_match_2", "probe::async_match_2"),
            ("probe_async_match_3", "probe::r#async::r#match"),
            ("real_symbol", "probe::r#move"),
            ("yield", "probe::r#yield"),
        ] {
            assert!(got.contains(&(symbol.into(), callee.into())), "{got:?}");
        }
        let params = &report
            .exports
            .iter()
            .find(|e| e.export_name == "probe_type")
            .unwrap()
            .params;
        assert_ne!(params[0].name, params[1].name);
        assert!(params.iter().all(|p| !p.name.contains('#')));
        let wrappers = crate::expose::surface::emit_rust_wrappers(&report.exports);
        syn::parse_file(&wrappers).unwrap();
    }

    #[test]
    fn scanner_uses_local_signature_for_relative_reexport() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod a { pub fn f(x: u32) -> u32 { x } }
mod imp {
    pub mod a { pub fn f() -> bool { true } }
    pub use a::f;
}
pub use imp::*;
"#,
            )],
        );
        assert_eq!(callees(&report), [("probe_f".into(), "probe::f".into())]);
        let f = &report.exports[0];
        assert!(f.params.is_empty(), "{f:?}");
        assert_eq!(f.ret, FfiType::Bool);
    }

    #[test]
    fn scanner_uses_crate_root_for_2015_bare_imports_including_default_edition() {
        for edition in ["edition = \"2015\"", ""] {
            let manifest = format!("[package]\nname = \"probe\"\nversion = \"0.1.0\"\n{edition}\n");
            let report = scan_lib(
                "probe",
                &[
                    ("Cargo.toml", &manifest),
                    (
                        "src/lib.rs",
                        r#"
mod a { pub fn f(x: u32) -> u32 { x } }
mod b { pub fn g() -> u64 { 0 } }
mod outer {
    mod a { pub fn f() -> u16 { 0 } }
    pub mod imp {
        mod a { pub fn f() -> bool { true } }
        mod b { pub fn g() -> u8 { 0 } }
        pub use {a::f, b::*, self::a::f as local, super::a::f as parent, crate::outer::root};
    }
    pub fn root() -> i32 { 0 }
}
pub use outer::imp::*;
"#,
                    ),
                ],
            );
            let export = |name: &str| {
                report
                    .exports
                    .iter()
                    .find(|e| e.export_name == name)
                    .unwrap_or_else(|| panic!("{edition}: {:?}", report.exports))
            };
            assert_eq!(export("probe_f").params[0].ty, FfiType::U32);
            assert_eq!(export("probe_f").ret, FfiType::U32);
            assert_eq!(export("probe_g").ret, FfiType::U64);
            assert_eq!(export("probe_local").ret, FfiType::Bool);
            assert_eq!(export("probe_parent").ret, FfiType::U16);
            assert_eq!(export("probe_root").ret, FfiType::I32);
        }
    }

    #[test]
    fn scanner_does_not_guess_a_nested_bare_import_when_edition_is_unresolved() {
        let report = scan_lib(
            "probe",
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = 'probe'\nedition.workspace = true",
                ),
                (
                    "src/lib.rs",
                    r#"
mod a { pub fn f(x: u32) -> u32 { x } }
mod imp {
    mod a { pub fn f() -> bool { true } pub fn g() {} }
    pub use {a::f, self::a::g};
}
pub use imp::*;
"#,
                ),
            ],
        );
        assert_eq!(callees(&report), [("probe_g".into(), "probe::g".into())]);
    }

    #[test]
    fn scanner_respects_private_bindings_shadowing_globs_in_either_order() {
        for items in [
            "pub use imp::*; fn f() -> bool { true }",
            "fn f() -> bool { true } pub use imp::*;",
            "pub use imp::*; use other::{replacement as f};",
            "use other::replacement as f; pub use imp::*;",
            "pub use imp::*; const f: u32 = 0;",
            "pub use imp::*; pub(crate) fn r#f() {}",
            "pub use imp::*; #[cfg(feature = \"extra\")] fn f() {}",
            "pub use imp::*; #[cfg(any(unix, windows))] fn f() {}",
            "pub use imp::*; #[cfg(not(any()))] fn f() {}",
            "pub use imp::*; #[cfg_attr(unix, cfg(any()))] fn f() {}",
            "pub use imp::*; #[cfg_attr(any(), cfg(any()))] fn f() {}",
        ] {
            let src = format!(
                "mod imp {{ pub fn f(x: u32) -> u32 {{ x }} pub fn keep() {{}} }}
                 mod other {{ pub fn replacement() {{}} }} {items}"
            );
            let report = scan_lib("probe", &[("src/lib.rs", &src)]);
            assert_eq!(
                callees(&report),
                [("probe_keep".into(), "probe::keep".into())],
                "{items}"
            );
        }
    }

    #[test]
    fn scanner_ignores_disabled_bindings_when_resolving_globs() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls { pub fn f(x: u32) -> u32 { x } pub fn g() {} pub fn h() {} }
#[cfg(any())] fn f() {}
#[cfg_attr(all(), cfg(any()))] fn f() {}
#[cfg(all(unix, any()))] const g: u32 = 0;
#[cfg_attr(not(any()), allow(unused), cfg_attr(all(), cfg(any())))] const g: u32 = 0;
#[cfg(not(all()))] use calls::f as h;
pub use calls::*;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_f".into(), "probe::f".into()),
                ("probe_g".into(), "probe::g".into()),
                ("probe_h".into(), "probe::h".into()),
            ]
        );
    }

    #[test]
    fn scanner_checks_explicit_bindings_at_intermediate_globs() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod imp { pub fn f(x: u32) -> u32 { x } pub fn hidden() {} pub fn g() {} }
mod other { pub fn replacement() -> u8 { 0 } }
mod api {
    fn hidden() {}
    pub use super::imp::*;
    pub fn f() -> bool { true }
    pub use super::other::replacement as g;
}
pub use api::*;
"#,
            )],
        );
        let got = callees(&report);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            report.exports.iter().any(|e| e.export_name == "probe_f"
                && e.params.is_empty()
                && e.ret == FfiType::Bool)
        );
        assert!(
            report
                .exports
                .iter()
                .any(|e| e.export_name == "probe_g" && e.ret == FfiType::U8)
        );
    }

    #[test]
    fn scanner_skips_ambiguous_globs_but_keeps_an_unambiguous_alias() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod a { pub fn f(x: u32) -> u32 { x } }
mod b { pub fn f() -> bool { true } }
pub use a::*;
pub use b::*;
pub use a::f as chosen;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [("probe_chosen".into(), "probe::chosen".into())]
        );
    }

    #[test]
    fn scanner_follows_module_aliases_for_glob_claims_and_callees() {
        for import in [
            "pub use hidden::api as values;",
            "pub use hidden::api::{self as values};",
            "use hidden::api as values;",
            "pub use first as values; pub use hidden::api as first;",
            "pub use group::*; mod r#group { pub use crate::hidden::api as values; }",
        ] {
            let src = format!(
                r#"
mod calls {{ pub fn f(x: u32) -> u32 {{ x }} pub fn twice() {{}} }}
mod hidden {{
    pub mod api {{
        pub const f: u8 = 0;
        pub use crate::calls::twice;
        pub fn visible() {{}}
        pub mod nested {{ pub fn g() {{}} }}
    }}
}}
pub use calls::*;
pub use values::*;
pub use values::nested::g as chosen;
{import}
"#
            );
            let report = scan_lib("probe", &[("src/lib.rs", &src)]);
            assert_eq!(
                callees(&report),
                [
                    ("probe_twice".into(), "probe::twice".into()),
                    ("probe_visible".into(), "probe::visible".into()),
                    ("probe_chosen".into(), "probe::chosen".into()),
                ],
                "{import}"
            );
            assert_eq!(report.skipped_private, 1);
        }
    }

    #[test]
    fn scanner_only_counts_constructors_visible_to_competing_globs() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls {
    pub fn f(x: u32) -> u32 { x }
    pub fn mixed() {} pub fn open() {} pub fn unit() {}
    pub fn removed() {} pub fn possible() {} pub fn closed() {}
    pub fn present() {} pub fn combined() {} pub fn conditional() {}
    pub fn sealed() {} pub fn parent() {} pub fn outside() {} pub fn explicit() {}
}
mod types {
    pub struct f(u8);
    pub struct mixed(pub u8, pub(crate) u8);
    pub struct open(pub u8, pub u8);
    pub struct unit;
    pub struct removed(#[cfg(any())] u8);
    pub struct possible(#[cfg(feature = "extra")] u8);
    pub struct closed(#[cfg(feature = "extra")] u8, u8);
    pub struct present(#[cfg(all())] u8);
    pub struct combined(#[cfg(not(any()))] #[cfg(any(unix, all()))] u8);
    pub struct conditional(#[cfg(all())] #[cfg_attr(unix, cfg(any()))] u8);
    pub struct sealed(pub(crate) u8, #[cfg(all())] u8);
    pub struct parent(pub(super) u8);
    pub struct explicit(pub(crate) u8);
}
mod outer { pub mod types { pub struct outside(pub(super) u8); } }
pub use calls::*;
pub use types::*;
pub use outer::types::*;
pub use calls::explicit;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_f".into(), "probe::f".into()),
                ("probe_closed".into(), "probe::closed".into()),
                ("probe_present".into(), "probe::present".into()),
                ("probe_combined".into(), "probe::combined".into()),
                ("probe_sealed".into(), "probe::sealed".into()),
                ("probe_outside".into(), "probe::outside".into()),
                ("probe_explicit".into(), "probe::explicit".into()),
            ]
        );
        assert_eq!(report.skipped_private, 7);
    }

    #[test]
    fn scanner_skips_glob_paths_that_can_become_ambiguous_under_cfg() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls { pub fn f() {} pub fn g() {} pub fn h() {} pub fn i() {} pub fn keep() {} }
mod competing {
    #[cfg(feature = "extra")] pub const f: u8 = 0;
    #[cfg(unix)] pub fn g(x: u8) {}
    pub enum E { #[cfg(windows)] h }
    #[cfg(any())] pub fn keep() {}
    pub use E::*;
}
mod hidden { pub mod api { pub const i: u8 = 0; pub fn extra_only() {} } }
#[cfg(feature = "extra")] pub use hidden::api as values;
#[cfg(not(feature = "extra"))] pub mod values {}
pub use values::*;
pub use calls::*;
pub use competing::*;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [("probe_keep".into(), "probe::keep".into())]
        );
    }

    #[test]
    fn scanner_counts_possible_modules_and_reexports_without_calling_them() {
        let report = scan_lib(
            "probe",
            &[
                (
                    "src/lib.rs",
                    r#"
mod calls { pub fn f(x: u32) {} pub fn g() {} pub fn h() {} pub fn keep() {} }
#[cfg(feature = "extra")] pub mod imp {
    pub fn f() -> bool { true }
    pub mod nested { #[no_mangle] pub extern "C" fn probe_keep() {} }
}
#[cfg(not(feature = "extra"))] pub mod imp {}
#[cfg(any())] mod imp { pub fn keep() {} }
mod values { pub const g: u8 = 0; pub fn only_with_extra() {} }
mod forwarded { #[cfg(feature = "extra")] pub use crate::values::*; }
mod platform;
#[cfg(not(unix))] mod platform {}
pub use calls::*;
pub use imp::*;
pub use forwarded::*;
pub use platform::*;
"#,
                ),
                (
                    "src/platform.rs",
                    "#![cfg(unix)]\npub fn h() {} pub fn unix_only() {}",
                ),
            ],
        );
        assert_eq!(
            callees(&report),
            [("probe_keep_2".into(), "probe::keep".into())]
        );
    }

    #[test]
    fn scanner_counts_non_function_values_in_competing_globs() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls {
    pub fn constant() {} pub fn storage() {} pub fn unit() {} pub fn tuple() {}
    pub fn variant() {} pub fn imported() {} pub fn data() {} pub fn keep() {}
}
mod values {
    pub const constant: u8 = 0;
    pub static storage: u8 = 0;
    pub struct unit;
    pub struct tuple(pub u8);
    pub enum E { variant }
    pub use E::*;
    extern "C" { pub fn imported(); pub static data: u8; }
    const keep: u8 = 0;
}
mod forwarded { pub use crate::values::*; }
pub use calls::*;
pub use forwarded::*;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [("probe_keep".into(), "probe::keep".into())]
        );
    }

    #[test]
    fn scanner_preserves_explicit_renamed_duplicate_and_direct_paths() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls { pub fn r#chosen() {} pub fn rename() {} pub fn twice() {} pub fn taken() {} }
mod copy { pub use super::calls::twice; }
pub mod direct { pub fn visible() {} }
mod values {
    pub const chosen: u8 = 0;
    pub static rename: u8 = 0;
    pub struct visible;
    pub const taken: u8 = 0;
}
pub use calls::*;
pub use copy::*;
pub use direct::*;
pub use values::*;
pub use calls::{chosen, rename as unique};
pub use values::taken;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_chosen".into(), "probe::chosen".into()),
                ("probe_unique".into(), "probe::unique".into()),
                ("probe_twice".into(), "probe::twice".into()),
                (
                    "probe_direct_visible".into(),
                    "probe::direct::visible".into()
                ),
            ]
        );
    }

    #[test]
    fn scanner_type_only_imports_do_not_hide_glob_functions() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
pub use types::plain;
pub use api::*;
mod api {
    use super::types::Alias as alias;
    pub use super::calls::*;
    pub use super::forwarded::{Record as record, Both as both};
    use super::types::Both::{self as module_only};
}
mod forwarded { pub use super::types::*; }
mod types {
    pub type plain = u8;
    pub type Alias = u32;
    pub struct Record { pub x: u32 }
    pub mod Both {}
    pub const Both: u8 = 0;
}
mod calls {
    pub fn plain() {} pub fn alias() {} pub fn record() {} pub fn both() {} pub fn module_only() {}
}
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_plain".into(), "probe::plain".into()),
                ("probe_alias".into(), "probe::alias".into()),
                ("probe_record".into(), "probe::record".into()),
                ("probe_module_only".into(), "probe::module_only".into()),
            ]
        );
    }

    #[test]
    fn scanner_preserves_public_descendants_of_reexported_modules() {
        for (import, exposed) in [
            ("pub use inner::api;", "api"),
            ("pub use inner::api as renamed;", "renamed"),
            ("pub use inner::api::{self as renamed};", "renamed"),
            ("pub use inner::*;", "api"),
            (
                "pub use inner::api as renamed; pub use inner::*; use std::fmt as api;",
                "renamed",
            ),
        ] {
            let src = format!(
                r#"
mod inner {{
    pub mod api {{
        pub mod sub {{ pub fn f(x: u32) -> u32 {{ x }} }}
        mod private {{ pub fn hidden() {{}} }}
        pub use crate::inner::api as again;
    }}
}}
{import}
"#
            );
            let report = scan_lib("probe", &[("src/lib.rs", &src)]);
            assert_eq!(
                callees(&report),
                [(
                    format!("probe_{exposed}_sub_f"),
                    format!("probe::{exposed}::sub::f")
                )],
                "{import}"
            );
        }
    }

    #[test]
    fn scanner_requires_an_unambiguous_public_module_prefix() {
        for competitor in [
            "mod api {}",
            "#[cfg(unix)] mod api {}",
            "use std::fmt as api;",
            "use ::std::fmt as api;",
            "#[cfg(unix)] use std::fmt as api;",
            "mod other { pub mod api {} pub fn api() {} } use other::api;",
            "mod other { #[cfg(unix)] pub fn api() {} #[cfg(not(unix))] pub use std::fmt as api; } use other::api;",
            "mod other { pub mod api {} } pub use other::*;",
            "mod other { pub type api = u8; } pub use other::*;",
        ] {
            let src = format!(
                "mod inner {{ pub mod api {{ pub fn f() {{}} }} }} pub use inner::*; {competitor}"
            );
            let report = scan_lib("probe", &[("src/lib.rs", &src)]);
            assert!(
                report.exports.is_empty(),
                "{competitor}: {:?}",
                report.exports
            );
        }
    }

    #[test]
    fn scanner_keeps_glob_module_prefixes_beside_value_only_imports() {
        for import in [
            "use values::tag as fmt;",
            "use r#values::call as fmt;",
            "use renamed::call as fmt; use values as renamed;",
            "use forwarded::tag as fmt; mod forwarded { pub use crate::values::*; }",
        ] {
            let src = format!(
                "mod values {{ pub const tag: u8 = 0; pub fn call() {{}} }}
                 mod inner {{ pub mod fmt {{ pub fn f() {{}} }} }}
                 pub use inner::*; {import}"
            );
            let report = scan_lib("probe", &[("src/lib.rs", &src)]);
            assert_eq!(
                callees(&report),
                [("probe_fmt_f".into(), "probe::fmt::f".into())],
                "{import}"
            );
        }
    }

    #[test]
    fn scanner_checks_module_file_cfg_before_shadowing_a_glob() {
        for attrs in ["#![cfg(any())]", "#![cfg(feature = \"extra\")]"] {
            let file = format!("{attrs}\npub type f = u8;");
            let report = scan_lib(
                "probe",
                &[
                    (
                        "src/lib.rs",
                        r#"
mod calls { pub fn f(x: u32) -> u32 { x } }
mod types { pub type f = u8; }
mod group { pub mod renamed { pub const f: u8 = 0; } }
mod api {
    mod renamed;
    use crate::group::*;
    pub use renamed::f;
    pub use crate::types::*;
}
pub use calls::*;
pub use api::f;
"#,
                    ),
                    ("src/api/renamed.rs", &file),
                ],
            );
            assert!(report.exports.is_empty(), "{attrs}: {:?}", report.exports);
        }
    }

    #[test]
    fn scanner_follows_module_aliases_before_classifying_type_only_imports() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls { pub fn f(x: u32) -> u32 { x } pub fn keep() {} }
mod types { pub type f = u8; }
mod values {
    pub const f: u8 = 0;
    pub mod nested { pub type keep = u32; }
}
mod api {
    use crate::values as renamed;
    pub use renamed::*;
    pub use renamed::nested::keep;
    pub use crate::types::*;
}
pub use calls::*;
pub use api::{f, keep};
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [("probe_keep".into(), "probe::keep".into())]
        );
    }

    #[test]
    fn scanner_prefers_named_modules_but_not_named_values_over_glob_prefixes() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls { pub fn keep() {} pub fn hidden() {} pub fn conditional() {} }
mod types { pub type keep = u8; pub type hidden = u8; pub type conditional = u8; }
mod group {
    pub mod renamed { pub const keep: u8 = 0; }
    pub mod other { pub const hidden: u8 = 0; }
    pub mod maybe { pub const conditional: u8 = 0; }
}
mod api {
    use crate::types as renamed;
    #[cfg(feature = "extra")] use crate::types as maybe;
    use crate::calls::keep as other;
    use crate::group::*;
    pub use renamed::keep;
    pub use maybe::conditional;
    pub use other::hidden;
    pub use crate::types::*;
}
pub use calls::*;
pub use api::{keep, hidden, conditional};
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [("probe_keep".into(), "probe::keep".into())]
        );
    }

    #[test]
    fn scanner_follows_glob_imported_module_prefixes_without_hiding_local_modules() {
        for import in [
            "pub use crate::group::*;",
            "use crate::group::*;",
            "use crate::group::renamed;",
        ] {
            let source = format!(
                r#"
mod calls {{ pub fn f(x: u32) -> u32 {{ x }} pub fn keep() {{}} }}
mod types {{ pub type f = u8; }}
pub mod values {{ pub const f: u8 = 0; }}
mod group {{
    pub use crate::values as renamed;
    pub mod local {{ pub const keep: u8 = 0; }}
}}
mod api {{
    {import}
    mod local {{ pub type keep = u8; }}
    pub use renamed::f;
    pub use local::keep;
    pub use crate::types::*;
}}
pub use calls::*;
pub use api::{{f, keep}};
"#
            );
            let report = scan_lib("probe", &[("src/lib.rs", &source)]);
            assert_eq!(
                callees(&report),
                [("probe_keep".into(), "probe::keep".into())],
                "{import}"
            );
        }
    }

    #[test]
    fn scanner_bounds_growing_alias_cycles_but_allows_repeated_module_segments() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls { pub fn keep() {} pub fn repeated() {} }
mod api {
    mod items { pub type keep = u8; pub const TAG: u8 = 0; }
    use self::items::TAG as items;
    pub use self::items::*;
}
pub mod recursive {
    pub use crate::recursive as again;
    pub type repeated = u8;
}
pub use calls::*;
pub use api::keep;
pub use recursive::again::again::repeated;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_keep".into(), "probe::keep".into()),
                ("probe_repeated".into(), "probe::repeated".into()),
            ]
        );
    }

    #[test]
    fn scanner_resolves_relative_globs_and_explicit_paths_in_one_group() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod a { pub fn f() -> u32 { 0 } }
mod outer {
    mod a { pub fn f() -> u16 { 0 } }
    pub mod imp {
        mod a { pub fn f() -> bool { true } }
        mod b { pub fn f() -> u8 { 0 } }
        pub use {a::*, self::b::f as sibling, super::a::f as parent, crate::a::f as root};
    }
}
pub use outer::imp::{f as local, sibling, parent, root};
"#,
            )],
        );
        let ret = |callee: &str| {
            report
                .exports
                .iter()
                .find(|e| e.rust_callee.as_deref() == Some(callee))
                .map(|e| &e.ret)
        };
        assert_eq!(ret("probe::local"), Some(&FfiType::Bool));
        assert_eq!(ret("probe::sibling"), Some(&FfiType::U8));
        assert_eq!(ret("probe::parent"), Some(&FfiType::U16));
        assert_eq!(ret("probe::root"), Some(&FfiType::U32));
    }

    #[test]
    fn scanner_counts_conditional_module_paths_without_guessing_a_file() {
        let report = scan_lib(
            "probe",
            &[
                (
                    "src/lib.rs",
                    r#"
#[cfg_attr(unix, path = "alt.rs")] pub mod switched;
#[cfg_attr(unix, allow(dead_code), cfg_attr(test, path = "alt.rs"))] pub mod missing;
#[path = "alt.rs"] pub mod direct;
#[cfg_attr(path, allow(dead_code))] pub mod regular;
"#,
                ),
                ("src/switched.rs", "pub fn wrong() {}"),
                ("src/alt.rs", "pub fn right() {}"),
                ("src/regular.rs", "pub fn ordinary() {}"),
            ],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_direct_right".into(), "probe::direct::right".into()),
                (
                    "probe_regular_ordinary".into(),
                    "probe::regular::ordinary".into()
                ),
            ]
        );
        assert_eq!(report.skipped_unfriendly, 2);
        assert_eq!(report.parse_errors, 0);
    }

    #[test]
    fn scanner_resolves_redirected_files_and_reexports_without_leaking_private_items() {
        let report = scan_lib(
            "probe",
            &[
                (
                    "src/lib.rs",
                    r#"
mod outer;
mod api { pub use crate::outer::child::value as visible; }
mod forwarded { pub use super::api::*; }
pub use forwarded::*;
pub mod platform;
pub mod a { pub fn b() {} }
pub fn a_b() {}
pub fn a_b_2() {}
pub extern "C" fn aborts() {}
pub extern "C-unwind" fn unwinds() {}
"#,
                ),
                (
                    "src/outer.rs",
                    "#[path = \"other/helper.rs\"] pub mod child;",
                ),
                (
                    "src/other/helper.rs",
                    r#"
pub fn value() {}
pub fn hidden() {}
pub mod nested;
"#,
                ),
                (
                    "src/other/nested.rs",
                    "#[unsafe(no_mangle)] pub extern \"C\" fn from_hidden() {}",
                ),
                ("src/platform.rs", "#![cfg(any())]\npub fn disabled() {}"),
            ],
        );
        let got = callees(&report);
        let has = |export: &str, callee: &str| got.iter().any(|(e, c)| e == export && c == callee);
        assert!(has("probe_visible", "probe::visible"), "{got:?}");
        assert!(has("probe_a_b", "probe::a_b"));
        assert!(has("probe_a_b_2", "probe::a_b_2"));
        assert!(has("probe_a_b_3", "probe::a::b"));
        assert!(has("probe_unwinds", "probe::unwinds"));
        assert!(
            report
                .exports
                .iter()
                .any(|e| e.export_name == "from_hidden" && e.kind == ExportKind::UpstreamExternC)
        );
        assert_eq!(got.len(), 6, "{got:?}");
    }

    #[test]
    fn scanner_reads_long_signatures_and_lifetime_only_generics() {
        let report = scan_lib(
            "longsig",
            &[(
                "src/lib.rs",
                r#"
pub fn many(
    a: i32,
    b: i32,
    c: i32,
    d: i32,
    e: i32,
    f: i32,
    g: i32,
    h: i32,
    i: i32,
    j: i32,
) -> i32 {
    a + b + c + d + e + f + g + h + i + j
}

pub fn borrowed<'a>(s: &'a str) -> usize { s.len() }
"#,
            )],
        );
        let many = report
            .exports
            .iter()
            .find(|e| e.export_name == "longsig_many")
            .unwrap_or_else(|| panic!("{:?}", callees(&report)));
        assert_eq!(many.params.len(), 10);
        assert_eq!(many.ret, FfiType::I32);
        assert!(
            report
                .exports
                .iter()
                .any(|e| e.export_name == "longsig_borrowed"),
            "{:?}",
            callees(&report)
        );
    }

    #[test]
    fn scans_simple_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "simple_api"
version = "0.1.0"
edition = "2021"
[lib]
path = "src/lib.rs"
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }
pub fn sqrt_f64(x: f64) -> f64 { x }
pub async fn nope() {}
pub fn generic<T>(x: T) -> T { x }
pub fn greet(s: &str) -> usize { s.len() }
pub fn digest(b: &[u8]) -> usize { b.len() }
pub fn bad(s: *mut String) -> usize { 0 }
pub fn tuple(x: f64) -> (f64, i32) { (x, 0) }

#[no_mangle]
pub extern "C" fn simple_api_raw(x: u32) -> u32 { x }

impl Foo {
    pub fn method(self) -> i32 { 1 }
}
struct Foo;
"#,
        )
        .unwrap();
        let report = scan_crate_sources(root, "simple_api");
        let names: Vec<_> = report
            .exports
            .iter()
            .map(|e| e.export_name.as_str())
            .collect();
        assert!(names.contains(&"simple_api_add"), "{names:?}");
        assert!(names.contains(&"simple_api_sqrt_f64"), "{names:?}");
        assert!(names.contains(&"simple_api_raw"), "{names:?}");
        assert!(!names.iter().any(|n| n.contains("nope")));
        assert!(!names.iter().any(|n| n.contains("generic")));
        assert!(names.contains(&"simple_api_greet"), "{names:?}");
        assert!(names.contains(&"simple_api_digest"), "{names:?}");
        let greet = report
            .exports
            .iter()
            .find(|e| e.export_name == "simple_api_greet")
            .unwrap();
        assert_eq!(greet.params.len(), 2);
        assert!(matches!(greet.params[0].adapt, TypeAdapt::StrSlice));
        assert!(matches!(greet.params[0].ty, FfiType::ConstPtr(_)));
        assert_eq!(greet.params[1].name, "s_len");
        assert!(matches!(greet.params[1].ty, FfiType::Usize));
        let digest = report
            .exports
            .iter()
            .find(|e| e.export_name == "simple_api_digest")
            .unwrap();
        assert_eq!(digest.params.len(), 2);
        assert!(matches!(digest.params[0].adapt, TypeAdapt::ByteSlice));
        assert_eq!(digest.params[1].name, "b_len");
        assert!(!names.iter().any(|n| n.contains("bad")));
        assert!(!names.iter().any(|n| n.contains("tuple")));
        assert!(!names.iter().any(|n| n.contains("method")));
        assert!(report.skipped_async >= 1);
        assert!(report.skipped_generics >= 1);
        assert!(report.skipped_unfriendly >= 2);
    }
}
