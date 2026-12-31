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
//! `usize` len) and optional raw pointers as nullable pointers. Only generated
//! wrappers can adapt these types. Niches: `Option<NonNull<_>>` / `NonNull` / `NonZero*`.
//! `extern "C-unwind"` ≈ `extern "C"`. Frontiers: `docs/AUTOWRAP.md`.

use proc_macro2::{Group, TokenStream, TokenTree};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use syn::ext::IdentExt;
use syn::parse::Parser;
use syn::visit::{self, Visit};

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

    // Compare native declarations without losing typedefs in generated bindings.
    pub(super) fn native_abi(&self) -> Self {
        match self {
            Self::CLong => Self::native_long(false),
            Self::CULong => Self::native_long(true),
            Self::Isize if isize::BITS == 64 => Self::I64,
            Self::Isize if isize::BITS == 32 => Self::I32,
            Self::Usize if usize::BITS == 64 => Self::U64,
            Self::Usize if usize::BITS == 32 => Self::U32,
            Self::ConstPtr(t) => Self::ConstPtr(Box::new(t.native_abi())),
            Self::MutPtr(t) => Self::MutPtr(Box::new(t.native_abi())),
            _ => self.clone(),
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
    /// `Option<NonZero*>` ↔ integer (zero represents `None`).
    OptionNonZero,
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
    /// Hand-written known enrichment (e.g. sha2).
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
    /// Possible linker names, including definitions the façade cannot call.
    pub(crate) upstream_symbols: std::collections::HashSet<String>,
    /// When set, this macro's linker names are unknown and no wrappers were allocated.
    pub unresolved_linker_macro: Option<String>,
    pub skipped_generics: usize,
    pub skipped_async: usize,
    pub skipped_unfriendly: usize,
    pub skipped_impl_methods: usize,
    /// `pub fn`s in private modules that are not re-exported at the crate root.
    pub skipped_private: usize,
    /// Otherwise reachable names withheld because a glob's contents are unknown.
    pub skipped_unresolved_globs: Vec<String>,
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

    // NonNull and NonZero have a niche. Raw pointers need a wrapper to
    // translate the tag; scalar options like `Option<i32>` are rejected.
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
        let inner_ty = parse_pointee(inner)?;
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
            let inner = parse_pointee(&other["*const".len()..])?;
            FfiType::ConstPtr(Box::new(inner))
        }
        other if other.starts_with("*mut") => {
            let inner = parse_pointee(&other["*mut".len()..])?;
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

// Wrappers adapt the outer argument or return value, never the pointed-to type.
fn parse_pointee(raw: &str) -> Option<FfiType> {
    let (ty, adapt) = parse_ffi_type_adapted(raw)?;
    (adapt == TypeAdapt::Identity).then_some(ty)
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
            TypeAdapt::Identity,
        ) => Some((ty, TypeAdapt::OptionPtr)),
        // NonZero* already collapsed to integers; Option<NonZeroU32> ≡ u32.
        (ty, TypeAdapt::NonZero) => Some((ty, TypeAdapt::OptionNonZero)),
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
        values: BTreeMap::new(),
        types: BTreeMap::new(),
        declared_types: Vec::new(),
        expanded_type_uses: Vec::new(),
        unresolved_globs: BTreeMap::new(),
        macros: MacroLinkage {
            bare_imports,
            ..Default::default()
        },
        active: BTreeSet::new(),
    };
    let Some(lib) = lib else {
        return scan.report;
    };
    scan.walk_file(&lib, &[], Scope::Public, lib.parent().unwrap_or(crate_root));
    scan.resolve_imports_and_macros();
    if scan.report.unresolved_linker_macro.is_some() {
        return scan.report;
    }

    // Two distinct values reaching the same glob name make that Rust path
    // ambiguous. A suffixed C symbol cannot fix an ambiguous Rust callee.
    let (type_claims, shadows) = scan.type_claims();
    let modules = scan.public_modules(Routes::Callable(&type_claims));
    let diagnostic_modules = (!scan.unresolved_globs.is_empty())
        .then(|| scan.public_modules(Routes::IgnoringUnresolved(&type_claims)));
    let mut claims = Claims::new();
    let functions = std::mem::take(&mut scan.fns);
    for (path, depth) in scan
        .other_values
        .iter()
        .map(|(path, depth)| (path, *depth))
        .chain(functions.iter().map(|f| (&f.path, 0)))
    {
        for alias in scan.aliases(path, Namespace::Value, Routes::Claims, depth) {
            *claims.entry(path_key(&alias)).or_insert(0) += 1;
        }
    }
    let mut candidates = Vec::new();
    for found in functions {
        let mut path = found.path;
        let declaring_module = path_key(&path[..path.len() - 1]);
        let mut callable = found.public_chain;
        if !callable {
            if let Some(alias) = scan.public_path(&path, &modules, Routes::Callable(&claims)) {
                path = alias;
                callable = true;
            } else if found.item.sig.abi.is_none()
                || exported_symbol(&found.item.attrs, &found.item.sig.ident.to_string()).is_none()
            {
                if let Some(modules) = &diagnostic_modules
                    && let Some(alias) =
                        scan.public_path(&path, modules, Routes::IgnoringUnresolved(&claims))
                {
                    scan.report.skipped_unresolved_globs.push(format!(
                        "{}::{}",
                        scan.safe,
                        alias.join("::")
                    ));
                }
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
            shadows.get(&declaring_module),
            &scan.safe,
            &export_stem,
            callee,
            &mut scan.report,
        ) && (callable || export.kind == ExportKind::UpstreamExternC)
        {
            candidates.push((path.len(), export));
        }
    }
    if !scan.report.skipped_unresolved_globs.is_empty() {
        eprintln!(
            "warn: unresolved glob imports may make these paths ambiguous; skipping {}. This can also skip valid exports that do not collide.",
            scan.report.skipped_unresolved_globs.join(", ")
        );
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

fn visible_from(path: &[String], depth: usize, importer: &[String]) -> bool {
    importer.len() >= depth && same_path(&path[..depth], &importer[..depth])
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

type Claims = BTreeMap<Vec<String>, usize>;

#[derive(Clone, Copy)]
enum Routes<'a> {
    Claims,
    Callable(&'a Claims),
    // Find the otherwise reachable name to report, never to emit.
    IgnoringUnresolved(&'a Claims),
}

#[derive(Clone, Copy, PartialEq)]
enum TypeKind {
    Module,
    Enum,
    Other,
}

struct DeclaredType {
    path: Vec<String>,
    kind: TypeKind,
    definite: bool,
    // None is public; even a restriction to the crate root is not public.
    restricted_to: Option<usize>,
}

fn item_type(
    item: &syn::Item,
) -> Option<(&syn::Ident, &syn::Visibility, &[syn::Attribute], TypeKind)> {
    match item {
        syn::Item::Struct(s) => Some((&s.ident, &s.vis, &s.attrs, TypeKind::Other)),
        syn::Item::Type(t) => Some((&t.ident, &t.vis, &t.attrs, TypeKind::Other)),
        syn::Item::Trait(t) => Some((&t.ident, &t.vis, &t.attrs, TypeKind::Other)),
        syn::Item::TraitAlias(t) => Some((&t.ident, &t.vis, &t.attrs, TypeKind::Other)),
        syn::Item::Union(u) => Some((&u.ident, &u.vis, &u.attrs, TypeKind::Other)),
        syn::Item::Enum(e) => Some((&e.ident, &e.vis, &e.attrs, TypeKind::Enum)),
        syn::Item::Mod(m) => Some((&m.ident, &m.vis, &m.attrs, TypeKind::Module)),
        _ => None,
    }
}

// Expansions can invalidate a signature, but never supply a callable path.
#[derive(Default)]
struct ExpandedTypes {
    declarations: Vec<DeclaredType>,
    uses: Vec<Reexport>,
}

#[derive(Clone, Copy)]
struct Binding {
    definite: bool,
    depth: usize,
}

type Bindings = BTreeMap<Vec<String>, Binding>;

// Explicit bindings win over globs, even if private or declared later. A
// second route can make a binding unconditional or widen its visible scope.
fn bind(bindings: &mut Bindings, path: Vec<String>, definite: bool, depth: usize) -> bool {
    let Some(old) = bindings.get_mut(&path) else {
        bindings.insert(path, Binding { definite, depth });
        return true;
    };
    let changed = (definite && !old.definite) || depth < old.depth;
    old.definite |= definite;
    old.depth = old.depth.min(depth);
    changed
}

#[derive(Clone, Copy, Default)]
enum BareImports {
    CrateRoot,
    CurrentModule,
    #[default]
    Unknown,
}

impl BareImports {
    // Resolve each branch of a group separately: `use {a::f, self::b::g}`
    // has two different starting points in Rust 2015.
    fn source(
        self,
        module: &[String],
        item: &syn::ItemUse,
        path: &[String],
    ) -> Option<Vec<String>> {
        // Since 2018, a leading `::` names an external crate.
        if item.leading_colon.is_some() && !matches!(self, Self::CrateRoot) {
            return None;
        }
        let mut source = match path.first().map(String::as_str) {
            Some("self" | "super") => path_key(module),
            Some("crate") => Vec::new(),
            _ if module.is_empty() => Vec::new(),
            _ => match self {
                Self::CrateRoot => Vec::new(),
                Self::CurrentModule => path_key(module),
                Self::Unknown => return None,
            },
        };
        for segment in path {
            match segment.as_str() {
                "self" | "crate" => {}
                "super" => {
                    source.pop()?;
                }
                _ => source.push(plain_ident(segment).to_owned()),
            }
        }
        Some(source)
    }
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
    values: Bindings,
    types: Bindings,
    // Restricted types can compete for a name, but only public modules expose descendants.
    declared_types: Vec<DeclaredType>,
    expanded_type_uses: Vec<Reexport>,
    // How far each module's unresolved globs can be forwarded.
    // Item macros can also contribute unknown public names (depth zero).
    unresolved_globs: BTreeMap<Vec<String>, usize>,
    macros: MacroLinkage,
    active: BTreeSet<PathBuf>,
}

fn macro_bang(token: Option<&TokenTree>) -> bool {
    matches!(token, Some(TokenTree::Punct(p)) if p.as_char() == '!' && p.spacing() == proc_macro2::Spacing::Alone)
}

// Only expression macros from the prelude or their standard paths. In
// particular, `include!` can introduce arbitrary items and is not on this list.
fn standard_expression_macro(path: &[String]) -> bool {
    let Some((name, prefix)) = path.split_last() else {
        return false;
    };
    let root = match prefix {
        [] => "std",
        [root] => root.as_str(),
        [global, root] if global == "::" => root.as_str(),
        _ => return false,
    };
    match name.as_str() {
        "assert" | "assert_eq" | "assert_ne" | "debug_assert" | "debug_assert_eq"
        | "debug_assert_ne" | "cfg" | "column" | "concat" | "env" | "file" | "format_args"
        | "include_bytes" | "include_str" | "line" | "matches" | "module_path" | "option_env"
        | "panic" | "stringify" | "todo" | "unimplemented" | "unreachable" | "write"
        | "writeln" => {
            matches!(root, "std" | "core")
        }
        "dbg" | "eprint" | "eprintln" | "format" | "print" | "println" | "vec" => root == "std",
        _ => false,
    }
}

// For a simple arm, substitute scalar captures so the normal syn visitor can
// distinguish definitions, cfg scopes and calls in expression position. Leave
// callbacks, repetitions and other opaque output to the conservative scan.
fn macro_output(rules: TokenStream, args: TokenStream) -> Option<TokenStream> {
    fn substitute(
        body: TokenStream,
        captures: &BTreeMap<String, TokenTree>,
    ) -> Option<TokenStream> {
        let mut output = TokenStream::new();
        let mut tokens = body.into_iter().peekable();
        while let Some(token) = tokens.next() {
            let replacement = match token {
                TokenTree::Punct(p) if p.as_char() == '$' => {
                    let TokenTree::Ident(name) = tokens.next()? else {
                        return None;
                    };
                    if name == "crate" {
                        TokenTree::Ident(name)
                    } else if macro_bang(tokens.peek()) {
                        return None;
                    } else {
                        captures.get(&name.to_string())?.clone()
                    }
                }
                TokenTree::Group(g) => {
                    Group::new(g.delimiter(), substitute(g.stream(), captures)?).into()
                }
                other => other,
            };
            output.extend([replacement]);
        }
        Some(output)
    }

    let arms = |input: syn::parse::ParseStream| {
        syn::punctuated::Punctuated::<_, syn::Token![;]>::parse_terminated_with(input, |arm| {
            let pattern: Group = arm.parse()?;
            arm.parse::<syn::Token![=>]>()?;
            let body: Group = arm.parse()?;
            Ok((pattern.stream(), body.stream()))
        })
    };
    let arms = arms.parse2(rules).ok()?;
    let single = arms.len() == 1;
    'arm: for (pattern, body) in arms {
        let mut pattern = pattern.into_iter();
        let mut actual = args.clone().into_iter();
        let mut captures = BTreeMap::new();
        while let Some(token) = pattern.next() {
            if matches!(&token, TokenTree::Punct(p) if p.as_char() == '$') {
                let (TokenTree::Ident(name), TokenTree::Punct(colon), TokenTree::Ident(kind)) =
                    (pattern.next()?, pattern.next()?, pattern.next()?)
                else {
                    return None;
                };
                if colon.as_char() != ':'
                    || (!single && kind != "ident" && kind != "literal" && kind != "tt")
                {
                    return None;
                }
                let Some(arg) = actual.next() else {
                    continue 'arm;
                };
                if !matches!(arg, TokenTree::Ident(_) | TokenTree::Literal(_)) {
                    return None;
                }
                if (kind == "ident" && !matches!(arg, TokenTree::Ident(_)))
                    || (kind == "literal" && syn::parse2::<syn::Lit>(arg.clone().into()).is_err())
                {
                    continue 'arm;
                }
                captures.insert(name.to_string(), arg);
            } else if matches!(token, TokenTree::Group(_)) {
                return None;
            } else if actual
                .next()
                .is_none_or(|arg| arg.to_string() != token.to_string())
            {
                continue 'arm;
            }
        }
        if actual.next().is_none() {
            return substitute(body, &captures);
        }
    }
    None
}

// Ordinary macro_rules! substitution can only copy identifiers and literals
// from the rule or its arguments. Keep just possible façade names, not a
// second Rust parser or an expansion of every repetition and matching arm.
#[derive(Default)]
struct MacroTokens {
    identifiers: BTreeSet<String>,
    literals: BTreeSet<String>,
    calls: BTreeSet<Vec<String>>,
    imports: bool,
    no_mangle: bool,
    export_name: bool,
    computed: bool,
}

impl MacroTokens {
    fn may_link(&self, standard: impl Fn(&[String]) -> bool) -> bool {
        self.no_mangle
            || self.export_name
            || self.computed
            // An import in opaque tokens can change which macro is called.
            || self.calls.iter().any(|path| self.imports || !standard(path))
    }

    fn collect(&mut self, tokens: TokenStream, prefix: &str) {
        use proc_macro2::Delimiter;
        let mut dollar = false;
        let mut path = Vec::new();
        let mut groups = vec![tokens.into_iter().peekable()];
        while let Some(tokens) = groups.last_mut() {
            let Some(token) = tokens.next() else {
                groups.pop();
                path.clear();
                continue;
            };
            let capture = dollar;
            dollar = matches!(&token, TokenTree::Punct(p) if p.as_char() == '$');
            // Preserve the qualifier of a nested invocation such as
            // `outer!(inner::emit!())`, even when the outer macro is opaque.
            if let TokenTree::Punct(p) = &token
                && p.as_char() == ':'
                && p.spacing() == proc_macro2::Spacing::Joint
                && matches!(tokens.peek(), Some(TokenTree::Punct(q)) if q.as_char() == ':')
            {
                tokens.next();
                if path.is_empty() {
                    path.push("::".to_owned());
                }
                continue;
            }
            if !matches!(&token, TokenTree::Ident(_)) {
                path.clear();
            }
            let (name, candidates) = match token {
                TokenTree::Ident(id) => {
                    let name = id.unraw().to_string();
                    self.imports |= name == "use";
                    self.no_mangle |= name == "no_mangle";
                    self.export_name |= name == "export_name";
                    if macro_bang(tokens.peek()) {
                        self.computed |= capture;
                        path.push(name.clone());
                        self.calls.insert(std::mem::take(&mut path));
                    } else if matches!(tokens.peek(), Some(TokenTree::Punct(p)) if p.as_char() == ':')
                    {
                        path.push(name.clone());
                    } else {
                        path.clear();
                    }
                    (name, &mut self.identifiers)
                }
                TokenTree::Literal(lit) => match syn::Lit::new(lit) {
                    syn::Lit::Str(s) => (s.value(), &mut self.literals),
                    _ => continue,
                },
                TokenTree::Group(group) => {
                    groups.push(group.stream().into_iter().peekable());
                    continue;
                }
                TokenTree::Punct(p) => {
                    // Metavariable expressions such as ${concat(...)} can synthesize names.
                    self.computed |= p.as_char() == '$'
                        && matches!(tokens.peek(), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace);
                    continue;
                }
            };
            if name.starts_with(prefix) {
                candidates.insert(name);
            }
        }
    }
}

struct MacroRule {
    name: String,
    body: TokenStream,
    previous: Option<usize>,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct MacroImport {
    // None is a glob, which may supply any bare macro not bound by name.
    alias: Option<String>,
    target: Vec<String>,
    source: Option<Vec<String>>,
    conditional: bool,
}

impl LinkerSymbols<'_> {
    fn macro_import(
        &self,
        item: &syn::ItemUse,
        path: &[String],
        alias: Option<&str>,
        type_only: bool,
        conditional: bool,
    ) -> Option<MacroImport> {
        let alias = alias.map(plain_ident);
        // A grouped `self` cannot import a macro, but can rename its crate.
        if type_only && !matches!(alias, Some("std" | "core")) {
            return None;
        }
        let mut target = path_key(path);
        if item.leading_colon.is_some() {
            target.insert(0, "::".into());
        }
        // A block can supply its own module or alias for a relative prefix.
        let source = if self.macros.scope.in_block
            && !matches!(
                path.first().map(String::as_str),
                Some("crate" | "self" | "super")
            ) {
            None
        } else {
            self.macros.bare_imports.source(&self.module, item, path)
        };
        Some(MacroImport {
            alias: alias.map(str::to_owned),
            target,
            source,
            conditional,
        })
    }
}

#[derive(Clone, Default, Eq, Ord, PartialEq, PartialOrd)]
struct MacroScope {
    last: Option<usize>,
    // A later expansion can introduce a textual rule at an earlier call site.
    last_call: Option<usize>,
    // Where lookup resumes if a rule or its entire importing module is absent.
    fallbacks: BTreeMap<usize, Option<usize>>,
    // Group imports by block, innermost last. Named imports beat globs only
    // in the same scope, not in a block nested inside it.
    block_imports: Vec<Vec<MacroImport>>,
    in_block: bool,
    // An import emitted by a conditional invocation can itself be absent.
    conditional: bool,
}

#[derive(Clone)]
struct MacroCall {
    path: Vec<String>,
    args: TokenStream,
    item: bool,
    scope: MacroScope,
    module: Vec<String>,
    // Only top-level calls in an expansion can introduce rules in its caller.
    parent: Option<usize>,
}

// A generated import can expose an existing rule. Remember which bindings
// this particular call already checked, including calls inside opaque tokens.
struct MacroLookup {
    site: usize,
    nested: Option<Vec<String>>,
    checked: Vec<usize>,
    definite: bool,
}

#[derive(Default)]
struct MacroLinkage {
    // A call sees the textual bindings at its location, not later definitions
    // or those in a sibling block. Path-based exports can resolve later.
    scope: MacroScope,
    rules: Vec<MacroRule>,
    exported: BTreeMap<Vec<String>, BTreeSet<usize>>,
    // Only definite, explicit macro bindings shadow globs, not functions or types.
    definite: BTreeSet<Vec<String>>,
    // Bare imports can also refer to a rule introduced by an earlier invocation.
    textual_imports: Vec<(String, Vec<String>, MacroScope)>,
    // Unlike textual bindings, module imports apply even before their declaration.
    module_imports: BTreeMap<Vec<String>, Vec<MacroImport>>,
    // `#[macro_use] extern crate` adds names to the whole crate's prelude.
    // None imports every exported macro from an unscanned dependency.
    macro_prelude: BTreeSet<Option<String>>,
    plain_items: BTreeMap<Vec<String>, BTreeSet<String>>,
    modules: ModuleIndex,
    bare_imports: BareImports,
    invocations: Vec<MacroCall>,
}

impl MacroLinkage {
    fn lookup(&self, site: usize, nested: Option<Vec<String>>) -> MacroLookup {
        let call = &self.invocations[site];
        let path = nested.as_deref().unwrap_or(&call.path);
        let (checked, definite) = self.resolve(&call.scope, &call.module, path);
        MacroLookup {
            site,
            checked,
            definite,
            nested,
        }
    }

    // A possible match does not rule out a glob in another configuration.
    fn resolve(
        &self,
        scope: &MacroScope,
        module: &[String],
        path: &[String],
    ) -> (Vec<usize>, bool) {
        let mut found = Vec::new();
        if let [name] = path {
            let mut current = scope.last;
            while let Some(id) = current {
                let rule = &self.rules[id];
                if rule.name == *name {
                    found.push(id);
                    let Some(&fallback) = scope.fallbacks.get(&id) else {
                        return (found, true);
                    };
                    current = fallback;
                } else {
                    current = rule.previous;
                }
            }
            for import in scope.block_imports.iter().flatten().rev() {
                if import.alias.as_ref() == Some(name)
                    && self.resolve_path(module, &import.target, &mut found)
                    && !import.conditional
                {
                    return (found, true);
                }
            }
        }
        let definite = self.resolve_path(module, path, &mut found);
        (found, definite)
    }

    fn imports_only_non_macros(&self, module: &[String], import: &MacroImport) -> bool {
        let Some(source) = &import.source else {
            return false;
        };
        let (parent, leaf) = match (&import.alias, source.split_last()) {
            (Some(_), Some((name, parent))) => (parent, Some(name)),
            (None, _) => (source.as_slice(), None),
            _ => return false,
        };
        let paths = self.modules.resolve(parent, module);
        paths.len() == 1
            && paths.first_key_value().is_some_and(|(path, &definite)| {
                definite
                    && self
                        .plain_items
                        .get(path)
                        .is_some_and(|items| leaf.is_none_or(|name| items.contains(name)))
            })
    }

    fn shadows_standard(&self, scope: &MacroScope, module: &[String], path: &[String]) -> bool {
        if !self.resolve(scope, module, path).0.is_empty() {
            return true;
        }
        // A block in an isolated expansion can import a rule from the caller's
        // module tree, which is absent from the local index. Foreign imports
        // also have no local rule ID. Only an explicit standard import can
        // rule out a competing glob in every configuration.
        let mut scopes = scope
            .block_imports
            .iter()
            .rev()
            .chain(self.module_imports.get(module));
        while let Some(imports) = scopes.next() {
            let mut glob = false;
            let mut standard = false;
            for import in imports {
                if path.len() == 1
                    && (import.alias.is_none() || import.alias.as_ref() == path.first())
                    && self.imports_only_non_macros(module, import)
                {
                    continue;
                }
                if import.alias.is_none() {
                    glob |= path.len() == 1;
                } else if import.alias.as_ref() == path.first() {
                    if import.target.len() < 2 || !standard_expression_macro(&import.target) {
                        return true;
                    }
                    // Resolve a relative `use core::assert` where it was declared,
                    // not in a nested block that happens to invoke the helper.
                    if let [root, _] = import.target.as_slice()
                        && imports
                            .iter()
                            .chain(scopes.clone().flatten())
                            .any(|other| other.alias.as_ref() == Some(root))
                    {
                        return true;
                    }
                    standard |= !import.conditional;
                }
            }
            if glob || standard {
                return !standard;
            }
        }
        matches!(path, [name] if self.macro_prelude.iter().any(|entry| entry.as_ref().is_none_or(|n| n == name)))
    }

    fn resolve_path(&self, module: &[String], path: &[String], found: &mut Vec<usize>) -> bool {
        if self.exported.is_empty() {
            return false;
        }
        let mut key = path_key(module);
        for segment in path {
            match segment.as_str() {
                // In 2018 and later, `::name` starts in the extern prelude.
                "::" if !matches!(self.bare_imports, BareImports::CrateRoot) => return false,
                "::" | "crate" => key.clear(),
                "self" => {}
                "super" => {
                    key.pop();
                }
                _ => key.push(segment.clone()),
            }
        }
        let mut definite = false;
        if let Some((leaf, parent)) = key.split_last() {
            for (path, known) in self.modules.resolve(parent, module) {
                let target = child_path(&path, leaf);
                if let Some(ids) = self.exported.get(&target) {
                    found.extend(ids);
                    definite |= known && self.definite.contains(&target);
                }
            }
        }
        definite
    }

    fn leave_module(&mut self, outer: MacroScope, attrs: &[syn::Attribute]) {
        self.scope.conditional = outer.conditional;
        let imported = attrs.iter().any(|a| a.path().is_ident("macro_use"));
        if !imported && !attrs.iter().any(|a| cfg_attr_has(&a.meta, "macro_use")) {
            self.scope = outer;
        } else if !imported || cfg_may_disable(attrs) {
            // A conditional #[macro_use] need not shadow the previous binding.
            self.mark_conditional_since(outer.last);
        }
    }

    fn mark_conditional_since(&mut self, outer: Option<usize>) {
        let mut current = self.scope.last;
        while let Some(id) = current
            && current != outer
        {
            // If the module is absent, skip its shadowed definitions too.
            // A rule with its own cfg can also fall back within the module.
            self.scope.fallbacks.entry(id).or_insert(outer);
            current = self.rules[id].previous;
        }
    }

    // Resolve after walking all files: a call can precede a definition in a
    // different module. Follow imports only from actual path-based bindings.
    fn resolve_imports(&mut self, uses: &[Reexport], sources: &[ImportPaths], named_only: bool) {
        // Establish named shadows before forwarding any IDs. Otherwise a glob
        // visited first can escape through another alias before its rival arrives.
        let mut known = self.definite.clone();
        let mut pending: Vec<_> = known.iter().cloned().collect();
        while let Some(path) = pending.pop() {
            for (edge, paths) in uses.iter().zip(sources) {
                let Some((dest, true)) = edge.macro_target(&path, paths) else {
                    continue;
                };
                if edge.alias.is_some() {
                    self.definite.insert(dest.clone());
                }
                if known.insert(dest.clone()) {
                    pending.push(dest);
                }
            }
        }
        let mut pending: Vec<_> = self.exported.keys().cloned().collect();
        while let Some(path) = pending.pop() {
            for (edge, paths) in uses.iter().zip(sources) {
                let Some((dest, _)) = edge.macro_target(&path, paths) else {
                    continue;
                };
                let explicit = self.definite.contains(&dest);
                if (edge.alias.is_none() && explicit) || (named_only && !explicit) {
                    continue;
                }
                let ids = self.exported[&path].clone();
                let target = self.exported.entry(dest.clone()).or_default();
                let old = target.len();
                target.extend(ids);
                if target.len() != old {
                    pending.push(dest);
                }
            }
        }
    }

    fn resolve_expanded_imports(
        &mut self,
        uses: &[Reexport],
        generated: &[Reexport],
        types: &Bindings,
    ) {
        // An import may have lacked a real parent until the generator ran.
        let merged;
        let uses = if generated.is_empty() {
            uses
        } else {
            merged = [uses, generated].concat();
            &merged
        };
        let sources = SynScan::resolve_sources(&mut self.modules, uses, types);
        self.resolve_imports(uses, &sources, false);
    }

    fn reserve(
        &mut self,
        uses: &[Reexport],
        sources: &[ImportPaths],
        types: &Bindings,
        prefix: &str,
        report: &mut ScanReport,
        expanded: &mut ExpandedTypes,
    ) {
        if report.unresolved_linker_macro.is_some() {
            return;
        }
        // A generated named import can also shadow a source glob. Do not
        // reserve symbols from the glob before the named imports are known.
        let mut defer_globs =
            !self.rules.is_empty() && uses.iter().any(|edge| edge.alias.is_none());
        self.resolve_imports(uses, sources, defer_globs);
        let mut generated = BTreeMap::new();
        let mut calls = Vec::new();
        let mut opaque_calls = Vec::new();
        let mut opaque_rules = Vec::new();
        let mut roots: Vec<_> = (0..self.invocations.len()).rev().map(|i| (i, i)).collect();
        let mut deferred = Vec::new();
        while let Some((root, first)) = roots.pop() {
            let name = self.invocations[root].path.last().unwrap().clone();
            let mut pending = vec![first];
            let mut seen = BTreeSet::new();
            while let Some(site) = pending.pop() {
                let lookup = self.lookup(site, None);
                if defer_globs && !lookup.definite {
                    deferred.push((root, site));
                    continue;
                }
                if lookup.checked.is_empty() {
                    calls.push(lookup);
                    if !self.reserve_opaque(site, None, prefix, report, &mut opaque_calls) {
                        report.unresolved_linker_macro = Some(name);
                        return;
                    }
                    continue;
                }
                let call = self.invocations[site].clone();
                for &id in &lookup.checked {
                    if !seen.insert((
                        id,
                        call.scope.clone(),
                        call.module.clone(),
                        call.item,
                        call.args.to_string(),
                    )) {
                        continue;
                    }
                    self.scope = call.scope.clone();
                    self.scope.conditional |= !lookup.definite || lookup.checked.len() > 1;
                    let first_generated = self.rules.len();
                    let first_call = self.invocations.len();
                    // Recursive forwarding can change the module or introduce
                    // fresh bindings each time. Bound structural expansion too.
                    let parsed = seen.len() <= 128
                        && macro_output(self.rules[id].body.clone(), call.args.clone())
                            .is_some_and(|body| call.visit_output(body, self, report, expanded));
                    pending.extend(first_call..self.invocations.len());
                    let mut child = self.scope.last_call;
                    while let Some(index) = child.filter(|&i| i >= first_call) {
                        self.invocations[index].parent = Some(site);
                        child = self.invocations[index].scope.last_call;
                    }
                    // Other calls already captured their scopes and imports. Only
                    // rules that escape the expansion can change those bindings.
                    let mut current = self.scope.last;
                    while let Some(id) = current.filter(|&id| id >= first_generated) {
                        generated.insert(id, (Some(site), root));
                        current = self.rules[id].previous;
                    }
                    if self.rules.len() > first_generated {
                        for ids in self.exported.values() {
                            for &id in ids.range(first_generated..) {
                                // A module export alone does not create a textual
                                // binding in the scope that invoked the generator.
                                generated.entry(id).or_insert((None, root));
                            }
                        }
                    }
                    if !parsed {
                        // Nested callbacks may also resolve through a source glob.
                        opaque_rules.push((root, site, id));
                    }
                    if report.unresolved_linker_macro.is_some() {
                        report.unresolved_linker_macro = Some(name);
                        return;
                    }
                }
                calls.push(lookup);
            }
            if roots.is_empty() && defer_globs && (!deferred.is_empty() || !opaque_rules.is_empty())
            {
                self.resolve_expanded_imports(uses, &expanded.uses, types);
                defer_globs = false;
                roots = std::mem::take(&mut deferred);
                roots.reverse();
            }
        }
        for (root, site, id) in opaque_rules {
            if !self.reserve_opaque(site, Some(id), prefix, report, &mut opaque_calls) {
                report.unresolved_linker_macro = self.invocations[root].path.last().cloned();
                return;
            }
        }
        if generated.is_empty() && (expanded.uses.is_empty() || self.exported.is_empty()) {
            return;
        }
        for (name, dest, scope) in &self.textual_imports {
            for (&id, &(site, _)) in &generated {
                let Some(site) = site else { continue };
                if *name == self.rules[id].name && self.can_see_generated(scope, name, site) {
                    self.exported.entry(dest.clone()).or_default().insert(id);
                }
            }
        }
        if !self.exported.is_empty() {
            self.resolve_expanded_imports(uses, &expanded.uses, types);
        }
        // A nested call inside opaque tokens inherits its caller's scope, not
        // its arguments. Without a known argument list, consider every arm.
        for lookup in calls.into_iter().chain(opaque_calls) {
            let call = &self.invocations[lookup.site];
            let path = lookup.nested.as_deref().unwrap_or(&call.path);
            let args = lookup.nested.is_none().then_some(&call.args);
            let (resolved, _) = self.resolve(&call.scope, &call.module, path);
            // A generated textual rule is not in the caller's captured scope.
            // Check the same bindings for the helper and for calls in its body.
            let textual = |path: &[String], rule: &MacroRule, site: Option<usize>| {
                let (Some(site), [name]) = (site, path) else {
                    return false;
                };
                let imported = call.scope.block_imports.iter().flatten().any(|import| {
                    import.alias.as_ref() == Some(name)
                        && matches!(import.target.as_slice(), [source] if *source == rule.name)
                });
                (*name == rule.name || imported)
                    && self.can_see_generated(&call.scope, &rule.name, site)
            };
            let standard = |module: &[String], path: &[String]| {
                standard_expression_macro(path)
                    && !self.shadows_standard(&call.scope, module, path)
                    && !generated
                        .iter()
                        .any(|(&id, &(site, _))| textual(path, &self.rules[id], site))
            };
            let origin = (None, lookup.site);
            let newly_imported = resolved
                .iter()
                .filter(|&id| !generated.contains_key(id) && !lookup.checked.contains(id))
                .map(|id| (id, &origin));
            for (&id, &(site, root)) in generated.iter().chain(newly_imported) {
                let rule = &self.rules[id];
                if !resolved.contains(&id) && !textual(path, rule, site) {
                    continue;
                }
                // A linkage token can belong to a disabled item. Check a known
                // arm in isolation. A late helper can still shadow a signature.
                let output = args.and_then(|a| macro_output(rule.body.clone(), a.clone()));
                let mut local = Self {
                    bare_imports: self.bare_imports,
                    ..Self::default()
                };
                let mut symbols = ScanReport::default();
                let linkage = if let Some(body) = &output
                    && call.visit_output(body.clone(), &mut local, &mut symbols, expanded)
                {
                    symbols.unresolved_linker_macro.is_some()
                        || !symbols.upstream_symbols.is_empty()
                        || local.scope.last.is_some()
                        || !local.exported.is_empty()
                        || local.invocations.iter().any(|nested| {
                            let unshadowed = |path: &[String]| {
                                standard(&nested.module, path)
                                    && !local.shadows_standard(&nested.scope, &nested.module, path)
                            };
                            if nested.item || !unshadowed(&nested.path) {
                                return true;
                            }
                            // Syn leaves macro arguments opaque. An expression
                            // like assert!({ ... }) can still contain items.
                            let mut args = MacroTokens::default();
                            args.collect(nested.args.clone(), prefix);
                            args.may_link(unshadowed)
                        })
                } else {
                    let mut tokens = MacroTokens::default();
                    if let Some(body) = output {
                        tokens.collect(body, prefix);
                    } else {
                        tokens.collect(rule.body.clone(), prefix);
                        if let Some(args) = args {
                            tokens.collect(args.clone(), prefix);
                        }
                    }
                    tokens.may_link(|path| standard(&call.module, path))
                };
                if linkage {
                    report.unresolved_linker_macro = self.invocations[root].path.last().cloned();
                    return;
                }
            }
        }
    }

    fn can_see_generated(&self, scope: &MacroScope, name: &str, mut site: usize) -> bool {
        let mut previous = scope.last_call;
        while let Some(index) = previous {
            // Expansion children were appended after their parents. Follow a
            // forwarded definition back to the call visible in this scope.
            while site > index {
                let Some(parent) = self.invocations[site].parent else {
                    return false;
                };
                site = parent;
            }
            let before = &self.invocations[index].scope;
            if index == site {
                // A definite intervening rule shadows the generated binding.
                let mut current = scope.last;
                while let Some(id) = current
                    && current != before.last
                {
                    if self.rules[id].name == name && !scope.fallbacks.contains_key(&id) {
                        return false;
                    }
                    current = self.rules[id].previous;
                }
                return true;
            }
            previous = before.last_call;
        }
        false
    }

    fn reserve_opaque(
        &self,
        site: usize,
        rule: Option<usize>,
        prefix: &str,
        report: &mut ScanReport,
        opaque_calls: &mut Vec<MacroLookup>,
    ) -> bool {
        let call = &self.invocations[site];
        let mut tokens = MacroTokens::default();
        tokens.collect(call.args.clone(), prefix);
        // An opaque item generator can receive the façade name directly,
        // even if its linker attribute is hidden behind a callback.
        let named_item =
            call.item && (!tokens.identifiers.is_empty() || !tokens.literals.is_empty());
        tokens.computed |= rule.is_none();
        let mut seen = BTreeSet::new();
        if let Some(id) = rule {
            seen.insert(id);
            tokens.collect(self.rules[id].body.clone(), prefix);
            if tokens.computed {
                // A callback passed as an identifier can invoke a generated rule.
                let mut args = MacroTokens::default();
                args.collect(call.args.clone(), "");
                opaque_calls.extend(
                    args.identifiers
                        .into_iter()
                        .map(|name| self.lookup(site, Some(vec![name]))),
                );
            }
        }
        while let Some(callee) = tokens.calls.pop_first() {
            let lookup = self.lookup(site, Some(callee));
            tokens.computed |= lookup.checked.is_empty();
            for &id in &lookup.checked {
                if seen.insert(id) {
                    tokens.collect(self.rules[id].body.clone(), prefix);
                }
            }
            opaque_calls.push(lookup);
        }
        if tokens.computed && (tokens.no_mangle || tokens.export_name || named_item) {
            return false;
        }
        if tokens.no_mangle {
            report.upstream_symbols.extend(tokens.identifiers);
        }
        if tokens.export_name {
            report.upstream_symbols.extend(tokens.literals);
        }
        true
    }
}

// Block-local definitions can export linker symbols, but must never add
// module bindings or callable Rust paths to the API walk.
struct LinkerSymbols<'a> {
    report: &'a mut ScanReport,
    macros: &'a mut MacroLinkage,
    expanded: Option<&'a mut ExpandedTypes>,
    module: Vec<String>,
    disabled: bool,
}

impl MacroCall {
    fn visit_output(
        &self,
        body: TokenStream,
        macros: &mut MacroLinkage,
        report: &mut ScanReport,
        expanded: &mut ExpandedTypes,
    ) -> bool {
        let mut visitor = LinkerSymbols {
            report,
            macros,
            expanded: (self.item && !self.scope.in_block).then_some(expanded),
            module: self.module.clone(),
            disabled: false,
        };
        if self.item {
            let Ok(file) = syn::parse2::<syn::File>(body) else {
                return false;
            };
            visitor.visit_file(&file);
        } else {
            let Ok(stmts) = syn::Block::parse_within.parse2(body) else {
                return false;
            };
            for stmt in &stmts {
                visitor.visit_stmt(stmt);
            }
        }
        true
    }
}

impl LinkerSymbols<'_> {
    fn record(&mut self, attrs: &[syn::Attribute], ident: &syn::Ident) {
        if !self.disabled && !attrs.is_empty() {
            match linker_names(attrs, &ident.unraw().to_string(), true) {
                Ok(names) => self.report.upstream_symbols.extend(names),
                Err(mac) => self.report.unresolved_linker_macro = Some(mac),
            }
        }
    }

    fn invocation(&mut self, mac: &syn::Macro, item: bool, conditional: bool) {
        if !self.disabled {
            let site = self.macros.invocations.len();
            let mut scope = self.macros.scope.clone();
            scope.conditional |= conditional;
            let segments = mac
                .path
                .segments
                .iter()
                .map(|s| s.ident.unraw().to_string());
            self.macros.invocations.push(MacroCall {
                path: mac
                    .path
                    .leading_colon
                    .iter()
                    .map(|_| "::".to_owned())
                    .chain(segments)
                    .collect(),
                args: mac.tokens.clone(),
                item,
                scope,
                module: self.module.clone(),
                parent: None,
            });
            self.macros.scope.last_call = Some(site);
        }
    }
}

// Syn visits attributes before children. Keep a disabled cfg local to its
// owner: skip its descendants, then resume at the next sibling.
macro_rules! cfg_scopes {
    ($($method:ident: $node:ident),* $(,)?) => {
        $(
            fn $method(&mut self, node: &syn::$node) {
                if !self.disabled {
                    visit::$method(self, node);
                    self.disabled = false;
                }
            }
        )*
    };
}

impl Visit<'_> for LinkerSymbols<'_> {
    cfg_scopes! {
        visit_impl_item: ImplItem, visit_trait_item: TraitItem,
        visit_foreign_item: ForeignItem, visit_stmt: Stmt, visit_expr: Expr,
        visit_variant: Variant, visit_field: Field, visit_field_value: FieldValue,
        visit_arm: Arm, visit_pat: Pat, visit_field_pat: FieldPat, visit_pat_rest: PatRest,
        visit_generic_param: GenericParam, visit_fn_arg: FnArg, visit_variadic: Variadic,
        visit_bare_fn_arg: BareFnArg, visit_bare_variadic: BareVariadic,
    }

    fn visit_item(&mut self, item: &syn::Item) {
        if self.disabled {
            return;
        }
        if !self.macros.scope.in_block
            && let Some(expanded) = &mut self.expanded
            && let Some((ident, vis, attrs, kind)) = item_type(item)
            && !cfg_disabled(attrs)
        {
            expanded.declarations.push(DeclaredType {
                path: binding_key(&self.module, &ident.to_string()),
                kind,
                definite: false,
                restricted_to: (!is_public(vis)).then(|| visibility_depth(vis, self.module.len())),
            });
        }
        visit::visit_item(self, item);
        self.disabled = false;
    }

    fn visit_attribute(&mut self, attr: &syn::Attribute) {
        self.disabled |= cfg_disabled(std::slice::from_ref(attr));
    }

    fn visit_item_macro(&mut self, item: &syn::ItemMacro) {
        if self.disabled || cfg_disabled(&item.attrs) {
            return;
        }
        if let Some(ident) = &item.ident {
            let name = ident.unraw().to_string();
            let id = self.macros.rules.len();
            if item
                .attrs
                .iter()
                .any(|a| a.path().is_ident("macro_export") || cfg_attr_has(&a.meta, "macro_export"))
            {
                if !self.macros.scope.conditional
                    && !cfg_may_disable(&item.attrs)
                    && item.attrs.iter().any(|a| a.path().is_ident("macro_export"))
                {
                    self.macros.definite.insert(vec![name.clone()]);
                }
                self.macros
                    .exported
                    .entry(vec![name.clone()])
                    .or_default()
                    .insert(id);
            }
            let previous = self.macros.scope.last;
            self.macros.rules.push(MacroRule {
                name,
                body: item.mac.tokens.clone(),
                previous,
            });
            self.macros.scope.last = Some(id);
            if cfg_may_disable(&item.attrs) {
                self.macros.scope.fallbacks.insert(id, previous);
            }
        } else {
            self.invocation(&item.mac, true, cfg_may_disable(&item.attrs));
        }
    }

    fn visit_macro(&mut self, mac: &syn::Macro) {
        self.invocation(mac, false, false);
    }

    fn visit_item_extern_crate(&mut self, item: &syn::ItemExternCrate) {
        fn collect(meta: &syn::Meta, names: &mut BTreeSet<Option<String>>) {
            if meta.path().is_ident("macro_use") {
                if let syn::Meta::List(list) = meta
                    && let Ok(args) = list.parse_args_with(
                        syn::punctuated::Punctuated::<syn::Ident, syn::Token![,]>::parse_terminated,
                    )
                {
                    names.extend(args.iter().map(|name| Some(name.unraw().to_string())));
                } else {
                    names.insert(None);
                }
            } else if let syn::Meta::List(list) = meta
                && list.path.is_ident("cfg_attr")
                && let Ok(args) = list.parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                && args.first().and_then(cfg_constant) != Some(false)
            {
                for attr in args.iter().skip(1) {
                    collect(attr, names);
                }
            }
        }
        if !self.disabled && !cfg_disabled(&item.attrs) {
            for attr in &item.attrs {
                collect(&attr.meta, &mut self.macros.macro_prelude);
            }
        }
    }

    fn visit_item_use(&mut self, item: &syn::ItemUse) {
        if self.disabled || self.macros.scope.in_block || cfg_disabled(&item.attrs) {
            return;
        }
        let conditional = self.macros.scope.conditional || cfg_may_disable(&item.attrs);
        // `pub(crate) use local as alias` turns a textual macro into a
        // path-based binding. Capture the definition visible at the use,
        // including when the import itself is generated.
        SynScan::for_each_use(&item.tree, Vec::new(), &mut |path, alias, type_only| {
            if let Some(import) =
                self.macro_import(item, &path, alias.as_deref(), type_only, conditional)
            {
                self.macros
                    .module_imports
                    .entry(path_key(&self.module))
                    .or_default()
                    .push(import);
            }
            if item.leading_colon.is_none()
                && !type_only
                && let ([source], Some(name)) = (path.as_slice(), &alias)
            {
                let source = plain_ident(source).to_owned();
                let dest = binding_key(&self.module, name);
                let (ids, definite) = self.macros.resolve(
                    &self.macros.scope,
                    &self.module,
                    std::slice::from_ref(&source),
                );
                if !ids.is_empty() {
                    if !conditional && definite {
                        self.macros.definite.insert(dest.clone());
                    }
                    self.macros
                        .exported
                        .entry(dest.clone())
                        .or_default()
                        .extend(ids);
                }
                if self.macros.scope.last_call.is_some() {
                    self.macros
                        .textual_imports
                        .push((source, dest, self.macros.scope.clone()));
                }
            }
            // Expansion imports can resolve macros and shadow signature types,
            // but never supply callable Rust paths.
            if let Some(expanded) = &mut self.expanded {
                let import = |source| Reexport {
                    source,
                    module: self.module.clone(),
                    restricted_to: (!is_public(&item.vis))
                        .then(|| visibility_depth(&item.vis, self.module.len())),
                    conditional,
                    macro_conditional: conditional,
                    type_only,
                    alias,
                };
                if let Some(source) = self.macros.bare_imports.source(&self.module, item, &path) {
                    expanded.uses.push(import(source));
                } else {
                    expanded.declarations.extend(import(path).unresolved_type());
                }
            }
        });
    }

    fn visit_block(&mut self, block: &syn::Block) {
        let outer = self.macros.scope.clone();
        self.macros.scope.in_block = true;
        // Unlike textual rules, a block import is visible before its statement.
        let mut imports = Vec::new();
        for stmt in &block.stmts {
            if let syn::Stmt::Item(syn::Item::Use(item)) = stmt
                && !cfg_disabled(&item.attrs)
            {
                let conditional = cfg_may_disable(&item.attrs);
                SynScan::for_each_use(&item.tree, Vec::new(), &mut |path, alias, type_only| {
                    imports.extend(self.macro_import(
                        item,
                        &path,
                        alias.as_deref(),
                        type_only,
                        conditional,
                    ));
                });
            }
        }
        if !imports.is_empty() {
            self.macros.scope.block_imports.push(imports);
        }
        visit::visit_block(self, block);
        self.macros.scope = outer;
    }

    fn visit_item_mod(&mut self, item: &syn::ItemMod) {
        if self.disabled || cfg_disabled(&item.attrs) {
            return;
        }
        let outer = self.macros.scope.clone();
        self.macros.scope.conditional |= cfg_may_disable(&item.attrs);
        let name = item.ident.unraw().to_string();
        // Generated modules are absent from the source API index. Make their
        // qualified macro exports reachable without exposing generated items.
        if !outer.in_block && item.content.is_some() {
            self.macros.modules.insert(
                &self.module,
                &name,
                binding_key(&self.module, &name),
                !self.macros.scope.conditional,
                visibility_depth(&item.vis, self.module.len()),
            );
        }
        self.module.push(name);
        visit::visit_item_mod(self, item);
        self.module.pop();
        self.macros.leave_module(outer, &item.attrs);
    }

    fn visit_item_fn(&mut self, f: &syn::ItemFn) {
        visit::visit_item_fn(self, f);
        self.record(&f.attrs, &f.sig.ident);
    }

    fn visit_item_static(&mut self, s: &syn::ItemStatic) {
        visit::visit_item_static(self, s);
        self.record(&s.attrs, &s.ident);
    }

    fn visit_impl_item_fn(&mut self, f: &syn::ImplItemFn) {
        visit::visit_impl_item_fn(self, f);
        self.record(&f.attrs, &f.sig.ident);
    }
}

#[derive(Clone)]
struct Reexport {
    // Compare sources as keys; keep the destination spelling for Rust callees.
    source: Vec<String>,
    module: Vec<String>,
    restricted_to: Option<usize>,
    conditional: bool,
    // Callable discovery skips all cfgs, but cfg(all()) cannot hide a macro.
    macro_conditional: bool,
    type_only: bool,
    // A glob preserves the leaf name of each direct child.
    alias: Option<String>,
}

impl Reexport {
    // A renamed import can replace a primitive or prelude type. An
    // unrenamed import of the corresponding standard type is still safe.
    fn unresolved_type(&self) -> Option<DeclaredType> {
        let name = self.alias.as_ref()?;
        (!standard_type_import(self, name)).then(|| DeclaredType {
            path: binding_key(&self.module, name),
            kind: TypeKind::Other,
            definite: false,
            restricted_to: self.restricted_to,
        })
    }

    fn macro_target(&self, path: &[String], paths: &ImportPaths) -> Option<(Vec<String>, bool)> {
        if self.type_only {
            return None;
        }
        let (name, parent) = path.split_last()?;
        let (alias, source) = match &self.alias {
            Some(alias) => (alias, path),
            None => (name, parent),
        };
        let definite = *paths.get(source)? && !self.macro_conditional;
        Some((binding_key(&self.module, alias), definite))
    }
}

// One entry per concrete declaration, with any unconditional route winning.
type ImportPaths = BTreeMap<Vec<String>, bool>;

#[derive(Default)]
struct ModuleIndex {
    children: BTreeMap<Vec<String>, BTreeMap<String, Bindings>>,
}

impl ModuleIndex {
    fn insert(
        &mut self,
        parent: &[String],
        name: &str,
        path: Vec<String>,
        definite: bool,
        depth: usize,
    ) -> bool {
        let paths = self
            .children
            .entry(path_key(parent))
            .or_default()
            .entry(plain_ident(name).to_owned())
            .or_default();
        bind(paths, path, definite, depth)
    }

    // Consume a segment before following another alias. Even a recursive
    // module alias can only lead to existing children, never a longer prefix.
    fn resolve(&self, source: &[String], importer: &[String]) -> ImportPaths {
        let mut paths = ImportPaths::from([(Vec::new(), true)]);
        for segment in source {
            let mut next = ImportPaths::new();
            for (parent, definite) in paths {
                if let Some(children) = self.children.get(&parent).and_then(|m| m.get(segment)) {
                    for (path, binding) in children {
                        if visible_from(&parent, binding.depth, importer) {
                            *next.entry(path.clone()).or_default() |= definite && binding.definite;
                        }
                    }
                }
            }
            paths = next;
        }
        paths
    }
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
                let outer = self.macros.scope.last;
                let conditional = cfg_may_disable(&f.attrs);
                self.macros.scope.conditional |= conditional;
                self.walk_items(&f.items, module, scope, dir, path.parent().unwrap_or(dir));
                // File-level cfg gates imported rules, not their textual
                // precedence at calls inside the file when it is enabled.
                if conditional {
                    self.macros.mark_conditional_since(outer);
                }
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

    fn bind_unresolved(&mut self, edge: &Reexport) {
        let depth = edge.restricted_to.unwrap_or(0);
        let Some(name) = &edge.alias else {
            self.unresolved_globs
                .entry(path_key(&edge.module))
                .and_modify(|old| *old = (*old).min(depth))
                .or_insert(depth);
            return;
        };
        let Some(ty) = edge.unresolved_type() else {
            let key = binding_key(&edge.module, name);
            bind(&mut self.types, key, !edge.conditional, depth);
            return;
        };
        if !edge.type_only {
            bind(&mut self.types, ty.path.clone(), false, depth);
            bind(&mut self.values, ty.path.clone(), false, depth);
        }
        self.declared_types.push(ty);
    }

    fn bind_other_value(
        &mut self,
        module: &[String],
        ident: &syn::Ident,
        depth: usize,
        attrs: &[syn::Attribute],
        scope: Scope,
    ) {
        if cfg_disabled(attrs) {
            return;
        }
        bind(
            &mut self.values,
            binding_key(module, &ident.to_string()),
            scope != Scope::Conditional && !has_cfg(attrs),
            depth,
        );
        // A feature can introduce a competing value even though we cannot
        // generate a wrapper that depends on that feature being enabled.
        self.other_values
            .push((child_path(module, ident.to_string()), depth));
    }

    fn bind_type(
        &mut self,
        module: &[String],
        ident: &syn::Ident,
        restricted_to: Option<usize>,
        definite: bool,
        kind: TypeKind,
    ) {
        let path = child_path(module, ident.to_string());
        bind(
            &mut self.types,
            path_key(&path),
            definite,
            restricted_to.unwrap_or(0),
        );
        self.declared_types.push(DeclaredType {
            path,
            kind,
            definite,
            restricted_to,
        });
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
        // Enum variants share the enum's visibility in this module.
        let depth = |vis: &syn::Visibility| visibility_depth(vis, module.len());
        let restriction = |vis: &syn::Visibility| (!is_public(vis)).then(|| depth(vis));
        // A function and a re-exported macro may have the same name. Only
        // waive shadow checks when the entire source module is accounted for.
        if scope != Scope::Conditional
            && !module.is_empty()
            && let Some(names) = items
                .iter()
                .map(|item| {
                    let ident = match item {
                        syn::Item::Fn(f) if f.attrs.is_empty() => &f.sig.ident,
                        syn::Item::Const(c) if c.attrs.is_empty() => &c.ident,
                        syn::Item::Static(s) if s.attrs.is_empty() => &s.ident,
                        _ => {
                            let (name, _, attrs, kind) = item_type(item)?;
                            (kind != TypeKind::Module && attrs.is_empty()).then_some(name)?
                        }
                    };
                    Some(ident.unraw().to_string())
                })
                .collect::<Option<BTreeSet<_>>>()
        {
            self.macros.plain_items.insert(path_key(module), names);
        }
        for item in items {
            // Visit declarations in source order, including out-of-line modules.
            let conditional_path = matches!(item, syn::Item::Mod(m) if m.attrs.iter().any(|a| cfg_attr_has(&a.meta, "path")));
            if !matches!(item, syn::Item::Mod(_)) || conditional_path {
                LinkerSymbols {
                    report: &mut self.report,
                    macros: &mut self.macros,
                    expanded: None,
                    module: module.to_vec(),
                    disabled: false,
                }
                .visit_item(item);
            }
            // A source module's visibility also depends on the file it loads.
            if let Some((ident, vis, attrs, kind)) = item_type(item)
                && kind != TypeKind::Module
            {
                if cfg_disabled(attrs) {
                    continue;
                }
                self.bind_type(module, ident, restriction(vis), definite(attrs), kind);
            }
            match item {
                syn::Item::Use(u) if !cfg_disabled(&u.attrs) => {
                    Self::for_each_use(&u.tree, Vec::new(), &mut |path, alias, type_only| {
                        self.collect_use(path, alias, type_only, module, u, !definite(&u.attrs));
                    });
                }
                syn::Item::Macro(m) if m.ident.is_none() && !cfg_disabled(&m.attrs) => {
                    // An invocation, unlike a macro_rules! definition, can add
                    // public names in either namespace to this module's globs.
                    self.unresolved_globs.insert(path_key(module), 0);
                }
                syn::Item::Fn(f) if !cfg_disabled(&f.attrs) => {
                    if !is_public(&f.vis) || !definite(&f.attrs) {
                        self.bind_other_value(module, &f.sig.ident, depth(&f.vis), &f.attrs, scope);
                        continue;
                    }
                    bind(
                        &mut self.values,
                        binding_key(module, &f.sig.ident.to_string()),
                        true,
                        0,
                    );
                    self.fns.push(FoundFn {
                        path: child_path(module, f.sig.ident.to_string()),
                        public_chain: scope == Scope::Public,
                        item: f.clone(),
                    });
                }
                syn::Item::Const(c) => {
                    self.bind_other_value(module, &c.ident, depth(&c.vis), &c.attrs, scope);
                }
                syn::Item::Static(s) => {
                    self.bind_other_value(module, &s.ident, depth(&s.vis), &s.attrs, scope);
                }
                syn::Item::Struct(s) if !matches!(s.fields, syn::Fields::Named(_)) => {
                    // A pub(crate) constructor can make a public glob ambiguous
                    // even though the consumer cannot call the constructor.
                    // A conditional private field may disappear and expose the constructor.
                    let mut constructor_depth = depth(&s.vis);
                    for field in &s.fields {
                        if !cfg_may_disable(&field.attrs) {
                            constructor_depth = constructor_depth.max(depth(&field.vis));
                        }
                    }
                    self.bind_other_value(module, &s.ident, constructor_depth, &s.attrs, scope);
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
                            restriction(&e.vis),
                            definite(&e.attrs) && !has_cfg(&variant.attrs),
                            TypeKind::Other,
                        );
                        if !matches!(variant.fields, syn::Fields::Named(_)) {
                            self.bind_other_value(
                                &variants,
                                &variant.ident,
                                depth(&e.vis),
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
                                depth(&f.vis),
                                &f.attrs,
                                block_scope,
                            ),
                            syn::ForeignItem::Static(s) => self.bind_other_value(
                                module,
                                &s.ident,
                                depth(&s.vis),
                                &s.attrs,
                                block_scope,
                            ),
                            syn::ForeignItem::Type(t) if !cfg_disabled(&t.attrs) => self.bind_type(
                                module,
                                &t.ident,
                                restriction(&t.vis),
                                block_scope != Scope::Conditional && !has_cfg(&t.attrs),
                                TypeKind::Other,
                            ),
                            syn::ForeignItem::Macro(m) if !cfg_disabled(&m.attrs) => {
                                self.unresolved_globs.insert(path_key(module), 0);
                            }
                            _ => {}
                        }
                    }
                }
                syn::Item::Impl(imp) => {
                    for item in &imp.items {
                        if let syn::ImplItem::Fn(m) = item
                            && is_public(&m.vis)
                        {
                            self.report.skipped_impl_methods += 1;
                        }
                    }
                }
                syn::Item::Mod(m) => {
                    if cfg_disabled(&m.attrs) {
                        continue;
                    }
                    if conditional_path {
                        self.bind_type(
                            module,
                            &m.ident,
                            restriction(&m.vis),
                            false,
                            TypeKind::Module,
                        );
                        self.report.skipped_unfriendly += 1;
                        continue;
                    }
                    let name = m.ident.unraw().to_string();
                    let child = child_path(module, m.ident.to_string());
                    let child_scope = scope.nested(is_public(&m.vis), &m.attrs);
                    let child_dir = dir.join(&name);
                    let outer = self.macros.scope.clone();
                    self.macros.scope.conditional |= cfg_may_disable(&m.attrs);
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
                    self.macros.leave_module(outer, &m.attrs);
                    if let Some(effective) = effective {
                        self.bind_type(
                            module,
                            &m.ident,
                            restriction(&m.vis),
                            effective != Scope::Conditional,
                            TypeKind::Module,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    fn for_each_use(
        tree: &syn::UseTree,
        mut prefix: Vec<String>,
        visit: &mut impl FnMut(Vec<String>, Option<String>, bool),
    ) {
        let (alias, type_only) = match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                Self::for_each_use(&p.tree, prefix, visit);
                return;
            }
            syn::UseTree::Group(g) => {
                for t in &g.items {
                    Self::for_each_use(t, prefix.clone(), visit);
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
        visit(prefix, alias, type_only);
    }

    fn collect_use(
        &mut self,
        prefix: Vec<String>,
        alias: Option<String>,
        type_only: bool,
        module: &[String],
        item: &syn::ItemUse,
        conditional: bool,
    ) {
        let restricted_to =
            (!is_public(&item.vis)).then(|| visibility_depth(&item.vis, module.len()));
        if type_only && let Some(name) = &alias {
            bind(
                &mut self.types,
                binding_key(module, name),
                !conditional,
                restricted_to.unwrap_or(0),
            );
        }
        let import = |source| Reexport {
            source,
            module: module.to_vec(),
            restricted_to,
            conditional,
            macro_conditional: self.macros.scope.conditional || cfg_may_disable(&item.attrs),
            type_only,
            alias,
        };
        // A private glob can supply the module prefix of a public re-export.
        // Keep it for resolution and local claims, not as a callable edge.
        if let Some(source) = self.bare_imports.source(module, item, &prefix) {
            self.uses.push(import(source));
        } else {
            self.bind_unresolved(&import(prefix));
        }
    }

    fn resolve_imports_and_macros(&mut self) {
        // A named module import shadows glob prefixes, but a function of the
        // same name does not. Follow chains of named aliases in either order.
        // Private aliases also shadow glob leaves in their own namespace.
        loop {
            let mut changed = false;
            for edge in &self.uses {
                let Some(alias) = &edge.alias else { continue };
                for (namespace, bindings) in [
                    (Namespace::Type, &mut self.types),
                    (Namespace::Value, &mut self.values),
                ] {
                    if edge.type_only && namespace == Namespace::Value {
                        continue;
                    }
                    if let Some(&binding) = bindings.get(&edge.source)
                        && visible_from(&edge.source, binding.depth, &edge.module)
                    {
                        changed |= bind(
                            bindings,
                            binding_key(&edge.module, alias),
                            binding.definite && !edge.conditional,
                            binding.depth.max(edge.restricted_to.unwrap_or(0)),
                        );
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // Resolve all sources against the same declarations, independent of
        // source order. Unknown imports may bind either or both namespaces.
        let (_, sources) = self.import_sources(&self.uses);
        let glob_targets: BTreeSet<_> = self
            .uses
            .iter()
            .filter(|edge| edge.alias.is_none())
            .map(|edge| path_key(&edge.module))
            .chain(self.unresolved_globs.keys().cloned())
            .collect();
        let mut types = Vec::new();
        let mut values = Vec::new();
        for (index, edge) in self.uses.iter().enumerate() {
            if let Some(alias) = &edge.alias
                && !edge.type_only
                && glob_targets.contains(&path_key(&edge.module))
            {
                let ty = if sources[index].is_empty() && standard_type_import(edge, alias) {
                    Some(true)
                } else {
                    self.imported_binding(index, &sources, Namespace::Type)
                };
                let value = self.imported_binding(index, &sources, Namespace::Value);
                // A macro alone shadows neither a glob function nor a module.
                // An unresolved import is not evidence of a macro-only binding.
                if ty.is_none()
                    && value.is_none()
                    && !sources[index].is_empty()
                    && sources[index]
                        .iter()
                        .all(|(path, &known)| known && self.macros.definite.contains(path))
                {
                    continue;
                }
                // A merely possible value does not rule out a type in other builds.
                if ty.is_some() || value != Some(true) {
                    types.push((
                        binding_key(&edge.module, alias),
                        ty == Some(true) && !edge.conditional,
                        edge.restricted_to.unwrap_or(0),
                    ));
                }
                if value.is_some() || ty != Some(true) {
                    values.push((
                        binding_key(&edge.module, alias),
                        value == Some(true) && !edge.conditional,
                        edge.restricted_to.unwrap_or(0),
                    ));
                }
            }
        }
        for (path, definite, depth) in types {
            bind(&mut self.types, path, definite, depth);
        }
        for (path, definite, depth) in values {
            bind(&mut self.values, path, definite, depth);
        }

        // Recheck prefixes with the named shadows in place, including private
        // imports used by public edges. Count each declaration only once in aliases.
        let (modules, sources) = self.import_sources(&self.uses);
        // Resolve macro paths before dropping imports with unknown parents.
        // Only original sources whose prefixes survive expansion can be callable.
        let mut expanded = ExpandedTypes::default();
        self.macros.modules = modules;
        self.macros.reserve(
            &self.uses,
            &sources,
            &self.types,
            &format!("{}_", self.safe),
            &mut self.report,
            &mut expanded,
        );
        self.resolve_expanded_types(expanded, &sources);
        for (edge, paths) in std::mem::take(&mut self.uses).into_iter().zip(sources) {
            if paths.is_empty() {
                self.bind_unresolved(&edge);
            }
            for (source, definite) in paths {
                self.uses.push(Reexport {
                    source,
                    conditional: edge.conditional || !definite,
                    ..edge.clone()
                });
            }
        }
    }

    // A generated import can name a source type, or a source glob can acquire
    // a generated module prefix. Keep only the additional routes for claims.
    fn resolve_expanded_types(&mut self, expanded: ExpandedTypes, sources: &[ImportPaths]) {
        let new_prefixes = expanded
            .declarations
            .iter()
            .any(|ty| ty.kind != TypeKind::Other);
        self.declared_types.extend(expanded.declarations);
        if expanded.uses.is_empty() && !new_prefixes {
            return;
        }
        let mut uses = self.uses.clone();
        uses.extend(expanded.uses);
        let (_, paths) = self.import_sources(&uses);
        for (index, (edge, paths)) in uses.into_iter().zip(paths).enumerate() {
            let original = sources.get(index);
            if let Some(old) = original {
                // A generated named import can shadow a glob-supplied prefix.
                // Keep the old route for claims, never for the callee's signature.
                if !old.is_empty() && old.keys().ne(paths.keys()) {
                    self.uses[index].conditional = true;
                }
            } else if paths.is_empty() {
                self.declared_types.extend(edge.unresolved_type());
            }
            for source in paths.into_keys() {
                if !original.is_some_and(|old| old.contains_key(&source)) {
                    self.expanded_type_uses.push(Reexport {
                        source,
                        ..edge.clone()
                    });
                }
            }
        }
    }

    // Only real module paths can supply children. Resolve indirect globs
    // against those paths, not arbitrary permutations of other globs.
    fn import_sources(&self, uses: &[Reexport]) -> (ModuleIndex, Vec<ImportPaths>) {
        let mut modules = ModuleIndex::default();
        for ty in &self.declared_types {
            if ty.kind != TypeKind::Other
                && let Some((name, parent)) = ty.path.split_last()
            {
                modules.insert(
                    parent,
                    name,
                    path_key(&ty.path),
                    ty.definite,
                    ty.restricted_to.unwrap_or(0),
                );
            }
        }
        let sources = Self::resolve_sources(&mut modules, uses, &self.types);
        (modules, sources)
    }

    fn resolve_sources(
        modules: &mut ModuleIndex,
        uses: &[Reexport],
        types: &Bindings,
    ) -> Vec<ImportPaths> {
        loop {
            let mut changed = false;
            for edge in uses {
                let depth = edge.restricted_to.unwrap_or(0);
                for (source, known) in modules.resolve(&edge.source, &edge.module) {
                    let definite = known && !edge.conditional;
                    if let Some(alias) = &edge.alias {
                        changed |= modules.insert(&edge.module, alias, source, definite, depth);
                    } else if let Some(children) = modules.children.get(&source).cloned() {
                        for (name, paths) in children {
                            let bound = types
                                .get(&binding_key(&edge.module, &name))
                                .map(|b| b.definite);
                            if bound == Some(true) {
                                continue;
                            }
                            for (path, binding) in paths {
                                if !visible_from(&source, binding.depth, &edge.module) {
                                    continue;
                                }
                                changed |= modules.insert(
                                    &edge.module,
                                    &name,
                                    path,
                                    definite && binding.definite && bound.is_none(),
                                    depth.max(binding.depth),
                                );
                            }
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
        uses.iter()
            .map(|edge| {
                if let (Some(_), Some((leaf, parent))) = (&edge.alias, edge.source.split_last()) {
                    modules
                        .resolve(parent, &edge.module)
                        .into_iter()
                        .map(|(path, known)| (child_path(&path, leaf), known))
                        .collect()
                } else {
                    modules.resolve(&edge.source, &edge.module)
                }
            })
            .collect()
    }

    // Follow a single leaf backwards through already resolved module prefixes.
    // An unconditional route supersedes any conditional route encountered earlier.
    fn imported_binding(
        &self,
        index: usize,
        sources: &[ImportPaths],
        namespace: Namespace,
    ) -> Option<bool> {
        let importer = &self.uses[index].module;
        let bindings = match namespace {
            Namespace::Type => &self.types,
            Namespace::Value => &self.values,
        };
        let mut result = None;
        let mut todo: Vec<_> = sources[index].clone().into_iter().collect();
        let mut seen = BTreeMap::new();
        while let Some((path, definite)) = todo.pop() {
            if seen.get(&path).is_some_and(|&old| old || !definite) {
                continue;
            }
            seen.insert(path.clone(), definite);
            let Some((leaf, module)) = path.split_last() else {
                continue;
            };
            // A named struct import only brings in its constructor if
            // the importing module can see all of its fields.
            let binding = bindings.get(&path);
            if let Some(binding) = binding
                && visible_from(&path, binding.depth, importer)
            {
                if definite && binding.definite {
                    return Some(true);
                }
                result = Some(false);
            }
            // A private item still shadows a glob locally, even when the
            // downstream importer can only see the other namespace.
            let bound = binding.map(|b| b.definite);
            // A named import of a known type can also bring a macro-generated
            // value into competition with a glob, and vice versa.
            if bound != Some(true)
                && self
                    .unresolved_globs
                    .get(module)
                    .is_some_and(|&depth| visible_from(module, depth, importer))
            {
                result = Some(false);
            }
            for (edge, paths) in self.uses.iter().zip(sources) {
                if (edge.type_only && namespace == Namespace::Value)
                    || !same_path(module, &edge.module)
                    || !visible_from(module, edge.restricted_to.unwrap_or(0), importer)
                {
                    continue;
                }
                // A forwarded external import may share a known macro's name.
                if paths.is_empty()
                    && bound != Some(true)
                    && edge.alias.as_deref().is_none_or(|a| plain_ident(a) == leaf)
                {
                    result = Some(false);
                }
                for (source, &known) in paths {
                    let (next, known) = match &edge.alias {
                        Some(alias) if plain_ident(alias) == leaf => (source.clone(), known),
                        Some(_) => continue,
                        None if bound == Some(true) => continue,
                        None => (child_path(source, leaf), known && bound.is_none()),
                    };
                    todo.push((next, definite && known && !edge.conditional));
                }
            }
        }
        result
    }

    fn type_claims(&self) -> (Claims, BTreeMap<Vec<String>, BTreeSet<String>>) {
        let mut claims = Claims::new();
        let mut shadows = BTreeMap::new();
        for ty in &self.declared_types {
            let depth = ty.restricted_to.unwrap_or(0);
            for alias in self.aliases(&ty.path, Namespace::Type, Routes::Claims, depth) {
                let key = path_key(&alias);
                // `mod u32 {}` does not replace the primitive in a type
                // position, but `mod core {}` can replace a qualified prefix.
                if let Some((name, module)) = key.split_last()
                    && (ty.kind != TypeKind::Module
                        || matches!(name.as_str(), "core" | "std" | "libc"))
                {
                    shadows
                        .entry(module.to_vec())
                        .or_insert_with(BTreeSet::new)
                        .insert(name.clone());
                }
                *claims.entry(key).or_default() += 1;
            }
        }
        (claims, shadows)
    }

    // Resolve each public module once, from the crate root outwards. This
    // keeps recursive re-exports finite and prefers the shortest usable path.
    fn public_modules(&self, routes: Routes<'_>) -> BTreeMap<Vec<String>, Vec<String>> {
        let mut children = BTreeMap::new();
        for ty in &self.declared_types {
            if ty.kind == TypeKind::Module && ty.definite && ty.restricted_to.is_none() {
                for alias in self.aliases(&ty.path, Namespace::Type, routes, 0) {
                    let parent = alias[..alias.len() - 1].to_vec();
                    children
                        .entry(parent)
                        .or_insert_with(Vec::new)
                        .push((alias, &ty.path));
                }
            }
        }
        let mut paths = BTreeMap::from([(Vec::new(), Vec::new())]);
        let mut queue = std::collections::VecDeque::from([Vec::new()]);
        while let Some(parent) = queue.pop_front() {
            for (alias, source) in children.remove(&parent).into_iter().flatten() {
                if paths.contains_key(source) {
                    continue;
                }
                let path = child_path(&paths[&parent], &alias[alias.len() - 1]);
                paths.insert(source.clone(), path);
                queue.push_back(source.clone());
            }
        }
        paths
    }

    fn public_path(
        &self,
        path: &[String],
        modules: &BTreeMap<Vec<String>, Vec<String>>,
        routes: Routes<'_>,
    ) -> Option<Vec<String>> {
        self.aliases(path, Namespace::Value, routes, 0)
            .into_iter()
            .filter_map(|alias| {
                let (leaf, module) = alias.split_last()?;
                Some(child_path(modules.get(module)?, leaf))
            })
            .min_by_key(Vec::len)
    }

    fn binding(&self, module: &[String], leaf: &str, namespace: Namespace) -> Option<bool> {
        let bindings = match namespace {
            Namespace::Type => &self.types,
            Namespace::Value => &self.values,
        };
        bindings.get(&binding_key(module, leaf)).map(|b| b.definite)
    }

    // A forwarded external glob can compete unless an explicit binding of
    // this name in this namespace stops it at an intermediate module.
    fn unresolved_glob(&self, module: &[String], leaf: &str, namespace: Namespace) -> bool {
        if self.unresolved_globs.is_empty() {
            return false;
        }
        let mut todo = vec![path_key(module)];
        let mut seen = BTreeSet::new();
        while let Some(parent) = todo.pop() {
            if !seen.insert(parent.clone()) || self.binding(&parent, leaf, namespace) == Some(true)
            {
                continue;
            }
            if self
                .unresolved_globs
                .get(&parent)
                .is_some_and(|&depth| visible_from(&parent, depth, module))
            {
                return true;
            }
            for edge in &self.uses {
                if edge.alias.is_none()
                    && same_path(&edge.module, &parent)
                    && visible_from(&parent, edge.restricted_to.unwrap_or(0), module)
                {
                    todo.push(edge.source.clone());
                }
            }
        }
        false
    }

    /// Local and re-exported bindings of one declaration, before prefix resolution.
    fn aliases(
        &self,
        path: &[String],
        namespace: Namespace,
        routes: Routes<'_>,
        depth: usize,
    ) -> Vec<Vec<String>> {
        let include_conditional = matches!(routes, Routes::Claims);
        let expanded = if include_conditional && namespace == Namespace::Type {
            self.expanded_type_uses.as_slice()
        } else {
            &[]
        };
        let mut aliases = Vec::new();
        let mut todo = vec![(path.to_vec(), depth)];
        let mut seen = BTreeMap::new();
        while let Some((path, depth)) = todo.pop() {
            let key = path_key(&path);
            // An ambiguous intermediate glob cannot supply a later re-export,
            // even if the restricted competitor isn't visible that far out.
            if let Routes::Callable(claims) | Routes::IgnoringUnresolved(claims) = routes
                && claims.get(&key) != Some(&1)
            {
                continue;
            }
            if seen.get(&key).is_some_and(|&old| old <= depth) {
                continue;
            }
            if seen.insert(key, depth).is_none() {
                aliases.push(path.clone());
            }
            let Some((leaf, module)) = path.split_last() else {
                continue;
            };
            for edge in self.uses.iter().chain(expanded) {
                if ((edge.conditional || edge.restricted_to.is_some()) && !include_conditional)
                    || (edge.type_only && namespace == Namespace::Value)
                    || !visible_from(&path, depth, &edge.module)
                {
                    continue;
                }
                let name = match &edge.alias {
                    Some(alias) if same_path(&edge.source, &path) => alias,
                    None if same_path(&edge.source, module) => {
                        let binding = self.binding(&edge.module, leaf, namespace);
                        if binding.is_some_and(|definite| definite || !include_conditional)
                            || (matches!(routes, Routes::Callable(_))
                                && self.unresolved_glob(&edge.module, leaf, namespace))
                        {
                            continue;
                        }
                        leaf
                    }
                    _ => continue,
                };
                todo.push((
                    child_path(&edge.module, name),
                    depth.max(edge.restricted_to.unwrap_or(0)),
                ));
            }
        }
        aliases
    }
}

fn standard_type_import(edge: &Reexport, name: &str) -> bool {
    let source = edge
        .source
        .strip_prefix(path_key(&edge.module).as_slice())
        .unwrap_or(&edge.source);
    let Some((original, prefix)) = source.split_last() else {
        return false;
    };
    if plain_ident(original) != plain_ident(name) {
        return false;
    }
    match prefix {
        [root, part] if matches!(root.as_str(), "std" | "core") => match part.as_str() {
            "primitive" => true,
            "ptr" => name == "NonNull",
            "num" => name.starts_with("NonZero"),
            "option" => name == "Option",
            "ffi" => name.starts_with("c_"),
            _ => false,
        },
        [root, os, raw] => root == "std" && os == "os" && raw == "raw",
        [root] => root == "libc" && matches!(name, "c_char" | "c_void"),
        [] => matches!(name, "core" | "std" | "libc"),
        _ => false,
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

fn cfg_may_disable(attrs: &[syn::Attribute]) -> bool {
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
                args.first().and_then(cfg_constant) != Some(false)
                    && args
                        .iter()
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
    linker_names(attrs, ident, false).ok()?.into_iter().next()
}

// Reserve all possible names, but only advertise a direct C export if the
// attribute that supplies its linker name is definitely enabled.
fn linker_names(
    attrs: &[syn::Attribute],
    ident: &str,
    include_conditional: bool,
) -> Result<Vec<String>, String> {
    fn collect(
        meta: &syn::Meta,
        ident: &str,
        include_conditional: bool,
        names: &mut Vec<String>,
    ) -> Result<(), String> {
        if meta.path().is_ident("no_mangle") {
            names.push(ident.to_owned());
        } else if meta.path().is_ident("export_name") {
            if let syn::Meta::NameValue(value) = meta
                && let syn::Expr::Macro(expr) = &value.value
            {
                return Err(tokens(&expr.mac.path));
            }
            names.extend(path_attr_value(meta));
        } else if let syn::Meta::List(list) = meta {
            if list.path.is_ident("unsafe")
                && let Ok(inner) = list.parse_args::<syn::Meta>()
            {
                collect(&inner, ident, include_conditional, names)?;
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
                    collect(attr, ident, include_conditional, names)?;
                }
            }
        }
        Ok(())
    }
    let mut names = Vec::new();
    for attr in attrs {
        collect(&attr.meta, ident, include_conditional, &mut names)?;
    }
    Ok(names)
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

// Check the type paths accepted by the token mapper, including nested
// pointer, borrow and generic arguments, in the original declaration's scope.
fn type_shadowed(ty: &syn::Type, shadows: &BTreeSet<String>) -> bool {
    match ty {
        syn::Type::Ptr(t) => type_shadowed(&t.elem, shadows),
        syn::Type::Reference(t) => type_shadowed(&t.elem, shadows),
        syn::Type::Slice(t) => type_shadowed(&t.elem, shadows),
        syn::Type::Path(t) => {
            let segments = &t.path.segments;
            if segments
                .first()
                .is_some_and(|head| shadows.contains(&head.ident.unraw().to_string()))
            {
                return true;
            }
            segments.iter().any(|segment| {
                let syn::PathArguments::AngleBracketed(args) = &segment.arguments else {
                    return false;
                };
                args.args.iter().any(|arg| {
                    matches!(arg, syn::GenericArgument::Type(inner) if type_shadowed(inner, shadows))
                })
            })
        }
        _ => false,
    }
}

fn classify_item_fn(
    f: &syn::ItemFn,
    shadows: Option<&BTreeSet<String>>,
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

    let shadowed = |ty: &syn::Type| shadows.is_some_and(|names| type_shadowed(ty, names));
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
        if shadowed(&pt.ty) || push_param(&mut params, &pname, &tokens(&pt.ty)).is_none() {
            report.skipped_unfriendly += 1;
            return None;
        }
    }
    let Some((ret, ret_adapt)) = (match &sig.output {
        syn::ReturnType::Default => Some((FfiType::Void, TypeAdapt::Identity)),
        syn::ReturnType::Type(_, t) if matches!(t.as_ref(), syn::Type::Tuple(tuple) if tuple.elems.is_empty()) => {
            Some((FfiType::Void, TypeAdapt::Identity))
        }
        syn::ReturnType::Type(_, t) if shadowed(t) => None,
        syn::ReturnType::Type(_, t) => parse_ffi_type_adapted(&tokens(t)),
    }) else {
        report.skipped_unfriendly += 1;
        return None;
    };
    let is_unsafe = sig.unsafety.is_some();

    // Upstream already exports an unmangled C symbol: the façade links it through.
    if let Some(symbol) = symbol {
        // No wrapper translates a tagged pointer or splits a Rust slice here.
        // The linkage scan still reserves the name even if we omit its declaration.
        if ret_adapt == TypeAdapt::OptionPtr
            || params.iter().any(|p| {
                matches!(
                    p.adapt,
                    TypeAdapt::OptionPtr | TypeAdapt::StrSlice | TypeAdapt::ByteSlice
                )
            })
        {
            report.skipped_unfriendly += 1;
            return None;
        }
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
    fn scanner_rejects_adapted_pointees_in_parameters_and_returns() {
        let source = r#"
pub mod api {
    use core::{num::NonZeroU32, ptr::NonNull};
    pub fn take(_: *const core::num::NonZeroU32) {}
    pub fn nested(_: *mut *const NonZeroU32) {}
    pub fn tagged(_: Option<*mut NonZeroU32>) {}
    pub fn indirect(_: NonNull<Option<*const u8>>) {}
    pub fn twice(_: NonNull<NonNull<u8>>) {}
    pub fn raw() -> *mut NonZeroU32 { core::ptr::null_mut() }
    pub fn optional() -> Option<NonNull<NonZeroU32>> { None }
    pub fn double() -> Option<Option<*const u8>> { None }
    pub fn plain(x: *const u32) -> *const u32 { x }
    pub fn valid(x: NonNull<*mut u8>) -> Option<NonNull<*mut u8>> { Some(x) }
}
"#;
        let report = scan_lib("probe", &[("src/lib.rs", source)]);
        assert_eq!(
            callees(&report),
            [
                ("probe_api_plain".into(), "probe::api::plain".into()),
                ("probe_api_valid".into(), "probe::api::valid".into()),
            ]
        );
        assert_eq!(report.skipped_unfriendly, 8);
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
    fn scanner_reserves_only_reachable_macro_linker_names_across_files() {
        let report = scan_lib(
            "probe",
            &[
                (
                    "src/lib.rs",
                    r#"
mod macros;
use crate::data as store;
macro_rules! forward { ($name:ident) => { store!($name); }; }
forward!(r#probe_api_f);
#[cfg(any())] store!(probe_api_keep);
macro_rules! ordinary { ($name:ident) => { const $name: u8 = 0; }; }
ordinary!(probe_api_keep);
pub mod api {
    pub fn f() -> u8 { crate::extra!("probe_api_f_2"); crate::probe_api_f }
    pub fn keep() {}
}
"#,
                ),
                (
                    "src/macros.rs",
                    r#"
#[macro_export]
macro_rules! data { ($name:ident) => {
    #[doc = "probe_api_keep"] #[unsafe(no_mangle)] pub static $name: u8 = 7;
}; }
#[macro_export]
macro_rules! extra { ($name:literal) => { #[unsafe(export_name = $name)] fn probe_api_keep() {} }; }
macro_rules! unused { () => { #[no_mangle] fn probe_api_keep() {} }; }
#[cfg_attr(any(), unsafe(export_name = concat!("probe_", "api_keep")))]
#[no_mangle] pub extern "C" fn native() {}
"#,
                ),
            ],
        );
        assert_eq!(
            callees(&report),
            [
                ("native".into(), "probe::macros::native".into()),
                ("probe_api_f_3".into(), "probe::api::f".into()),
                ("probe_api_keep".into(), "probe::api::keep".into()),
            ]
        );
    }

    #[test]
    fn scanner_accepts_unused_and_called_generated_helpers_without_linkage() {
        let define = r#"
macro_rules! define { () => {
    macro_rules! helper { () => { 1u8 }; }
}; }
define!();
"#;
        for body in ["7", "helper!()", "dbg!(helper!())"] {
            let source = format!("{define}\npub fn keep() -> u8 {{ {body} }}");
            let report = scan_lib("probe", &[("src/lib.rs", &source)]);
            assert!(report.unresolved_linker_macro.is_none(), "{body}");
            assert_eq!(
                callees(&report),
                [("probe_keep".into(), "probe::keep".into())],
                "{body}"
            );
        }
    }

    fn scan_generated_helper(body: &str, usage: &str) -> ScanReport {
        let source = format!(
            r#"
macro_rules! define {{ () => {{
    macro_rules! helper {{ () => {{ {body} }}; }}
}}; }}
define!();
{usage}
pub fn keep() {{}}
"#
        );
        scan_lib("probe", &[("src/lib.rs", &source)])
    }

    #[test]
    fn scanner_accepts_standard_expression_macros_in_generated_helpers() {
        for (body, usage) in [
            ("stringify!(keep)", "fn run() { let _ = helper!(); }"),
            ("assert!(true)", "fn run() { helper!(); }"),
            ("assert!(true)", "use std::assert; fn run() { helper!(); }"),
            (
                "assert!(true)",
                "mod values { pub fn assert(_: bool) {} } use values::assert; fn run() { helper!(); }",
            ),
            (
                "assert!(true)",
                "mod values { pub fn assert(_: bool) {} } use values::*; fn run() { helper!(); }",
            ),
            (
                "assert!(true)",
                "mod values { pub fn check() {} } mod nested { use super::values::check as assert; fn run() { helper!(); } }",
            ),
            (
                "assert!(true)",
                "mod values { pub fn assert(_: bool) {} } fn run() { use crate::values::*; helper!(); }",
            ),
            (
                "assert!(true)",
                "#[macro_use(check)] extern crate foreign; fn run() { helper!(); }",
            ),
            (
                "assert!(true)",
                "#[cfg(any())] #[macro_use] extern crate foreign; fn run() { helper!(); }",
            ),
            (
                "assert!(true)",
                "#[cfg_attr(any(), macro_use)] extern crate foreign; fn run() { helper!(); }",
            ),
            (
                "assert!(true)",
                "#[macro_use] extern crate foreign; use ::core::assert; fn run() { helper!(); }",
            ),
            (
                "::core::assert!(true)",
                "#[macro_use] extern crate foreign; fn run() { helper!(); }",
            ),
            (
                "assert!(true)",
                "use foreign::*; use ::core::assert; fn run() { helper!(); }",
            ),
            (
                "assert!(true)",
                "use foreign as core; use ::core::assert; fn run() { helper!(); }",
            ),
            (
                "assert!(true)",
                "use core::assert; fn run() { use foreign as core; helper!(); }",
            ),
            (
                "assert!(true)",
                "use foreign::*; fn run() { use std::assert; helper!(); }",
            ),
            (
                "assert!(true)",
                "#[cfg(any())] use foreign::assert; fn run() { helper!(); }",
            ),
            (
                "assert!(true)",
                "mod other { use foreign::*; } fn run() { helper!(); }",
            ),
            (
                "::core::assert!(true)",
                "use foreign::*; fn run() { helper!(); }",
            ),
            (
                r#"println!("{}", stringify!(keep))"#,
                "fn run() { helper!(); dbg!(helper!()); }",
            ),
            (
                "#[cfg(any())] #[no_mangle] fn probe_keep() {} const _: &str = ::core::stringify!(keep);",
                "helper!();",
            ),
            (
                "::std::println!()",
                "macro_rules! println { () => { #[no_mangle] fn probe_keep() {} }; } fn run() { helper!(); }",
            ),
        ] {
            let report = scan_generated_helper(body, usage);
            assert!(report.unresolved_linker_macro.is_none(), "{body}");
            assert_eq!(
                callees(&report),
                [("probe_keep".into(), "probe::keep".into())],
                "{body}"
            );
        }
    }

    #[test]
    fn scanner_rejects_imported_expression_macros_in_generated_helpers() {
        for usage in [
            "use foreign::assert; fn run() { helper!(); }",
            "#[macro_use] extern crate foreign; mod api { fn run() { helper!(); } }",
            "fn run() { helper!(); } #[macro_use(check, r#assert)] extern crate foreign;",
            "#[cfg_attr(feature = \"extra\", cfg_attr(all(), macro_use(assert)))] extern crate foreign; fn run() { helper!(); }",
            "mod values { pub fn assert(_: bool) {} pub(crate) use foreign::check as assert; } use values::assert; fn run() { helper!(); }",
            "mod values { pub fn assert(_: bool) {} } use values::assert; use foreign::*; fn run() { helper!(); }",
            "mod values { pub fn assert(_: bool) {} } fn run() { use foreign as values; use values::assert; helper!(); }",
            "#[cfg(feature = \"extra\")] mod values { pub fn assert(_: bool) {} } use values::*; fn run() { helper!(); }",
            "use foreign as core; use core::assert; fn run() { helper!(); }",
            "use foreign::{self as core}; use core::assert; fn run() { helper!(); }",
            "use foreign as core; fn run() { use core::assert; helper!(); }",
            "fn run() { use foreign::{self as core}; use core::assert; helper!(); }",
            "fn run() { helper!(); } use ::foreign::{check as assert};",
            "mod nested { use foreign::*; fn run() { helper!(); } }",
            "mod bridge { pub(crate) use foreign::check as assert; } use crate::bridge::*; fn run() { helper!(); }",
            "#[cfg(feature = \"extra\")] use foreign::assert; fn run() { helper!(); }",
            "fn run() { helper!(); use foreign::*; }",
            "use std::assert; fn run() { use foreign::*; helper!(); }",
            "fn run() { use std::assert; { use foreign::*; helper!(); } }",
        ] {
            let report = scan_generated_helper("assert!(true)", usage);
            assert_eq!(
                report.unresolved_linker_macro.as_deref(),
                Some("define"),
                "{usage}"
            );
            assert!(report.exports.is_empty(), "{usage}");
        }
    }

    #[test]
    fn scanner_rejects_shadowed_expression_macros_in_generated_helpers() {
        let shadow = "macro_rules! assert { (true) => {{ #[no_mangle] fn probe_keep() {} }}; }";
        let caller = format!("{shadow} fn run() {{ helper!(); }}");
        let local = format!("{{ {shadow} assert!(true); }}");
        let generated = format!(
            "macro_rules! bind {{ () => {{ {shadow} }} }} bind!(); fn run() {{ dbg!(helper!()); }}"
        );
        for (body, usage) in [
            ("assert!(true)", caller.as_str()),
            (local.as_str(), "fn run() { helper!(); }"),
            ("assert!(true)", generated.as_str()),
            (
                "{ use crate::user::emit as assert; assert!(true); }",
                r#"
mod user {
    macro_rules! emit { (true) => {{ #[no_mangle] fn probe_keep() {} }}; }
    pub(crate) use emit;
}
fn run() { helper!(); }
"#,
            ),
        ] {
            let report = scan_generated_helper(body, usage);
            assert_eq!(
                report.unresolved_linker_macro.as_deref(),
                Some("define"),
                "{usage}"
            );
            assert!(report.exports.is_empty(), "{usage}");
        }
    }

    #[test]
    fn scanner_rejects_unknown_calls_and_linkage_in_generated_helpers() {
        for body in [
            "unknown!();",
            r#"include!("items.rs");"#,
            "fn run() { other::println!(); }",
            "fn run() { assert!(unknown!()); }",
            "fn run() { assert!({ use other::check as matches; matches!(true, true) }); }",
            "fn run() { assert!({ #[no_mangle] fn probe_keep() {} true }); }",
            "#[unsafe(export_name = stringify!(probe_keep))] fn hidden() {}",
        ] {
            let report = scan_generated_helper(body, "helper!();");
            assert_eq!(
                report.unresolved_linker_macro.as_deref(),
                Some("define"),
                "{body}"
            );
            assert!(report.exports.is_empty(), "{body}");
        }
    }

    #[test]
    fn scanner_checks_generated_linkage_only_at_reachable_calls() {
        let define = r#"
macro_rules! define { () => {
    macro_rules! emit {
        () => { #[no_mangle] static probe_keep: u8 = 7; };
        (skip) => {};
        (off) => { #[cfg(any())] #[no_mangle] static probe_keep: u8 = 7; };
    }
}; }
define!();
"#;
        for usage in [
            "",
            "emit!(skip);",
            "emit!(off);",
            "#[cfg(any())] emit!();",
            "macro_rules! emit { () => {} } emit!();",
        ] {
            let source = format!("{define}\n{usage}\npub fn keep() {{}}");
            let report = scan_lib("probe", &[("src/lib.rs", &source)]);
            assert!(report.unresolved_linker_macro.is_none(), "{usage}");
            assert_eq!(
                callees(&report),
                [("probe_keep".into(), "probe::keep".into())],
                "{usage}"
            );
        }
        for usage in [
            "pub(crate) use emit as alias; alias!();",
            "macro_rules! bind { () => { pub(crate) use emit as alias; }; } bind!(); alias!();",
            "macro_rules! forward { () => { emit!(); }; } forward!();",
            "macro_rules! apply { ($m:ident) => { $m!(); }; } apply!(emit);",
            "#[cfg(feature = \"extra\")] macro_rules! emit { () => {} } emit!();",
        ] {
            let source = format!("{define}\n{usage}\npub fn keep() {{}}");
            let report = scan_lib("probe", &[("src/lib.rs", &source)]);
            assert_eq!(
                report.unresolved_linker_macro.as_deref(),
                Some("define"),
                "{usage}"
            );
            assert!(report.exports.is_empty(), "{usage}");
        }
    }

    #[test]
    fn scanner_checks_qualified_exports_in_generated_modules() {
        let define = r#"
macro_rules! define { () => {
    mod inner {
        macro_rules! emit { () => { #[no_mangle] pub static probe_api_f: u8 = 7; }; }
        pub(crate) use emit;
    }
    use self::inner as source;
    use self::inner::{self as grouped, emit as invoke};
}; }
define!();
"#;
        let api = r#"
pub mod api {
    pub fn f() -> u8 { unsafe { std::ptr::read_volatile(&crate::probe_api_f) } }
}
"#;
        for usage in [
            "inner::emit!();",
            "self::inner::emit!();",
            "crate::inner::emit!();",
            "use inner as imported; imported::emit!();",
            "use inner::emit as run; run!();",
            "source::emit!();",
            "grouped::emit!();",
            "invoke!();",
            "use source::emit as run; run!();",
        ] {
            let source = format!("{define}\n{usage}\n{api}");
            let report = scan_lib("probe", &[("src/lib.rs", &source)]);
            assert_eq!(
                report.unresolved_linker_macro.as_deref(),
                Some("define"),
                "{usage}"
            );
            assert!(report.exports.is_empty(), "{usage}");
        }
    }

    #[test]
    fn scanner_limits_generated_imports_to_macro_lookup() {
        let define = r#"
mod hidden { pub fn leak() {} }
mod inner {
    macro_rules! emit { () => { #[no_mangle] pub static probe_f: u8 = 7; }; }
    pub(crate) use emit;
}
mod other {
    macro_rules! emit { () => {}; }
    pub(crate) use emit;
}
use other::emit as quiet;
macro_rules! define { () => {
    use self::inner::{self as source, emit as run};
    #[cfg(any())] use self::inner::emit as quiet;
    pub use self::hidden::leak;
}; }
define!();
pub fn f() {}
"#;
        for usage in ["source::emit!();", "run!();"] {
            let source = format!("{define}\n{usage}");
            let report = scan_lib("probe", &[("src/lib.rs", &source)]);
            assert!(report.unresolved_linker_macro.is_some(), "{usage}");
            assert!(report.exports.is_empty(), "{usage}");
        }
        for (usage, symbol) in [
            ("", "probe_f"),
            ("quiet!();", "probe_f"),
            ("inner::emit!();", "probe_f_2"),
        ] {
            let source = format!("{define}\n{usage}");
            let report = scan_lib("probe", &[("src/lib.rs", &source)]);
            assert!(report.unresolved_linker_macro.is_none(), "{usage}");
            assert_eq!(
                callees(&report),
                [(symbol.into(), "probe::f".into())],
                "{usage}"
            );
        }
    }

    fn scan_macro_imports(imports: &str) -> ScanReport {
        let modules = r#"
mod safe {
    macro_rules! emit { () => {}; }
    pub(crate) use emit;
}
mod rival {
    macro_rules! emit { () => { #[no_mangle] pub static probe_version: u8 = 7; }; }
    pub(crate) use emit;
}
"#;
        let source =
            format!("{modules}\n{imports}\nemit!();\npub fn keep() {{}} pub fn version() {{}}");
        scan_lib("probe", &[("src/lib.rs", &source)])
    }

    #[test]
    fn scanner_prefers_named_macro_imports_to_globs_in_either_order() {
        for (named, glob, symbol) in [
            ("safe::emit", "rival::*", "probe_version"),
            ("rival::emit", "safe::*", "probe_version_2"),
        ] {
            for (plain, generated) in [(named, glob), (glob, named)] {
                let plain = format!("use crate::{plain};");
                let define = format!(
                    "macro_rules! define {{ () => {{ use crate::{generated}; }}; }} define!();"
                );
                for imports in [
                    format!("{plain}\n{define}"),
                    format!("{define}\n{plain}"),
                    format!("#[cfg(all())] {plain}\n{define}"),
                ] {
                    let report = scan_macro_imports(&imports);
                    assert!(report.unresolved_linker_macro.is_none(), "{imports}");
                    assert_eq!(
                        callees(&report),
                        [
                            ("probe_keep".into(), "probe::keep".into()),
                            (symbol.into(), "probe::version".into()),
                        ],
                        "{imports}"
                    );
                }
            }
        }
    }

    #[test]
    fn scanner_keeps_glob_macros_beside_conditional_and_nonmacro_imports() {
        let glob = "macro_rules! define { () => { use crate::rival::*; }; } define!();";
        for named in [
            r#"#[cfg(feature = "extra")] use crate::safe::emit;"#,
            r#"#[cfg(feature = "extra")] mod optional { #[macro_export] macro_rules! emit { () => {}; } }"#,
            "mod values { pub fn emit() {} } use crate::values::emit;",
            "mod types { pub type Data = u8; } use crate::types::Data as emit;",
        ] {
            let report = scan_macro_imports(&format!("{named}\n{glob}"));
            assert_eq!(
                report.unresolved_linker_macro.as_deref(),
                Some("emit"),
                "{named}"
            );
            assert!(report.exports.is_empty(), "{named}");
            let report = scan_macro_imports(&format!("{named}\nuse crate::rival::*;"));
            assert!(report.upstream_symbols.contains("probe_version"), "{named}");
        }
        let report = scan_macro_imports(
            r#"
use crate::rival::*;
macro_rules! define { () => { use crate::safe::emit; }; }
#[cfg(feature = "extra")] define!();
"#,
        );
        assert!(report.upstream_symbols.contains("probe_version"));
    }

    #[test]
    fn scanner_distinguishes_generated_exports_from_same_named_macros() {
        let define = r#"
macro_rules! line { () => { 1u32 }; }
macro_rules! define { () => {
    mod std {
        macro_rules! line { () => {{ #[no_mangle] static probe_api_f: u32 = 7; probe_api_f }}; }
        pub(crate) use line;
    }
    use self::std as source;
}; }
pub mod api {
    define!();
    mod other {
        macro_rules! line { () => { 2u32 }; }
        pub(crate) use line;
    }
"#;
        for (body, collision) in [
            ("self::std::line!()", true),
            ("::std::dbg!(self::std::line!())", true),
            ("::std::dbg!(source::line!())", true),
            ("line!()", false),
            ("other::line!()", false),
            ("::std::dbg!(other::line!())", false),
            ("::std::line!()", false),
            ("::std::dbg!(::std::line!())", false),
        ] {
            let source = format!("{define}\npub fn f() -> u32 {{ {body} }}\n}}");
            let report = scan_lib("probe", &[("src/lib.rs", &source)]);
            assert_eq!(
                report.unresolved_linker_macro.is_some(),
                collision,
                "{body}"
            );
            if collision {
                assert!(report.exports.is_empty(), "{body}");
            } else {
                assert_eq!(
                    callees(&report),
                    [("probe_api_f".into(), "probe::api::f".into())],
                    "{body}"
                );
            }
        }
    }

    #[test]
    fn scanner_rejects_generated_rules_that_escape_the_invocation() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
macro_rules! define { () => {
    macro_rules! emit { () => { #[no_mangle] pub static probe_f: u8 = 7; }; }
}; }
define!();
emit!();
pub fn f() -> u8 { unsafe { std::ptr::read_volatile(&probe_f) } }
"#,
            )],
        );
        assert_eq!(report.unresolved_linker_macro.as_deref(), Some("define"));
        assert!(report.exports.is_empty());
    }

    #[test]
    fn scanner_keeps_generated_block_rules_local() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
macro_rules! emit { () => { #[no_mangle] static probe_g: u8 = 1; }; }
macro_rules! define { () => {
    #[cfg(any())] macro_rules! emit { () => { #[no_mangle] fn probe_keep() {} }; }
    fn helper() {
        macro_rules! emit { () => { #[no_mangle] static probe_f: u8 = 2; }; }
        emit!();
    }
}; }
define!();
emit!();
pub fn f() { helper(); } pub fn g() {} pub fn keep() {}
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_f_2".into(), "probe::f".into()),
                ("probe_g_2".into(), "probe::g".into()),
                ("probe_keep".into(), "probe::keep".into()),
            ]
        );
    }

    #[test]
    fn scanner_keeps_both_macro_use_bindings_when_the_file_is_conditional() {
        let lib = r#"
macro_rules! make { () => {
    #[no_mangle] pub static probe_f: u8 = 7;
    fn read() -> u8 { unsafe { std::ptr::read_volatile(&probe_f) } }
}; }
#[macro_use] mod alternatives;
make!();
pub fn f() -> u8 { read() } pub fn g() {} pub fn keep() {}
"#;
        let alternative = r#"
macro_rules! make { () => { #[no_mangle] fn probe_keep() {} }; }
macro_rules! make { () => {
    #[no_mangle] pub static probe_g: u8 = 7;
    fn read() -> u8 { probe_g }
}; }
"#;
        for (cfg, f, g) in [
            (r#"#![cfg(feature = "extra")]"#, "probe_f_2", "probe_g_2"),
            ("#![cfg(any())]", "probe_f_2", "probe_g"),
            ("#![cfg(all())]", "probe_f", "probe_g_2"),
            ("", "probe_f", "probe_g_2"),
        ] {
            let file = format!("{cfg}\n{alternative}");
            let report = scan_lib(
                "probe",
                &[("src/lib.rs", lib), ("src/alternatives.rs", &file)],
            );
            assert_eq!(
                callees(&report),
                [
                    (f.into(), "probe::f".into()),
                    (g.into(), "probe::g".into()),
                    ("probe_keep".into(), "probe::keep".into()),
                ],
                "{cfg}"
            );
        }
    }

    #[test]
    fn scanner_resolves_macro_bindings_at_the_call_site() {
        let report = scan_lib(
            "probe",
            &[
                (
                    "src/lib.rs",
                    r#"
macro_rules! make { () => {
    #[cfg_attr(all(), cfg(any()))] #[no_mangle] static probe_keep: u8 = 0;
    #[no_mangle] static probe_f: u8 = 1;
}; }
mod child;
macro_rules! make { () => {} }
#[cfg_attr(any(), macro_use)]
mod unused { macro_rules! make { () => { #[no_mangle] fn probe_keep() {} }; } }
make!();
macro_rules! inherited { () => { #[no_mangle] fn probe_keep() {} }; }
#[cfg(feature = "extra")] #[macro_use]
mod conditional { macro_rules! inherited { () => {} } inherited!(); }
mod local {
    macro_rules! make { ($symbol:literal) => { #[export_name = $symbol] fn hidden() {} }; }
    pub(crate) use make as emit;
}
use local as imported;
imported::emit!("probe_g");
macro_rules! describe {
    () => { #[no_mangle] fn probe_keep() {} };
    ($name:ident) => { const $name: &str = stringify!($name); };
}
describe!(probe_value);
macro_rules! possible { () => { #[no_mangle] fn probe_h() {} }; }
#[cfg(feature = "extra")] macro_rules! possible { () => {} }
possible!();
pub fn f() {} pub fn g() {} pub fn h() {}
pub fn i() { inner!("probe_i"); use crate::local::emit as inner; }
pub fn keep() {
    { macro_rules! make { () => { #[no_mangle] fn probe_keep() {} }; } }
    make!();
}
"#,
                ),
                ("src/child.rs", "make!();"),
            ],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_f_2".into(), "probe::f".into()),
                ("probe_g_2".into(), "probe::g".into()),
                ("probe_h_2".into(), "probe::h".into()),
                ("probe_i_2".into(), "probe::i".into()),
                ("probe_keep".into(), "probe::keep".into()),
            ]
        );
    }

    #[test]
    fn scanner_reserves_block_local_symbols_without_exposing_local_items() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
pub static CALLBACK: extern "C" fn() -> u8 = {
    #[no_mangle] pub extern "C" fn probe_api_f() -> u8 { 7 }
    probe_api_f
};
const OTHER: extern "C" fn() -> u8 = {
    #[unsafe(export_name = "probe_api_g")] extern "C" fn other() -> u8 { 8 }
    other
};
struct S;
impl S {
    fn read() -> u8 {
        #[cfg_attr(all(), unsafe(export_name = "probe_api_h"))] static DATA: u8 = 9;
        DATA
    }
}
#[cfg(any())] const DISABLED: () = { #[no_mangle] fn probe_api_keep() {} };
pub mod api {
    pub fn f() -> u8 { (crate::CALLBACK)() }
    pub fn g() -> u8 { (crate::OTHER)() }
    pub fn h() -> u8 { crate::S::read() }
    pub fn i() -> u8 {
        let value = Some({ #[unsafe(no_mangle)] static probe_api_i: u8 = 10; probe_api_i });
        value.unwrap()
    }
    pub fn keep() {
        #[cfg(any())] #[no_mangle] fn probe_api_keep() {}
        macro_rules! unused { () => { #[no_mangle] fn probe_api_keep() {} }; }
    }
}
"#,
            )],
        );
        assert_eq!(
            report.upstream_symbols,
            std::collections::HashSet::from(
                ["probe_api_f", "probe_api_g", "probe_api_h", "probe_api_i"].map(String::from)
            )
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_api_f_2".into(), "probe::api::f".into()),
                ("probe_api_g_2".into(), "probe::api::g".into()),
                ("probe_api_h_2".into(), "probe::api::h".into()),
                ("probe_api_i_2".into(), "probe::api::i".into()),
                ("probe_api_keep".into(), "probe::api::keep".into()),
            ]
        );
    }

    #[test]
    fn scanner_reserves_symbols_in_array_lengths_and_enum_discriminants() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
#[cfg(any())] mod off { #[no_mangle] fn disabled_module() {} }
enum Code {
    #[cfg_attr(all(), cfg(any()))] Off = { #[no_mangle] fn disabled_variant() {} 0 },
    On = { #[unsafe(export_name = "probe_code")] static VALUE: u8 = 1; 1 },
}
fn helper(#[cfg(any())] _: [u8; { #[no_mangle] fn disabled_arg() {} 0 }]) {
    #[cfg(any())] { #[no_mangle] fn disabled_block() {} }
    let _: [u8; { #[no_mangle] pub extern "C" fn probe_length() {} 0 }] = [];
}
pub fn code() {} pub fn length() {}
"#,
            )],
        );
        assert_eq!(
            report.upstream_symbols,
            std::collections::HashSet::from(["probe_code", "probe_length"].map(String::from))
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_code_2".into(), "probe::code".into()),
                ("probe_length_2".into(), "probe::length".into()),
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
macro_rules! make { () => { pub const f: u8 = 0; }; }
#[cfg(any())] make!();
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
    fn scanner_resolves_named_glob_exports_in_each_namespace() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls {
    pub fn f(x: u32) -> u32 { x }
    pub fn via_glob() {} pub fn named() {} pub fn conditional() {}
}
mod rivals {
    pub fn f() {} pub fn conditional() {}
    pub const via_glob: u8 = 0; pub const named: u8 = 0;
}
mod types { pub type via_glob = u8; }
mod hidden { pub const other: u8 = 0; }
mod api {
    pub use crate::rivals::*;
    pub type f = u8; fn f() {}
    pub use crate::types::*; fn via_glob() {}
    pub type named = u8; use crate::hidden::other as named;
    pub type conditional = u8; #[cfg(feature = "extra")] fn conditional() {}
}
pub use calls::*;
pub use api::f;
pub use api::{via_glob, named, conditional};
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_f".into(), "probe::f".into()),
                ("probe_via_glob".into(), "probe::via_glob".into()),
                ("probe_named".into(), "probe::named".into()),
            ]
        );
        assert_eq!(report.exports[0].params.len(), 1);
        assert_eq!(report.exports[0].params[0].ty, FfiType::U32);
        assert_eq!(report.exports[0].ret, FfiType::U32);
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
    fn scanner_counts_restricted_glob_competitors_only_where_visible() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls {
    pub fn f(x: u32) -> u32 { x } pub fn constant() {} pub fn local() {}
    pub fn inherited() {} pub fn outside() {} pub fn explicit() {}
    pub fn restricted_alias() {} pub fn private_alias() {}
}
mod hidden { pub mod api { pub fn g() {} } pub mod other { pub fn h() {} } }
mod imported { pub const tag: u8 = 0; }
mod rivals {
    pub(crate) fn f() {} pub(super) const constant: u8 = 0;
    fn inherited() {} pub(self) fn local() {} pub(crate) fn explicit() {}
    pub(crate) use crate::imported::tag as restricted_alias;
    use crate::imported::tag as private_alias;
    pub(crate) mod api {} pub(crate) type other = u8;
    pub(crate) mod secret { pub fn not_public() {} }
}
mod outer {
    pub mod values { pub(in crate::outer) fn outside() {} pub(super) fn blocked() {} }
    mod inner { pub fn blocked() {} }
    pub use inner::*;
    pub use values::*;
}
pub use calls::*;
pub use hidden::*;
pub use rivals::*;
pub use outer::*;
pub use outer::values::*;
pub use calls::explicit;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_local".into(), "probe::local".into()),
                ("probe_inherited".into(), "probe::inherited".into()),
                ("probe_outside".into(), "probe::outside".into()),
                ("probe_explicit".into(), "probe::explicit".into()),
                ("probe_private_alias".into(), "probe::private_alias".into()),
            ]
        );
    }

    #[test]
    fn scanner_resolves_only_accessible_prefixes_and_namespaces() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod visible { pub mod values { pub fn keep() {} } pub mod api { pub fn f() {} } }
mod hidden { mod values { pub fn leaked() {} } }
mod elsewhere { pub mod values { pub fn leaked_again() {} } pub fn named() {} }
mod via_alias { use crate::elsewhere::values; }
mod both { type api = u8; pub fn api() {} use crate::elsewhere::named; pub type named = u8; }
mod calls { pub fn named(x: u32) -> u32 { x } }
use hidden::*; use via_alias::*; pub use visible::*; pub use values::*;
use both::api; pub use calls::*; pub use both::named;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_keep".into(), "probe::keep".into()),
                ("probe_named".into(), "probe::named".into()),
                ("probe_api_f".into(), "probe::api::f".into()),
            ]
        );
    }

    #[test]
    fn scanner_checks_constructor_visibility_at_the_named_import() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls {
    pub fn closed(x: u32) -> u32 { x } pub fn present() {} pub fn open() {}
    pub fn mixed() {} pub fn outside() {} pub fn renamed() {}
}
mod types {
    pub struct closed(u8); pub struct present(#[cfg(all())] u8);
    pub struct open(pub u8); pub struct mixed(pub u8, pub(crate) u8);
    pub struct aliased(u8);
}
mod outer { pub mod types { pub struct outside(pub(super) u8); } }
mod forwarded { pub use super::types::aliased as via; }
pub use calls::*;
pub use types::{closed, present, open, mixed};
pub use outer::types::outside;
pub use forwarded::via as renamed;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_closed".into(), "probe::closed".into()),
                ("probe_present".into(), "probe::present".into()),
                ("probe_outside".into(), "probe::outside".into()),
                ("probe_renamed".into(), "probe::renamed".into()),
            ]
        );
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
    fn scanner_resolves_conditional_globs_over_real_declarations() {
        let mut src =
            String::from("mod calls { pub fn v0() {} pub fn keep() {} } pub use calls::*;");
        for i in 0..12 {
            src.push_str(&format!(
                r#"
#[cfg(feature = "extra")] mod m{i} {{ pub const v{i}: u8 = 0; }}
#[cfg(feature = "extra")] pub use m{i}::*;
"#
            ));
        }
        let report = scan_lib("probe", &[("src/lib.rs", &src)]);
        assert_eq!(
            callees(&report),
            [("probe_keep".into(), "probe::keep".into())]
        );
        assert!(report.skipped_unresolved_globs.is_empty());
    }

    #[test]
    fn scanner_reports_unresolved_glob_paths_but_keeps_direct_and_named_exports() {
        for glob in [
            "pub use std::f32::*;",
            "use ::std::f32::*;",
            "use std::f32 as floats; pub use floats::*;",
            "mod ext { pub use std::f32::*; } pub use ext::*;",
            "mod ext { pub(crate) use std::f32::*; } pub use ext::*;",
            "#[cfg(feature = \"extra\")] pub use std::f32::*;",
            r#"macro_rules! decl { () => { pub static MAX: u32; }; }
               mod ext { extern "C" { decl!(); } } pub use ext::*;"#,
        ] {
            let src = format!(
                r#"
mod calls {{
    pub fn MAX(x: u32) -> u32 {{ x }} pub fn clear() {{}} pub fn named() {{}} pub fn free() {{}}
    pub mod nested {{ pub fn method() {{}} }}
}}
pub use calls::*;
pub use calls::named;
pub use calls::free as explicit;
pub fn direct() {{}}
pub mod stable {{ pub fn MAX() {{}} }}
mod unused {{ pub fn hidden() {{}} }}
{glob}
"#
            );
            let report = scan_lib("probe", &[("src/lib.rs", &src)]);
            assert_eq!(
                callees(&report),
                [
                    ("probe_named".into(), "probe::named".into()),
                    ("probe_explicit".into(), "probe::explicit".into()),
                    ("probe_direct".into(), "probe::direct".into()),
                    ("probe_stable_MAX".into(), "probe::stable::MAX".into()),
                ],
                "{glob}"
            );
            assert_eq!(
                report.skipped_unresolved_globs,
                ["probe::MAX", "probe::clear", "probe::nested::method"],
                "{glob}"
            );
        }
    }

    #[test]
    fn scanner_treats_item_macros_as_unknown_glob_competitors() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
macro_rules! make { () => { pub const f: u8 = 0; }; }
mod calls {
    pub fn f(x: u32) -> u32 { x } pub fn named() {}
    pub mod nested { pub fn method() {} }
}
mod rivals { make!(); pub type f = u8; pub fn known() {} }
pub use calls::*;
pub use rivals::*;
pub use calls::named;
pub fn direct() {}
pub mod stable { pub fn f() {} }
pub mod named_type {
    mod local { pub fn f() {} }
    pub use local::*;
    pub use crate::rivals::f;
}
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_named".into(), "probe::named".into()),
                ("probe_known".into(), "probe::known".into()),
                ("probe_direct".into(), "probe::direct".into()),
                ("probe_stable_f".into(), "probe::stable::f".into()),
            ]
        );
        assert_eq!(
            report.skipped_unresolved_globs,
            ["probe::f", "probe::nested::method"]
        );
    }

    #[test]
    fn scanner_stops_external_globs_at_explicit_names_and_private_imports() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
mod calls { pub fn MAX(x: u32) -> u32 { x } }
mod forwarded { pub use std::f32::*; pub use crate::calls::MAX; }
mod empty {} mod internal { use ::std::f32::*; }
pub use empty::*; pub use internal::*; pub use forwarded::*;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [("probe_MAX".into(), "probe::MAX".into())]
        );
        assert!(report.skipped_unresolved_globs.is_empty());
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
    fn scanner_keeps_glob_functions_beside_proven_macro_only_imports() {
        let source = r#"
mod calls { pub fn f(x: u32) -> u32 { x } pub fn g() {} pub fn h() {} }
mod macros {
    macro_rules! f { () => {}; }
    pub(crate) use f;
    pub(crate) use f as g;
    pub(crate) use f as h;
    #[cfg(unix)] pub(crate) const g: u8 = 0;
    pub(crate) use std::mem::drop as h;
}
pub use calls::*;
use macros::f;
use macros::{g, h};
"#;
        let report = scan_lib("probe", &[("src/lib.rs", source)]);
        assert_eq!(callees(&report), [("probe_f".into(), "probe::f".into())]);
        assert_eq!(report.exports[0].params[0].ty, FfiType::U32);
        assert_eq!(report.exports[0].ret, FfiType::U32);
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
    fn scanner_checks_signature_types_in_the_declaring_module() {
        let report = scan_lib(
            "probe",
            &[(
                "src/lib.rs",
                r#"
type u32 = u64;
pub fn input(_: u32) {} pub fn output() -> u32 { 0 }
pub mod api {
    type u32 = u64; type u8 = u16;
    pub fn f(x: u32) -> u32 { x }
    pub fn wrapped(_: Option<*mut u32>) {} pub fn bytes(_: &[u8]) {}
}
mod more { use std::primitive::u64 as u32; pub fn aliased(_: u32) {} }
mod types { pub type Alias = u64; pub type u32 = u64; }
mod via_named { use crate::types::Alias as u32; pub fn bad(_: u32) {} }
mod via_glob { use crate::types::*; pub fn bad(_: u32) {} }
pub mod parent {
    use crate::types::Alias as u32;
    pub mod child { use super::*; pub fn inherited(_: u32) {} }
}
mod value_only { fn u32() {} pub fn good(x: u32) -> u32 { x } }
pub mod valid { mod u32 {} pub fn same(x: u32) -> u32 { x } }
pub mod normal {
    use std::primitive::u32; use std::ptr::NonNull;
    pub fn real(x: u32) -> u32 { x } pub fn ptr(_: NonNull<u32>) {}
    mod calls { pub fn u32() {} }
    pub use calls::*;
}
pub mod custom { mod core { pub mod ffi { pub type c_uint = u64; } } pub fn qualified(_: core::ffi::c_uint) {} }
pub use more::aliased; pub use via_named::bad as named; pub use via_glob::bad as glob;
pub use value_only::good;
"#,
            )],
        );
        assert_eq!(
            callees(&report),
            [
                ("probe_good".into(), "probe::good".into()),
                ("probe_valid_same".into(), "probe::valid::same".into()),
                ("probe_normal_real".into(), "probe::normal::real".into()),
                ("probe_normal_ptr".into(), "probe::normal::ptr".into()),
                ("probe_normal_u32".into(), "probe::normal::u32".into()),
            ]
        );
        assert_eq!(report.skipped_unfriendly, 10);
    }

    #[test]
    fn scanner_checks_item_macro_types_in_the_invoking_module() {
        let source = r#"
macro_rules! aliases { () => { type u32 = u64; }; }
macro_rules! forward { () => { aliases!(); }; }
macro_rules! define { () => { macro_rules! helper { () => { type u32 = u64; }; } }; }
pub mod api {
    aliases!(); pub fn f(x: u32) -> u32 { x }
    pub fn other(_: u16) {}
}
mod nested { forward!(); pub fn output() -> u32 { 0 } }
pub use nested::output;
pub mod late { define!(); helper!(); pub fn input(_: Option<*mut u32>) {} }
pub mod conditional { #[cfg(feature = "wide")] aliases!(); pub fn maybe(_: u32) {} }
pub mod sibling { pub fn f(x: u32) -> u32 { x } }
pub fn keep() {}
"#;
        let report = scan_lib("probe", &[("src/lib.rs", source)]);
        assert_eq!(
            callees(&report),
            [
                ("probe_keep".into(), "probe::keep".into()),
                ("probe_api_other".into(), "probe::api::other".into()),
                ("probe_sibling_f".into(), "probe::sibling::f".into()),
            ]
        );
        assert_eq!(report.skipped_unfriendly, 4);
    }

    #[test]
    fn scanner_follows_item_macro_type_imports_without_exposing_generated_paths() {
        let source = r#"
mod types { pub type Wide = u64; pub fn ordinary() {} }
mod more { pub type i8 = u64; }
macro_rules! imports { () => {
    use crate::types::{Wide as u32, ordinary as i32};
    use crate::more::*;
    use ::std::primitive::u64 as u8;
    use std::primitive::{u64, u64 as i16};
    mod inner { pub type u16 = u64; }
    use self::inner as names;
    pub use crate::types::ordinary;
}; }
pub mod api {
    imports!(); use names::*;
    pub fn named(_: u32) {} pub fn bytes(_: &[u8]) {} pub fn renamed(_: i16) {}
    pub fn glob(_: i8) {} pub fn via_alias(_: u16) {}
    pub fn real(_: i32, _: u64) {}
}
"#;
        let report = scan_lib("probe", &[("src/lib.rs", source)]);
        assert_eq!(
            callees(&report),
            [("probe_api_real".into(), "probe::api::real".into())]
        );
        assert_eq!(report.skipped_unfriendly, 5);
    }

    #[test]
    fn scanner_keeps_disabled_and_block_local_macro_types_out_of_signatures() {
        let source = r#"
macro_rules! aliases { () => { type u32 = u64; }; }
macro_rules! local { () => {
    #[cfg(any())] type u32 = u64;
    #[cfg(any())] use std::primitive::u64 as u32;
    pub fn generated() { type u32 = u64; }
    mod u32 {}
}; }
pub mod api {
    #[cfg(any())] aliases!(); local!();
    pub fn keep(x: u32) -> u32 { aliases!(); x }
}
"#;
        let report = scan_lib("probe", &[("src/lib.rs", source)]);
        assert_eq!(
            callees(&report),
            [("probe_api_keep".into(), "probe::api::keep".into())]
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
            "mod rival { pub type fmt = u8; pub const fmt: u8 = 0; }
             mod api { pub use crate::rival::*; type fmt = u16; } use api::fmt;",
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
    fn scanner_withholds_reexports_when_generated_imports_change_glob_prefixes() {
        for (generated, shadowed) in [
            ("use crate::narrow as selected;", true),
            ("use crate::narrow::{self as selected};", true),
            ("use self::n as selected; use crate::narrow as n;", true),
            ("#[cfg(unix)] use crate::narrow as selected;", true),
            ("#[cfg(any())] use crate::narrow as selected;", false),
            ("use crate::narrow::f as selected;", false),
            ("use crate::group::selected;", false),
        ] {
            let source = format!(
                r#"
mod group {{
    pub mod selected {{ pub fn f(x: u64) -> u64 {{ x }} }}
    pub mod stable {{ pub fn keep() {{}} }}
}}
mod narrow {{ pub fn f(x: u8) -> u8 {{ x }} }}
macro_rules! choose {{ () => {{ {generated} pub use crate::narrow::f as generated_only; }}; }}
pub mod api {{
    use crate::group::*;
    choose!();
    pub use self::selected::f;
    pub use self::stable::keep;
}}
"#
            );
            let report = scan_lib("probe", &[("src/lib.rs", &source)]);
            let keep = ("probe_api_keep".to_owned(), "probe::api::keep".to_owned());
            if shadowed {
                assert_eq!(callees(&report), [keep], "{generated}");
            } else {
                assert_eq!(
                    callees(&report),
                    [("probe_api_f".into(), "probe::api::f".into()), keep],
                    "{generated}"
                );
                assert_eq!(report.exports[0].params[0].ty, FfiType::U64);
                assert_eq!(report.exports[0].ret, FfiType::U64);
            }
        }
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
