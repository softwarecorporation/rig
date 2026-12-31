//! Exposed dependencies must be really linked (or rejected), never string stubs.

use assert_cmd::Command;
use predicates::prelude::*;
use std::path::Path;

fn rig() -> Command {
    Command::cargo_bin("rig").unwrap()
}

/// Windows has no rpath: the loader finds DLLs via `PATH` (or the exe dir).
fn with_dll_dir(cmd: &mut std::process::Command, dir: &Path) {
    if cfg!(windows) {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut dirs = vec![dir.to_path_buf()];
        dirs.extend(std::env::split_paths(&path));
        cmd.env("PATH", std::env::join_paths(dirs).unwrap());
    }
}

fn have(bin: &str) -> bool {
    std::process::Command::new(bin)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn write_flat_c_lib(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("flatlib.h"),
        concat!(
            "#pragma once\nint flatlib_add(int a, int b);\n",
            "long match(unsigned long async, const long *self);\n",
            "unsigned long self(long gen, unsigned long);\n",
            "void reserved(int crate, int super, int Self, int type, int type_, int _);\n",
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("flatlib.c"),
        concat!(
            "#include \"flatlib.h\"\nint flatlib_add(int a, int b) { return a + b; }\n",
            "long match(unsigned long async, const long *self) { return async + *self; }\n",
            "unsigned long self(long gen, unsigned long x) { return gen + x; }\n",
        ),
    )
    .unwrap();
}

fn write_rig_toml(root: &Path, host: &str, deps: &str) {
    std::fs::write(
        root.join("rig.toml"),
        format!(
            "schema_version = 1\n\n[host]\nlanguage = \"{host}\"\n\n{deps}\n[expose]\nenabled = true\ndir = \"src/rig_bindings\"\ncache = \".rig/cache\"\nbuild_dir = \"target/rig\"\n"
        ),
    )
    .unwrap();
}

#[test]
fn rust_host_path_c_dep_links_and_calls_native_code() {
    if !have("cc") {
        eprintln!("skip: cc missing");
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("with,comma")
        .tempdir()
        .unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"host\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/main.rs"),
        r#"fn main() {
            use rig_bindings::flatlib::*;
            use std::ffi::{c_long, c_ulong};
            let _: unsafe extern "C" fn(c_ulong, *const c_long) -> c_long = r#match;
            unsafe {
                assert_eq!(r#match(2, &40), 42);
                assert_eq!(self_(2, 40), 42);
                println!("sum={}", flatlib_add(2, 40));
            }
        }"#,
    )
    .unwrap();
    write_flat_c_lib(&root.join("vendor/flatlib"));

    rig().current_dir(root).arg("init").assert().success();
    rig()
        .current_dir(root)
        .args(["add", "--c", "path:vendor/flatlib"])
        .assert()
        .success();

    let binding = std::fs::read_to_string(root.join("src/rig_bindings/flatlib.rs")).unwrap();
    assert!(binding.contains("#[link_name = \"self\"]"), "{binding}");
    assert!(
        !binding.contains("RIG_LOAD_PATH"),
        "string stub:\n{binding}"
    );
    assert!(
        binding.contains("pub fn flatlib_add(a: i32, b: i32) -> i32;"),
        "{binding}"
    );

    // Cargo builds this no_std library alongside the ordinary host executable.
    std::fs::write(
        root.join("src/lib.rs"),
        "#![no_std]\npub mod rig_bindings;\n",
    )
    .unwrap();
    for edition in ["2021", "2015"] {
        let cargo = root.join("Cargo.toml");
        let text = std::fs::read_to_string(&cargo).unwrap();
        std::fs::write(cargo, text.replace("2021", edition)).unwrap();
        let mut run = std::process::Command::new("cargo");
        run.args(["run", "-q", "-j2"]).current_dir(root);
        with_dll_dir(&mut run, &root.join("target/rig/flatlib"));
        let run = run.output().unwrap();
        assert!(
            run.status.success(),
            "Rust {edition} host build/run failed:\n{}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "sum=42");
    }

    let manifest = root.join("rig.toml");
    let mut doc: toml::Value = std::fs::read_to_string(&manifest).unwrap().parse().unwrap();
    doc["dependencies"]["flatlib"]["expose_opts"]["native"] = "shared".into();
    std::fs::write(manifest, toml::to_string(&doc).unwrap()).unwrap();
    rig().current_dir(root).arg("sync").assert().success();
    let shared = root.join("shared");
    let lib = shared.join(format!(
        "{}flatlib_native{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    ));
    assert!(lib.is_file());
    std::fs::write(shared.join("other"), "keep").unwrap();

    // Removing the dep removes the link wiring too.
    rig()
        .current_dir(root)
        .args(["rm", "flatlib"])
        .assert()
        .success();
    assert!(!lib.exists());
    assert!(shared.join("other").exists());
    let build_rs = std::fs::read_to_string(root.join("build.rs")).unwrap_or_default();
    assert!(!build_rs.contains("flatlib"), "{build_rs}");
}

#[test]
fn failed_remove_and_replacement_preserve_the_installed_native_dependency() {
    if !have("cc") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cargo = "[package]\nname='host'\nversion='0.1.0'\n";
    std::fs::write(root.join("Cargo.toml"), cargo).unwrap();
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
    write_flat_c_lib(&root.join("vendor/flatlib"));
    rig().current_dir(root).arg("init").assert().success();
    let add = ["add", "--c", "path:vendor/flatlib"];
    rig().current_dir(root).args(add).assert().success();
    let files = [
        "rig.toml",
        "rig.lock",
        "build.rs",
        "src/rig_bindings/mod.rs",
        "src/rig_bindings/flatlib.rs",
        ".rig/expose-stamp",
        "target/rig/flatlib/flatlib.h",
        &format!(
            "target/rig/flatlib/{}flatlib_native{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        ),
    ];
    let installed = files.map(|path| std::fs::read(root.join(path)).unwrap());
    let check = || {
        for (path, bytes) in files.iter().zip(&installed) {
            assert!(
                std::fs::read(root.join(path)).is_ok_and(|b| b == *bytes),
                "changed {path}"
            );
        }
    };
    let build = root.join("build.rs");
    let original = build.metadata().unwrap().permissions();
    let mut readonly = original.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(&build, readonly).unwrap();
    rig()
        .current_dir(root)
        .args(["rm", "flatlib"])
        .assert()
        .failure();
    std::fs::set_permissions(build, original).unwrap();
    check();

    std::fs::write(root.join("Cargo.toml"), format!("{cargo}build = false\n")).unwrap();
    std::fs::write(
        root.join("vendor/flatlib/flatlib.c"),
        "int replacement(void) {return 9;}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("vendor/flatlib/flatlib.h"),
        "int replacement(void);\n",
    )
    .unwrap();
    rig()
        .current_dir(root)
        .args(add)
        .assert()
        .failure()
        .stderr(predicate::str::contains("build = false"));
    check();
}

#[test]
fn removing_a_default_output_preserves_a_second_dependency_using_it() {
    if !have("cc") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='host'\nversion='0.1.0'\n",
    )
    .unwrap();
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
    write_flat_c_lib(&root.join("vendor/flatlib"));
    write_rig_toml(
        root,
        "rust",
        "[dependencies.one]\necosystem='c'\npath='vendor/flatlib'\nexpose=true\n\
         [dependencies.two]\necosystem='c'\npath='vendor/flatlib'\nexpose=true\n\
         [dependencies.two.expose_opts]\nnative='target/rig/one'\n",
    );
    rig().current_dir(root).arg("sync").assert().success();
    let native = root.join("target/rig/one");
    let lib = |name: &str| {
        native.join(format!(
            "{}{name}_native{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        ))
    };
    assert!(lib("one").is_file() && lib("two").is_file());
    std::fs::write(native.join("keep"), "unrelated").unwrap();
    let manifest = std::fs::read(root.join("rig.toml")).unwrap();
    rig()
        .current_dir(root)
        .args(["rm", "one"])
        .assert()
        .success();
    assert!(!lib("one").exists());
    assert!(lib("two").is_file());
    std::fs::write(root.join("rig.toml"), manifest).unwrap();
    rig().current_dir(root).arg("sync").assert().success();
    rig()
        .current_dir(root)
        .args(["rm", "one", "two"])
        .assert()
        .success();
    assert!(!lib("one").exists() && !lib("two").exists());
    assert_eq!(
        std::fs::read_to_string(native.join("keep")).unwrap(),
        "unrelated"
    );
}

#[test]
fn cargo_outputs_cannot_share_the_shim_staging_tree() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let package = root.join("vendor/probe");
    std::fs::create_dir_all(package.join("src")).unwrap();
    std::fs::write(package.join("src/lib.rs"), "pub fn answer() -> u8 { 42 }").unwrap();
    std::fs::write(
        package.join("Cargo.toml"),
        "[package]\nname='probe'\nversion='0.1.0'\n",
    )
    .unwrap();
    for output in [
        "native='.rig/shims/probe'",
        "native='.rig/shims/other/../probe/lib'",
        "out='.rig/shims/probe/bindings.h'",
        "out='.rig/shims/other/../probe/include/api.h'",
    ] {
        write_rig_toml(
            root,
            "c",
            &format!(
                "[dependencies.probe]\necosystem='cargo'\npath='vendor/probe'\n\
                 [dependencies.probe.expose_opts]\n{output}\n"
            ),
        );
        rig()
            .current_dir(root)
            .arg("sync")
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "must be outside the shim directory",
            ));
        assert!(!root.join(".rig/shims/probe").exists());
        assert!(!root.join(".rig/cache/cargo/probe").exists());
        assert!(!root.join("src/rig_bindings/probe_ffi.h").exists());
    }
}

#[test]
fn removing_a_shared_cargo_library_uses_its_installed_name() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let package = root.join("vendor/probe");
    std::fs::create_dir_all(package.join("src")).unwrap();
    std::fs::write(package.join("src/lib.rs"), "pub fn answer() -> u8 { 42 }").unwrap();
    let manifest = |lib: &str| {
        std::fs::write(
            package.join("Cargo.toml"),
            format!(
                "[package]\nname='probe'\nversion='0.1.0'\n[lib]\nname='{lib}'\ncrate-type=['cdylib']\n"
            ),
        )
        .unwrap();
    };
    manifest("installed");
    write_rig_toml(
        root,
        "c",
        "[dependencies.probe]\necosystem='cargo'\npath='vendor/probe'\n\
         [dependencies.probe.expose_opts]\nnative='shared'\n",
    );
    rig().current_dir(root).arg("sync").assert().success();
    let library = |name: &str| {
        root.join("shared").join(format!(
            "{}{name}{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        ))
    };
    assert!(library("installed").is_file());
    std::fs::write(library("unrelated"), "keep").unwrap();
    manifest("unrelated");
    rig()
        .current_dir(root)
        .args(["rm", "probe"])
        .assert()
        .success();
    assert!(!library("installed").exists());
    assert_eq!(
        std::fs::read_to_string(library("unrelated")).unwrap(),
        "keep"
    );
}

#[cfg(unix)]
fn write_makefile_project(root: &Path, makefile: &str) {
    std::fs::write(root.join("Makefile"), "all:\n").unwrap();
    let source = root.join("vendor/flatlib");
    write_flat_c_lib(&source);
    std::fs::write(source.join("Makefile"), makefile).unwrap();
    write_rig_toml(
        root,
        "c",
        "[dependencies.flatlib]\necosystem='c'\npath='vendor/flatlib'\nexpose=true\n",
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn assert_flatlib_loads(root: &Path) {
    std::fs::write(
        root.join("main.c"),
        "int flatlib_add(int, int); int main(void) { return flatlib_add(7, 35) != 42; }\n",
    )
    .unwrap();
    Command::new("cc")
        .current_dir(root)
        .args([
            "main.c",
            "-Ltarget/rig/flatlib",
            "-lflatlib_native",
            if cfg!(target_os = "macos") {
                "-Wl,-rpath,@executable_path/target/rig/flatlib"
            } else {
                "-Wl,-rpath,$ORIGIN/target/rig/flatlib"
            },
            "-o",
            "host",
        ])
        .assert()
        .success();
    Command::new(root.join("host"))
        .current_dir(root)
        .assert()
        .success();
}

#[cfg(target_os = "macos")]
#[test]
fn makefile_library_loads_after_staging_is_removed() {
    if !have("make") || !have("cc") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_makefile_project(root, "all:\n\t$(CC) -dynamiclib flatlib.c -o \"$(OUT)\"\n");
    rig().current_dir(root).arg("sync").assert().success();
    assert_flatlib_loads(root);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn makefile_versioned_library_publishes_regular_files_and_loads() {
    if !have("make") || !have("cc") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let flags = if cfg!(target_os = "macos") {
        "-dynamiclib"
    } else {
        "-shared -fPIC -Wl,-soname,$(notdir $(OUT)).1"
    };
    write_makefile_project(
        root,
        &format!(
            "all:\n\t$(CC) {flags} flatlib.c -o \"$(OUT).1\"\n\tln -s \"$(notdir $(OUT)).1\" \"$(OUT)\"\n"
        ),
    );
    write_rig_toml(
        root,
        "c",
        "[dependencies.flatlib]\necosystem='c'\npath='vendor/flatlib'\n\
         [dependencies.other]\necosystem='c'\npath='vendor/flatlib'\n\
         [dependencies.other.expose_opts]\nnative='target/rig/flatlib'\n",
    );
    rig().current_dir(root).arg("sync").assert().success();
    let native = root.join("target/rig/flatlib");
    let lib = format!("libflatlib_native{}", std::env::consts::DLL_SUFFIX);
    let alias = native.join(&lib);
    let versioned = native.join(format!("{lib}.1"));
    let other = native.join(format!("libother_native{}.1", std::env::consts::DLL_SUFFIX));
    for file in [&alias, &versioned, &other] {
        assert!(file.symlink_metadata().unwrap().is_file(), "{file:?}");
    }
    assert_flatlib_loads(root);

    let unrelated = native.join(format!("{lib}.99"));
    std::fs::write(&unrelated, "keep").unwrap();
    // A regular copy can replace the linker symlink without changing the SONAME.
    std::fs::write(
        root.join("vendor/flatlib/Makefile"),
        format!("all:\n\t$(CC) {flags} flatlib.c -o \"$(OUT).1\"\n\tcp \"$(OUT).1\" \"$(OUT)\"\n"),
    )
    .unwrap();
    rig().current_dir(root).arg("sync").assert().success();
    assert!(versioned.is_file() && other.is_file());
    assert_flatlib_loads(root);
    let original = versioned.metadata().unwrap().permissions();
    let mut readonly = original.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(&versioned, readonly).unwrap();
    rig()
        .current_dir(root)
        .args(["rm", "flatlib"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("read-only"));
    std::fs::set_permissions(&versioned, original).unwrap();
    assert!(alias.is_file() && versioned.is_file());

    rig()
        .current_dir(root)
        .args(["rm", "flatlib"])
        .assert()
        .success();
    assert!(!alias.exists() && !versioned.exists());
    assert!(other.is_file());
    rig()
        .current_dir(root)
        .args(["rm", "other"])
        .assert()
        .success();
    assert!(!other.exists());
    assert_eq!(std::fs::read_to_string(unrelated).unwrap(), "keep");
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn makefile_regular_output_with_sibling_sonames_loads_and_cleans_up() {
    if !have("make") || !have("cc") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (flags, soname, full) = if cfg!(target_os = "macos") {
        ("-dynamiclib", "libvendor.1.dylib", "libvendor.1.2.dylib")
    } else {
        (
            "-shared -fPIC -Wl,-soname,libvendor.so.1",
            "libvendor.so.1",
            "libvendor.so.1.2",
        )
    };
    let suffix = std::env::consts::DLL_SUFFIX;
    let build = format!("all:\n\t$(CC) {flags} flatlib.c -o \"$(OUT)\"\n");
    write_makefile_project(
        root,
        &format!(
            "{build}\tcp \"$(OUT)\" \"$(dir $(OUT)){full}\"\n\
             \tln -s {full} \"$(dir $(OUT)){soname}\"\n\
             \tln -s {soname} \"$(dir $(OUT))libvendor{suffix}\"\n\
             \tln -s \"$(notdir $(OUT))\" \"$(OUT).2\"\n"
        ),
    );
    // A second dependency keeps rm from just deleting the whole directory.
    write_flat_c_lib(&root.join("vendor/other"));
    write_rig_toml(
        root,
        "c",
        "[dependencies.flatlib]\necosystem='c'\npath='vendor/flatlib'\n\
         [dependencies.other]\necosystem='c'\npath='vendor/other'\n\
         [dependencies.other.expose_opts]\nnative='target/rig/flatlib'\n",
    );
    rig().current_dir(root).arg("sync").assert().success();
    let native = root.join("target/rig/flatlib");
    let out = native.join(format!("libflatlib_native{suffix}"));
    let replaced = native.join(format!("libflatlib_native{suffix}.2"));
    for file in [&out, &native.join(soname), &native.join(full), &replaced] {
        assert!(file.symlink_metadata().unwrap().is_file(), "{file:?}");
    }
    assert_flatlib_loads(root);

    std::fs::remove_file(&replaced).unwrap();
    std::os::unix::fs::symlink(&out, &replaced).unwrap();
    std::fs::write(
        root.join("vendor/flatlib/Makefile"),
        format!("{build}\tln -s \"$(notdir $(OUT))\" \"$(dir $(OUT)){soname}\"\n"),
    )
    .unwrap();
    rig().current_dir(root).arg("sync").assert().success();
    assert!(!native.join(full).exists());
    assert!(native.join(soname).symlink_metadata().unwrap().is_file());
    assert_flatlib_loads(root);
    rig()
        .current_dir(root)
        .args(["rm", "flatlib"])
        .assert()
        .success();
    assert!(!out.exists() && !native.join(soname).exists());
    assert_eq!(replaced.read_link().unwrap(), out);
}

#[cfg(unix)]
#[test]
fn makefile_rejects_library_symlink_escaping_staging() {
    if !have("make") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let native = root.join("target/rig/flatlib");
    std::fs::create_dir_all(&native).unwrap();
    std::fs::write(native.join("outside"), "keep").unwrap();
    // From the package's staging directory, neither an existing nor a dangling link may escape.
    for recipe in [
        r#"ln -s ../../../outside "$(OUT)""#,
        r#"ln -s ../../../missing "$(OUT)""#,
        r#"touch "$(OUT)"; ln -s ../../../outside "$(OUT).1""#,
        r#"touch "$(OUT)"; ln -s "$(OUT)" "$(OUT).1""#,
        r#"touch "$(OUT)"; ln -s "$(notdir $(OUT)).2" "$(OUT).1""#,
        r#"touch "$(OUT)"; mkdir "$(OUT).2"; ln -s "$(notdir $(OUT)).2" "$(OUT).1""#,
        r#"touch "$(OUT)"; ln -s "$(notdir $(OUT))" "$(OUT).txt""#,
        r#"touch "$(OUT)" "$(OUT).txt"; ln -s "$(notdir $(OUT)).txt" "$(OUT).1""#,
        r#"touch "$(OUT)"; ln -s "$(notdir $(OUT)).2" "$(OUT).1"; ln -s "$(notdir $(OUT)).1" "$(OUT).2""#,
    ] {
        write_makefile_project(root, &format!("all:\n\t{recipe}\n"));
        rig()
            .current_dir(root)
            .arg("sync")
            .assert()
            .failure()
            .stderr(predicate::str::contains("native library symlink"));
    }
    assert_eq!(
        std::fs::read_to_string(native.join("outside")).unwrap(),
        "keep"
    );
    assert!(!native.join("missing").exists());
    let lib = native.join(format!("libflatlib_native{}", std::env::consts::DLL_SUFFIX));
    assert!(lib.symlink_metadata().is_err());
    assert!(!root.join("src/rig_bindings/flatlib.h").exists());
}

#[cfg(unix)]
#[test]
fn sync_does_not_overwrite_an_edit_during_a_native_build() {
    if !have("make") || !have("cc") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cargo = "[package]\nname='host'\nversion='0.1.0'\n";
    std::fs::write(root.join("Cargo.toml"), cargo).unwrap();
    write_rig_toml(
        root,
        "rust",
        "[dependencies.crate_a]\necosystem='cargo'\nversion='1'\nexpose=false\n[dependencies.flatlib]\necosystem='c'\npath='vendor/flatlib'\nexpose=true\n",
    );
    write_flat_c_lib(&root.join("vendor/flatlib"));
    std::fs::write(
        root.join("vendor/flatlib/Makefile"),
        "all:\n\t@echo '# external edit' >> ../../Cargo.toml\n\t$(CC) -shared -fPIC flatlib.c -o \"$(OUT)\"\n",
    )
    .unwrap();
    rig()
        .current_dir(root)
        .arg("sync")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Cargo.toml"));
    assert_eq!(
        std::fs::read_to_string(root.join("Cargo.toml")).unwrap(),
        format!("{cargo}# external edit\n")
    );
    assert!(!root.join("src/rig_bindings/flatlib.rs").exists());
    assert!(!root.join("build.rs").exists());
}

#[test]
fn hosts_reject_path_deps_they_cannot_link_instead_of_writing_stubs() {
    for (marker, marker_body, host, out) in [
        ("Makefile", "all:\n", "c", "src/rig_bindings/dlib.h"),
        (
            "demo.nimble",
            "version = \"0.1.0\"\n",
            "nim",
            "src/rig_bindings/dlib.nim",
        ),
        (
            "Cargo.toml",
            "[package]\nname=\"h\"\nversion=\"0.1.0\"\n",
            "rust",
            "src/rig_bindings/dlib.rs",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join(marker), marker_body).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("vendor/dlib")).unwrap();
        std::fs::write(root.join("vendor/dlib/dlib.d"), "module dlib;\n").unwrap();
        rig().current_dir(root).arg("init").assert().success();
        rig()
            .current_dir(root)
            .args(["add", "--d", "path:vendor/dlib"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("dlib"));
        assert!(!root.join(out).exists(), "{host} host wrote a stub binder");
        let manifest = std::fs::read_to_string(root.join("rig.toml")).unwrap();
        assert!(
            !manifest.contains("dlib"),
            "{host}: failed add was pinned:\n{manifest}"
        );
    }
}

#[test]
fn csharp_project_references_preserve_pin_kind_from_nested_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::create_dir_all(root.join("vendor/Lib")).unwrap();
    let host = root.join("app/App.csproj");
    let library = root.join("vendor/Lib/Lib.csproj");
    std::fs::write(&host, "<Project>\n</Project>\n").unwrap();
    std::fs::write(&library, "<Project />").unwrap();
    for pin in [Path::new("vendor/Lib"), library.as_path()] {
        write_rig_toml(
            root,
            "csharp",
            &format!(
                "manifest = 'app/App.csproj'\n[dependencies.Lib]\necosystem = 'csharp'\npath = '{}'\nversion = 'path'\n",
                pin.display()
            ),
        );
        rig().current_dir(root).arg("sync").assert().success();
        let expected = if pin.is_absolute() {
            library.clone()
        } else {
            Path::new("..").join("vendor/Lib/Lib.csproj")
        };
        let text = std::fs::read_to_string(&host).unwrap().replace('\\', "/");
        let expected = expected.display().to_string().replace('\\', "/");
        assert!(text.contains(&format!("Include=\"{expected}\"")), "{text}");
    }
}

#[test]
fn csharp_host_registry_dep_becomes_a_package_reference() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("App.csproj"),
        "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <OutputType>Exe</OutputType>\n  </PropertyGroup>\n</Project>\n",
    )
    .unwrap();
    write_rig_toml(
        root,
        "csharp",
        "[dependencies.\"Newtonsoft.Json\"]\necosystem = \"csharp\"\nversion = \"13.0.3\"\nexpose = true\n[dependencies.disabled]\necosystem = 'csharp'\nexpose = false\n",
    );
    rig().current_dir(root).arg("sync").assert().success();
    let csproj = std::fs::read_to_string(root.join("App.csproj")).unwrap();
    assert!(
        csproj.contains("<PackageReference Include=\"Newtonsoft.Json\" Version=\"[13.0.3]\" />"),
        "{csproj}"
    );
    assert!(csproj.trim_end().ends_with("</Project>"), "{csproj}");
    // Idempotent even after checkout with CRLF line endings.
    std::fs::write(root.join("App.csproj"), csproj.replace('\n', "\r\n")).unwrap();
    rig().current_dir(root).arg("sync").assert().success();
    let again = std::fs::read_to_string(root.join("App.csproj")).unwrap();
    assert_eq!(again, csproj.replace('\n', "\r\n"));
    assert_eq!(again.matches("PackageReference").count(), 1, "{again}");

    rig()
        .current_dir(root)
        .args(["rm", "Newtonsoft.Json"])
        .assert()
        .success();
    let removed = std::fs::read_to_string(root.join("App.csproj")).unwrap();
    assert!(!removed.contains("Newtonsoft.Json"), "{removed}");
}

#[test]
fn d_host_registry_dep_becomes_a_dub_dependency() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("dub.json"),
        "{\n  \"name\": \"demo\",\n  \"targetType\": \"executable\"\n}\n",
    )
    .unwrap();
    write_rig_toml(
        root,
        "d",
        "[dependencies.vibe-d]\necosystem = \"d\"\nversion = \"0.10.1\"\nexpose = true\n",
    );
    rig().current_dir(root).arg("sync").assert().success();
    let dub: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("dub.json")).unwrap()).unwrap();
    assert_eq!(dub["dependencies"]["vibe-d"], "0.10.1", "{dub}");
    assert_eq!(dub["name"], "demo");

    rig()
        .current_dir(root)
        .args(["rm", "vibe-d"])
        .assert()
        .success();
    let dub: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("dub.json")).unwrap()).unwrap();
    assert!(dub["dependencies"].get("vibe-d").is_none(), "{dub}");
}

#[test]
fn d_host_registry_dep_in_dub_sdl() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("dub.sdl"),
        "name \"demo\"\ntargetType \"executable\"\n",
    )
    .unwrap();
    write_rig_toml(
        root,
        "d",
        "[dependencies.mir-core]\necosystem = \"d\"\nversion = \"1.7.1\"\nexpose = true\n",
    );
    rig().current_dir(root).arg("sync").assert().success();
    let sdl = std::fs::read_to_string(root.join("dub.sdl")).unwrap();
    assert!(
        sdl.contains("dependency \"mir-core\" version=\"1.7.1\""),
        "{sdl}"
    );
    assert!(sdl.contains("name \"demo\""), "{sdl}");
}

#[test]
fn facade_links_dependencies_named_after_panic_helpers_and_prelude_types() {
    for name in [
        "rig_guard",
        "RigPanicState",
        "RIG_LAST_PANIC",
        "Vec",
        "String",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("Makefile"), "all:\n").unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        let dep = root.join("vendor").join(name);
        std::fs::create_dir_all(dep.join("src")).unwrap();
        std::fs::write(
            dep.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n[workspace]\n"),
        )
        .unwrap();
        std::fs::write(dep.join("src/lib.rs"), "pub fn value() -> i32 { 42 }").unwrap();
        rig().current_dir(root).arg("init").assert().success();
        rig()
            .current_dir(root)
            .args(["add", "--rust", &format!("path:vendor/{name}")])
            .assert()
            .success();
        let header =
            std::fs::read_to_string(root.join(format!("src/rig_bindings/{name}_ffi.h"))).unwrap();
        assert!(header.contains(&format!("{name}_value(")), "{header}");
    }
}

#[test]
fn facade_turns_a_panic_into_a_fallback_value_instead_of_aborting() {
    if !have("cc") {
        eprintln!("skip: cc missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("Makefile"), "all:\n").unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    let boom = root.join("vendor/boom");
    std::fs::create_dir_all(boom.join("src")).unwrap();
    std::fs::write(
        boom.join("Cargo.toml"),
        "[package]\nname = \"boom\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(
        boom.join("src/lib.rs"),
        r#"
        pub fn div(a: i32, b: i32) -> i32 { if b == 0 { panic!("divide by zero") } a / b }
        pub mod api {
            use core::num::NonZeroU32;
            pub fn maybe(x: Option<NonZeroU32>) -> Option<NonZeroU32> {
                if x.is_none() { NonZeroU32::new(42) } else { None }
            }
            pub fn required(x: NonZeroU32) -> NonZeroU32 { x }
        }
        extern "C" {
            fn boom_div(a: i32, b: i32) -> i32;
            fn boom_last_panic() -> *const std::ffi::c_char;
        }
        pub fn nested() -> i32 { unsafe { boom_div(1, 0); } 42 }
        pub fn diagnostic() -> *const std::ffi::c_char {
            unsafe { boom_div(1, 0); boom_last_panic() }
        }
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) { std::panic::panic_any(Bomb); }
        }
        pub fn explode() -> i32 { std::panic::panic_any(Bomb) }
        "#,
    )
    .unwrap();
    std::fs::write(
        boom.join("build.rs"),
        r#"fn main() {
            println!("cargo:rerun-if-changed=src/lib.rs");
            let path = "build-count";
            let mut count = std::fs::read_to_string(path).unwrap_or_default();
            count.push('x');
            std::fs::write(path, count).unwrap();
        }"#,
    )
    .unwrap();

    rig().current_dir(root).arg("init").assert().success();
    rig()
        .current_dir(root)
        .env("CARGO_PROFILE_RELEASE_PANIC", "abort")
        .args(["add", "--rust", "path:vendor/boom"])
        .assert()
        .success();
    rig()
        .current_dir(root)
        .env("CARGO_PROFILE_RELEASE_PANIC", "abort")
        .arg("sync")
        .assert()
        .success();
    assert_eq!(
        std::fs::read_to_string(boom.join("build-count")).unwrap(),
        "x"
    );

    let main_c = root.join("main.c");
    std::fs::write(
        &main_c,
        concat!(
            "#include <stdio.h>\n#include <string.h>\n#include \"boom_ffi.h\"\n",
            "int main(void) {\n",
            "  int ok = boom_div(84, 2);\n",
            "  const char *after_ok = boom_last_panic();\n",
            "  int bad = boom_div(1, 0);\n",
            "  const char *after_bad = boom_last_panic();\n",
            "  printf(\"%d %d|%s|%s\\n\", ok, bad, after_ok ? after_ok : \"(null)\", after_bad ? after_bad : \"(null)\");\n",
            "  if (boom_explode() != 0 || !boom_last_panic()) return 1;\n",
            "  if (boom_div(10, 2) != 5 || boom_last_panic()) return 2;\n",
            "  if (boom_nested() != 42 || boom_last_panic()) return 3;\n",
            "  const char *nested = boom_diagnostic();\n",
            "  if (!nested || boom_last_panic() || strcmp(nested, \"divide by zero\")) return 4;\n",
            "  if (boom_api_maybe(0) != 42 || boom_api_maybe(7) != 0) return 5;\n",
            "  if (boom_api_required(0) != 0 || boom_api_required(7) != 7) return 6;\n",
            "  return 0;\n}\n"
        ),
    )
    .unwrap();
    let native = root.join("target/rig/boom");
    let exe = root.join("smoke");
    let cc = std::process::Command::new("cc")
        .arg(&main_c)
        .arg(format!("-I{}", root.join("src/rig_bindings").display()))
        .arg(format!("-L{}", native.display()))
        .arg("-lboom_ffi")
        .arg(format!("-Wl,-rpath,{}", native.display()))
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "{}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let mut run = std::process::Command::new(&exe);
    with_dll_dir(&mut run, &native);
    let run = run.output().unwrap();
    assert!(
        run.status.success(),
        "panic crossed the C boundary (status {:?}):\n{}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    // 0 alone is ambiguous with a rejected input; `_last_panic` disambiguates.
    assert_eq!(
        String::from_utf8_lossy(&run.stdout).trim(),
        "42 0|(null)|divide by zero"
    );
}
