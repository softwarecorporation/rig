use assert_cmd::Command;
use std::fs;
use std::path::Path;

fn rig(root: &Path) -> Command {
    let mut cmd = Command::cargo_bin("rig").unwrap();
    cmd.current_dir(root);
    cmd
}

#[test]
fn disabled_csharp_sync_only_needs_an_unambiguous_project_for_existing_references() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let manifest = root.join("rig.toml");
    let app = root.join("App.csproj");
    let host = "[host]\nlanguage='csharp'\n";
    fs::write(&manifest, host).unwrap();
    rig(root).arg("sync").assert().success();
    fs::write(&app, "<Project>\r\n</Project>\r\n").unwrap();
    fs::write(
        &manifest,
        format!("{host}[dependencies.Lib]\necosystem='csharp'\nversion='1.0'\n"),
    )
    .unwrap();
    rig(root).arg("sync").assert().success();
    fs::write(root.join("Tests.csproj"), "<Project/>").unwrap();
    fs::write(&manifest, host).unwrap();
    rig(root)
        .arg("sync")
        .assert()
        .failure()
        .stderr(predicates::str::contains("[host].manifest"));
    fs::write(&manifest, format!("{host}manifest='App.csproj'\n")).unwrap();
    rig(root).arg("sync").assert().success();
    assert_eq!(
        fs::read_to_string(app).unwrap(),
        "<Project>\r\n</Project>\r\n"
    );
    fs::write(manifest, host).unwrap();
    rig(root).arg("sync").assert().success();
}

#[test]
fn removing_a_disabled_csharp_pin_only_needs_a_project_for_managed_references() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let manifest = root.join("rig.toml");
    let pin = "[host]\nlanguage='csharp'\n[dependencies.Lib]\necosystem='csharp'\nversion='1.0'\n";
    let disabled = format!("{pin}expose=false\n");
    let app = root.join("App.csproj");
    let tests = root.join("Tests.csproj");
    for projects in [false, true] {
        if projects {
            fs::write(&app, "<Project/>").unwrap();
            fs::write(&tests, "<Project/>").unwrap();
        }
        fs::write(&manifest, &disabled).unwrap();
        rig(root).arg("sync").assert().success();
        rig(root).args(["rm", "Lib"]).assert().success();
        assert!(!fs::read_to_string(&manifest).unwrap().contains("Lib"));
    }
    assert_eq!(fs::read_to_string(&tests).unwrap(), "<Project/>");
    assert_eq!(fs::read_to_string(&app).unwrap(), "<Project/>");

    fs::write(
        &manifest,
        pin.replace("[host]", "[host]\nmanifest='App.csproj'"),
    )
    .unwrap();
    rig(root).arg("sync").assert().success();
    let managed = fs::read_to_string(&app).unwrap();
    assert!(managed.contains("PackageReference"));
    fs::write(&manifest, &disabled).unwrap();
    rig(root)
        .args(["rm", "Lib"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("[host].manifest"));
    assert_eq!(fs::read_to_string(manifest).unwrap(), disabled);
    assert_eq!(fs::read_to_string(app).unwrap(), managed);
}

#[test]
fn removing_a_batch_does_not_resolve_another_removed_project() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let project = root.join("App.csproj");
    fs::write(&project, "<Project>\n</Project>\n").unwrap();
    fs::write(
        root.join("rig.toml"),
        "[host]\nlanguage='csharp'\n[dependencies.A]\necosystem='csharp'\nversion='1.0'\n\
         [dependencies.B]\necosystem='csharp'\npath='B'\n\
         [dependencies.Keep]\necosystem='csharp'\nversion='2.0'\n",
    )
    .unwrap();
    fs::create_dir(root.join("B")).unwrap();
    fs::write(root.join("B/B.csproj"), "<Project/>").unwrap();
    rig(root).arg("sync").assert().success();
    fs::remove_dir_all(root.join("B")).unwrap();
    rig(root).args(["rm", "A", "B"]).assert().success();
    let text = fs::read_to_string(project).unwrap();
    assert_eq!(text.matches("Reference Include=").count(), 1);
    assert!(text.contains("Include=\"Keep\""));
}

#[test]
fn sibling_project_uses_normalized_paths_and_honors_global_disable_on_remove() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tooling");
    fs::create_dir_all(root.join("vendor/Lib")).unwrap();
    fs::create_dir(dir.path().join("src")).unwrap();
    let host = dir.path().join("src/App.csproj");
    fs::write(&host, "<Project>\n</Project>\n").unwrap();
    let manifest = "[host]\nlanguage='csharp'\nmanifest='../src/App.csproj'\n[dependencies.Lib]\necosystem='csharp'\npath='vendor/../vendor/Lib/Lib.csproj'\n[dependencies.Other]\necosystem='csharp'\nversion='1.0'\n";
    fs::write(root.join("rig.toml"), manifest).unwrap();
    rig(&root).arg("sync").assert().success();
    let text = fs::read_to_string(&host).unwrap().replace('\\', "/");
    assert!(
        text.contains("Include=\"../tooling/vendor/Lib/Lib.csproj\""),
        "{text}"
    );
    fs::write(
        root.join("rig.toml"),
        format!("{manifest}[expose]\nenabled=false\n"),
    )
    .unwrap();
    rig(&root).args(["rm", "Lib"]).assert().success();
    assert_eq!(fs::read_to_string(host).unwrap(), "<Project>\n</Project>\n");
}

#[test]
fn sync_expands_an_empty_project_and_preserves_its_attributes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let project = root.join("App.csproj");
    fs::write(
        &project,
        "<?xml version=\"1.0\"?>\r\n<Project Sdk=\"Microsoft.NET.Sdk\" />\r\n",
    )
    .unwrap();
    fs::write(
        root.join("rig.toml"),
        "[host]\nlanguage='csharp'\n[dependencies.Lib]\necosystem='csharp'\nversion='1.0'\n",
    )
    .unwrap();
    for _ in 0..2 {
        rig(root).arg("sync").assert().success();
    }
    let text = fs::read_to_string(project).unwrap();
    assert!(text.contains("<Project Sdk=\"Microsoft.NET.Sdk\">\r\n"));
    assert_eq!(text.matches("PackageReference").count(), 1);
    assert!(text.ends_with("</Project>\r\n"));
}

#[test]
fn sync_inserts_references_inside_the_project_not_in_xml_comments() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let project = root.join("App.csproj");
    fs::write(
        root.join("rig.toml"),
        "[host]\nlanguage='csharp'\n[dependencies.Lib]\necosystem='csharp'\nversion='1.0'\n",
    )
    .unwrap();
    let prefix = "<!-- <Project /> -->\r\n<Project Sdk=\"Microsoft.NET.Sdk\"";
    let suffix = "\r\n<!-- Example closing tag: </Project> -->\r\n<!-- keep me -->\r\n";
    for end in ["></Project>", " />"] {
        fs::write(&project, format!("{prefix}{end}{suffix}")).unwrap();
        rig(root).arg("sync").assert().success();
        let text = fs::read_to_string(&project).unwrap();
        let inside = text
            .strip_prefix(&format!("{prefix}>\r\n"))
            .unwrap()
            .strip_suffix(&format!("</Project>{suffix}"))
            .unwrap();
        assert!(
            inside.contains("<PackageReference Include=\"Lib\""),
            "{text}"
        );
        rig(root).arg("sync").assert().success();
        assert_eq!(fs::read_to_string(&project).unwrap(), text);
    }

    let unclosed = format!("{prefix}>{suffix}");
    fs::write(&project, &unclosed).unwrap();
    rig(root).arg("sync").assert().failure();
    assert_eq!(fs::read_to_string(project).unwrap(), unclosed);
}

#[test]
fn sync_removes_only_owned_dub_entries_when_exposure_is_disabled() {
    for (file, original) in [
        ("dub.json", "{\"dependencies\":{\"keep\":\"~>1\"}}"),
        (
            "dub.sdl",
            "name \"demo\"\ndependency \"keep\" version=\"~>1\"\n",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join(file), original).unwrap();
        for (global, local) in [(true, true), (true, false), (true, true), (false, true)] {
            fs::write(root.join("rig.toml"), format!("[host]\nlanguage='d'\n[expose]\nenabled={global}\n[dependencies.managed]\necosystem='d'\nversion='1.0'\nexpose={local}\n")).unwrap();
            rig(root).arg("sync").assert().success();
            let text = fs::read_to_string(root.join(file)).unwrap();
            assert_eq!(text.contains("managed"), global && local, "{text}");
            assert!(text.contains("keep"));
        }
    }
}

const DUB_PROJECTS: [(&str, &str, &str); 2] = [
    (
        "dub.json",
        ".rig/dub-json.json",
        r#"{"dependencies":{"local":"~>1"}}"#,
    ),
    (
        "dub.sdl",
        ".rig/dub-sdl.json",
        "name \"demo\"\r\ndependency \"local\" version=\"~>1\"\r\n",
    ),
];

#[test]
fn sync_prunes_deleted_dub_pins_but_releases_user_edits() {
    for (file, record, original) in DUB_PROJECTS {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let manifest = root.join("rig.toml");
        let host = root.join(file);
        let record = root.join(record);
        let base = "[host]\nlanguage='d'\n";
        let live = format!("{base}[dependencies.live]\necosystem='d'\nversion='2.0'\n");
        fs::write(&host, original).unwrap();
        fs::write(
            &manifest,
            format!(
                "{live}[dependencies.gone]\necosystem='d'\nversion='1.0'\n\
                 [dependencies.edited]\necosystem='d'\npath='vendor/edited'\n"
            ),
        )
        .unwrap();
        rig(root).arg("sync").assert().success();
        let initial = fs::read_to_string(&host).unwrap();
        assert!(initial.contains("\"gone\"") && initial.contains("vendor/edited"));
        fs::write(&host, initial.replace("vendor/edited", "vendor/custom")).unwrap();

        fs::write(&manifest, live).unwrap();
        rig(root).arg("sync").assert().success();
        let text = fs::read_to_string(&host).unwrap();
        assert!(
            !text.contains("\"gone\"") && text.contains("\"live\""),
            "{text}"
        );
        let owned: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
        assert_eq!(owned.as_object().unwrap().len(), 1);
        assert!(owned.get("live").is_some());

        fs::write(&manifest, base).unwrap();
        rig(root).arg("sync").assert().success();
        let text = fs::read_to_string(&host).unwrap();
        if file == "dub.json" {
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&text).unwrap(),
                serde_json::json!({
                    "dependencies": {"local": "~>1", "edited": {"path": "vendor/custom"}}
                })
            );
        } else {
            assert_eq!(
                text,
                format!("{original}dependency \"edited\" path=\"vendor/custom\"\r\n")
            );
        }
        let ownership = fs::read(&record).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&ownership).unwrap(),
            serde_json::json!({})
        );
        rig(root).arg("sync").assert().success();
        assert_eq!(fs::read_to_string(host).unwrap(), text);
        assert_eq!(fs::read(record).unwrap(), ownership);
    }
}

#[test]
fn dry_run_and_later_conflict_do_not_publish_dub_pruning() {
    for (file, record, original) in DUB_PROJECTS {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let manifest = root.join("rig.toml");
        fs::write(root.join(file), original).unwrap();
        let pins = "[host]\nlanguage='d'\n[dependencies.gone]\necosystem='d'\nversion='1.0'\n";
        fs::write(&manifest, pins).unwrap();
        rig(root).arg("sync").assert().success();
        let state = || [file, record].map(|path| fs::read(root.join(path)).unwrap());
        let before = state();

        fs::write(manifest, pins.replace("gone", "local")).unwrap();
        rig(root).args(["--dry-run", "sync"]).assert().success();
        assert_eq!(state(), before);
        rig(root).arg("sync").assert().failure();
        assert_eq!(state(), before);
    }
}

#[test]
fn removing_a_cargo_pin_after_switching_hosts_updates_cargo_toml() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("Cargo.toml"),
        "[dependencies]\nold = '1'\nkeep = '2'\n",
    )
    .unwrap();
    fs::write(
        root.join("rig.toml"),
        "[host]\nlanguage='c'\n[dependencies.old]\necosystem='cargo'\nversion='1'\n",
    )
    .unwrap();
    rig(root).args(["rm", "old"]).assert().success();
    let text = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(text.contains("keep") && !text.contains("old"), "{text}");
}

#[test]
fn rust_library_sync_preserves_inner_attributes_and_explains_downstream_linkage() {
    if !std::process::Command::new("cc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        eprintln!("skip: cc missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "").unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='host'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::create_dir(root.join("demo")).unwrap();
    fs::write(root.join("demo/demo.c"), "int demo(void) { return 1; }\n").unwrap();
    fs::write(
        root.join("rig.toml"),
        "[host]\nlanguage='rust'\n[dependencies.demo]\necosystem='c'\npath='demo'\n",
    )
    .unwrap();
    let build = root.join("build.rs");
    let original = "fn main() { #![allow(unused_variables)] let unused = 1; }\n";
    fs::write(&build, original).unwrap();

    rig(root).arg("sync").assert().success();
    let patched = fs::read_to_string(&build).unwrap();
    syn::parse_file(&patched).unwrap();
    let link = patched.find("cargo:rustc-link-arg=-rpath").unwrap();
    assert!(patched.find("#![allow(unused_variables)]").unwrap() < link);
    assert!(link < patched.find("let unused").unwrap());
    let binding = fs::read_to_string(root.join("src/rig_bindings/demo.rs")).unwrap();
    assert!(binding.contains("downstream binaries"), "{binding}");
    assert!(binding.contains("their own rpath"), "{binding}");
    assert!(binding.contains("loader search path"), "{binding}");

    rig(root).args(["rm", "demo"]).assert().success();
    assert_eq!(fs::read_to_string(build).unwrap(), original);
}

#[test]
fn dub_conflicts_do_not_overwrite_project_dependencies_or_publish_earlier_edits() {
    for (file, original) in [
        ("dub.json", "{\"dependencies\":{\"z\":\"~>1\"}}"),
        (
            "dub.sdl",
            "name \"demo\"\r\ndependency   \"z\" version=\"~>1\"\r\n",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let host = root.join(file);
        fs::write(&host, original).unwrap();
        fs::write(root.join("rig.toml"), "[host]\nlanguage='d'\n[dependencies.a]\necosystem='d'\nversion='1.0'\n[dependencies.z]\necosystem='d'\nversion='2.0'\n").unwrap();
        rig(root).arg("sync").assert().failure();
        assert_eq!(fs::read_to_string(&host).unwrap(), original);
        rig(root).args(["rm", "a", "z"]).assert().success();
        assert_eq!(fs::read_to_string(host).unwrap(), original);
    }
}

#[test]
fn failed_batch_and_failed_host_save_leave_no_partial_pin() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let host = root.join("App.csproj");
    let manifest = "[host]\nlanguage='csharp'\n";
    let project = "<Project>\n</Project>\n";
    fs::write(root.join("rig.toml"), manifest).unwrap();
    fs::write(&host, project).unwrap();
    fs::create_dir(root.join("Lib")).unwrap();
    fs::write(root.join("Lib/Lib.csproj"), "<Project/>").unwrap();
    rig(root)
        .args(["add", "--csharp", "path:Lib", "path:missing"])
        .assert()
        .failure();
    assert_eq!(fs::read_to_string(&host).unwrap(), project);
    let original = host.metadata().unwrap().permissions();
    let mut permissions = original.clone();
    permissions.set_readonly(true);
    fs::set_permissions(&host, permissions).unwrap();
    rig(root)
        .args(["add", "--csharp", "path:Lib"])
        .assert()
        .failure();
    fs::set_permissions(&host, original).unwrap();
    assert_eq!(fs::read_to_string(&host).unwrap(), project);
    assert_eq!(fs::read_to_string(root.join("rig.toml")).unwrap(), manifest);
    assert!(!root.join("rig.lock").exists());
    rig(root)
        .args(["add", "--csharp", "path:Lib"])
        .assert()
        .success();
}

#[cfg(unix)]
#[test]
fn concurrent_adds_keep_both_pins_and_host_references() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("rig.toml"), "[host]\nlanguage='d'\n").unwrap();
    fs::write(root.join("dub.json"), "{}").unwrap();
    let children = ["one", "two"].map(|name| {
        fs::create_dir(root.join(name)).unwrap();
        std::process::Command::new(env!("CARGO_BIN_EXE_rig"))
            .current_dir(root)
            .args(["add", "--d", &format!("path:{name}")])
            .spawn()
            .unwrap()
    });
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    for file in ["rig.toml", "rig.lock", "dub.json"] {
        let text = fs::read_to_string(root.join(file)).unwrap();
        assert!(
            text.contains("one") && text.contains("two"),
            "{file}: {text}"
        );
    }
}
