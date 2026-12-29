use assert_cmd::Command;
use std::fs;
use std::path::Path;

fn rig(root: &Path) -> Command {
    let mut cmd = Command::cargo_bin("rig").unwrap();
    cmd.current_dir(root);
    cmd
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
