use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use tempfile::{TempDir, tempdir};

const MANIFEST: &str = "[host]\nlanguage = \"c\"\n\
    [dependencies.probe]\necosystem = \"c\"\nversion = \"1.2.3\"\nexpose = false\n";

fn fixture() -> TempDir {
    let dir = tempdir().unwrap();
    // Stop manifest discovery before it can reach any ambient project.
    fs::create_dir(dir.path().join(".git")).unwrap();
    dir
}

fn rig(dir: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("rig").unwrap();
    cmd.current_dir(dir.path()).env_remove("RIG_HOST_LANG");
    cmd
}

#[test]
fn check_and_info_propagate_corrupt_lockfile() {
    let dir = fixture();
    fs::write(dir.path().join("rig.toml"), MANIFEST).unwrap();
    fs::write(dir.path().join("rig.lock"), "package = [").unwrap();

    // C has no registry resolver, so even the broken fallback stays offline.
    for args in [
        vec!["check"],
        vec!["check", "--fix"],
        vec!["info", "--c", "probe"],
        vec!["info", "--c", "undeclared"],
    ] {
        rig(&dir)
            .args(args)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("parse rig.lock"))
            .stderr(predicate::str::contains("no central package registry").not())
            .stdout(predicate::str::contains("not found").not());
    }
}

#[test]
fn check_and_info_propagate_invalid_manifest_and_host() {
    let dir = fixture();
    for (manifest, error) in [
        ("[host", "parse rig.toml"),
        ("[host]\nlanguage = \"invalid\"\n", "unknown language"),
    ] {
        fs::write(dir.path().join("rig.toml"), manifest).unwrap();
        for args in [vec!["check"], vec!["info", "--c", "probe"]] {
            rig(&dir)
                .args(args)
                .assert()
                .code(1)
                .stderr(predicate::str::contains(error))
                .stdout(predicate::str::contains("not found").not());
        }
    }
}

#[test]
fn check_without_project_skips_manifest() {
    let dir = fixture();
    // Empty PATH makes the tool probes deterministic on every test host.
    rig(&dir)
        .env("PATH", "")
        .arg("check")
        .assert()
        .code(2)
        .stdout(predicate::str::contains("skip  rig.toml (not found"))
        .stderr(predicate::str::is_empty());
}

#[test]
fn info_without_project_resolves_local_path() {
    let dir = fixture();
    rig(&dir)
        .args(["info", "--c", "path:./vendor/probe"])
        .assert()
        .success()
        .stdout(predicate::str::contains("source:    path:./vendor/probe"));
}

#[test]
fn info_without_lockfile_reports_declared_dependency_from_parent() {
    let dir = fixture();
    fs::write(dir.path().join("rig.toml"), MANIFEST).unwrap();
    let nested = dir.path().join("nested");
    fs::create_dir(&nested).unwrap();
    rig(&dir)
        .current_dir(nested)
        .args(["info", "--c", "probe"])
        .assert()
        .success()
        .stdout(predicate::str::contains("version:    1.2.3"))
        .stdout(predicate::str::contains("locked:").not());
}
