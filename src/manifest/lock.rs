use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

// Exposure runs synchronously, including helpers that only receive a file path.
// Let subsequent packages see pending edits without publishing them to host tools.
thread_local! {
    static PENDING: RefCell<Option<BTreeMap<PathBuf, String>>> = const { RefCell::new(None) };
}

pub(crate) fn read(path: &Path) -> std::io::Result<String> {
    PENDING
        .with_borrow(|pending| pending.as_ref()?.get(path).cloned())
        .map_or_else(|| fs::read_to_string(path), Ok)
}

pub(crate) fn write(path: &Path, text: String) -> std::io::Result<()> {
    PENDING.with_borrow_mut(|pending| {
        if let Some(files) = pending {
            files.insert(path.to_owned(), text);
            Ok(())
        } else {
            fs::write(path, text)
        }
    })
}

#[derive(Serialize, Deserialize)]
struct Change {
    path: PathBuf,
    before: Option<String>,
    after: String,
}

fn original(path: &Path) -> std::io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn replace(path: &Path, text: &str) -> Result<()> {
    let tmp = path.with_file_name(format!(".rig-save-{}", std::process::id()));
    let mut file = File::create_new(&tmp)?;
    let result = (|| {
        if let Ok(meta) = path.metadata() {
            ensure!(
                !meta.permissions().readonly(),
                "{} is read-only",
                path.display()
            );
            file.set_permissions(meta.permissions())?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn recover(journal: &Path) -> Result<()> {
    let Some(text) = original(journal)? else {
        return Ok(());
    };
    let changes: Vec<Change> = serde_json::from_str(&text)?;
    for change in changes.into_iter().rev() {
        let current = original(&change.path)?;
        if current == change.before {
            continue;
        }
        ensure!(
            current.as_ref() == Some(&change.after),
            "{} changed during interrupted save; check {}",
            change.path.display(),
            journal.display()
        );
        match change.before {
            Some(text) => replace(&change.path, &text)?,
            None => fs::remove_file(change.path)?,
        }
    }
    fs::remove_file(journal)?;
    Ok(())
}

fn commit(root: &Path, journal: &Path, files: BTreeMap<PathBuf, String>) -> Result<()> {
    let mut changes = Vec::new();
    for (path, after) in files {
        let before = original(&path).with_context(|| format!("read {}", path.display()))?;
        if before.as_ref() != Some(&after) {
            ensure!(
                !path.is_symlink(),
                "cannot atomically replace symlink {}",
                path.display()
            );
            changes.push(Change {
                path,
                before,
                after,
            });
        }
    }
    if changes.is_empty() {
        return Ok(());
    }
    // Publish the two pins before any corresponding host references.
    changes.sort_by_key(|c| {
        c.path != root.join(super::MANIFEST_FILE) && c.path != root.join(super::LOCK_FILE)
    });
    replace(journal, &serde_json::to_string(&changes)?)?;
    let result = changes
        .iter()
        .try_for_each(|c| {
            replace(&c.path, &c.after).with_context(|| format!("write {}", c.path.display()))
        })
        .and_then(|()| Ok(fs::remove_file(journal)?));
    if result.is_err() {
        recover(journal)?;
    }
    result
}

/// Serialize before loading either input. Keep recovery data outside the checkout:
/// a repository must not be able to supply its own list of files to restore.
pub(crate) fn transaction(dry_run: bool, run: impl FnOnce() -> Result<u8>) -> Result<u8> {
    if dry_run {
        return run();
    }
    let manifest = super::find_manifest(&std::env::current_dir()?)
        .context("no rig.toml found — run `rig init` first")?;
    let root = manifest.parent().context("manifest directory")?;
    let key = hex::encode(Sha256::digest(root.as_os_str().as_encoded_bytes()));
    let state = dirs::data_local_dir()
        .context("no local data directory")?
        .join("rig/transactions")
        .join(key);
    let mut directory = fs::DirBuilder::new();
    directory.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directory.mode(0o700);
    }
    directory.create(&state)?;
    let mut options = File::options();
    options.write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    let _guard = options.open(state.join("lock"))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // File::lock requires Rust 1.89; the project's MSRV is 1.88.
        unsafe extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        const LOCK_EX: i32 = 2;
        // SAFETY: the file stays open through recovery, loading and commit.
        if unsafe { flock(_guard.as_raw_fd(), LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let journal = state.join("undo.json");
    recover(&journal)?;
    PENDING.set(Some(BTreeMap::new()));
    let result = run();
    let files = PENDING.take().context("missing pending edits")?;
    let status = result?;
    commit(root, &journal, files)?;
    Ok(status)
}

#[test]
fn interrupted_publication_restores_only_published_files() {
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("undo.json");
    let manifest = dir.path().join("rig.toml");
    let lock = dir.path().join("rig.lock");
    let host = dir.path().join("build.rs");
    fs::write(&manifest, "after").unwrap();
    fs::write(&lock, "after").unwrap();
    fs::write(&host, "before").unwrap();
    let changes = [&manifest, &lock, &host].map(|path| Change {
        path: path.clone(),
        before: (path != &lock).then(|| "before".into()),
        after: "after".into(),
    });
    fs::write(&journal, serde_json::to_string(&changes).unwrap()).unwrap();
    recover(&journal).unwrap();
    recover(&journal).unwrap();
    assert_eq!(fs::read_to_string(manifest).unwrap(), "before");
    assert!(!lock.exists());
    assert_eq!(fs::read_to_string(host).unwrap(), "before");
    assert!(!journal.exists());
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Lockfile {
    #[serde(default = "one")]
    pub schema_version: u32,
    #[serde(default)]
    pub package: Vec<LockedPackage>,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedPackage {
    pub name: String,
    pub ecosystem: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub features: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expose_consumer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expose_out: Option<String>,
}

impl Lockfile {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        toml::from_str(&text).context("parse rig.lock")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).context("serialize rig.lock")?;
        let header = "# This file is automatically @generated by rig.\n# It is not intended for manual editing.\n";
        write(path, format!("{header}{text}"))
            .with_context(|| format!("write {}", path.display()))?;
        Ok(())
    }

    pub fn upsert(&mut self, pkg: LockedPackage) {
        if let Some(existing) = self.package.iter_mut().find(|p| p.name == pkg.name) {
            *existing = pkg;
        } else {
            self.package.push(pkg);
        }
        self.package.sort_by(|a, b| a.name.cmp(&b.name));
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.package.len();
        self.package.retain(|p| p.name != name);
        before != self.package.len()
    }
}
