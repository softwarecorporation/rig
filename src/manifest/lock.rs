use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

// Exposure runs synchronously, including helpers that only receive a file path.
// Let subsequent packages see pending edits without publishing them to host tools.
thread_local! {
    static PENDING: RefCell<Option<Pending>> = const { RefCell::new(None) };
}

#[derive(Default)]
struct Pending {
    inputs: BTreeMap<PathBuf, Option<String>>,
    dirs: BTreeMap<PathBuf, TempDir>,
    removed: BTreeSet<PathBuf>,
}

impl Pending {
    // Staging beside the destination keeps renames on one volume, even for a
    // shared native output directory outside the host checkout.
    fn dir(&mut self, parent: &Path) -> io::Result<PathBuf> {
        if let std::collections::btree_map::Entry::Vacant(entry) = self.dirs.entry(parent.into()) {
            let dir = tempfile::Builder::new()
                .prefix(".rig-save-")
                .tempdir_in(parent)?;
            fs::create_dir(dir.path().join("new"))?;
            fs::create_dir(dir.path().join("old"))?;
            entry.insert(dir);
        }
        Ok(self.dirs[parent].path().join("new"))
    }

    fn staged(&self, path: &Path) -> Option<PathBuf> {
        let dir = self.dirs.get(path.parent()?)?;
        Some(dir.path().join("new").join(path.file_name()?))
    }
}

pub(crate) fn stage_dir(dir: &Path) -> io::Result<PathBuf> {
    PENDING.with_borrow_mut(|pending| match pending {
        Some(files) => files.dir(dir),
        None => Ok(dir.to_owned()),
    })
}

pub(crate) fn stage(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or(ErrorKind::InvalidInput)?;
    Ok(stage_dir(path.parent().ok_or(ErrorKind::InvalidInput)?)?.join(name))
}

pub(crate) fn read(path: &Path) -> io::Result<String> {
    PENDING.with_borrow_mut(|pending| {
        let Some(files) = pending else {
            return fs::read_to_string(path);
        };
        if let Some(staged) = files.staged(path)
            && staged.try_exists()?
        {
            return fs::read_to_string(staged);
        }
        if files.removed.contains(path) {
            return Err(ErrorKind::NotFound.into());
        }
        let input = match files.inputs.entry(path.to_owned()) {
            std::collections::btree_map::Entry::Vacant(entry) => entry.insert(original(path)?),
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
        };
        input.clone().ok_or_else(|| ErrorKind::NotFound.into())
    })
}

pub(crate) fn write(path: &Path, text: String) -> io::Result<()> {
    fs::write(stage(path)?, text)
}

pub(crate) fn remove(path: &Path, directory: bool) -> io::Result<()> {
    PENDING.with_borrow_mut(|pending| {
        let exists = path.try_exists()?;
        if exists && (path.is_symlink() || path.is_dir() != directory) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("unexpected artifact type: {}", path.display()),
            ));
        }
        let delete = if directory {
            fs::remove_dir_all::<&Path>
        } else {
            fs::remove_file::<&Path>
        };
        if let Some(files) = pending {
            if let Some(staged) = files.staged(path)
                && staged.try_exists()?
            {
                delete(&staged)?;
            }
            if exists {
                files.dir(path.parent().ok_or(ErrorKind::InvalidInput)?)?;
                files.removed.insert(path.into());
            }
        } else if exists {
            delete(path)?;
        }
        Ok(())
    })
}

pub(crate) fn entries(dir: &Path) -> io::Result<BTreeSet<PathBuf>> {
    let mut entries = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.path()))
        .collect::<io::Result<BTreeSet<_>>>()?;
    PENDING.with_borrow(|pending| {
        if let Some(files) = pending
            && let Some(work) = files.dirs.get(dir)
        {
            entries.retain(|p| !files.removed.contains(p));
            for entry in fs::read_dir(work.path().join("new"))? {
                entries.insert(dir.join(entry?.file_name()));
            }
        }
        Ok(entries)
    })
}

#[derive(Serialize, Deserialize)]
struct Change {
    path: PathBuf,
    work: PathBuf,
    before: Option<String>,
    after: Option<String>,
}

fn original(path: &Path) -> std::io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

// Keep the bytes in the sibling backup, never in a potentially huge JSON journal.
fn fingerprint(path: &Path) -> Result<Option<String>> {
    ensure!(
        !path.is_symlink(),
        "cannot replace symlink {}",
        path.display()
    );
    if !path.try_exists()? {
        return Ok(None);
    }
    let mut digest = Sha256::new();
    for entry in walkdir::WalkDir::new(path).sort_by_file_name() {
        let entry = entry?;
        let rel = entry
            .path()
            .strip_prefix(path)?
            .as_os_str()
            .as_encoded_bytes();
        digest.update(rel.len().to_le_bytes());
        digest.update(rel);
        if entry.file_type().is_dir() {
            digest.update(b"dir");
        } else if entry.file_type().is_symlink() {
            digest.update(b"link");
            digest.update(fs::read_link(entry.path())?.as_os_str().as_encoded_bytes());
        } else {
            ensure!(
                entry.file_type().is_file(),
                "unsupported artifact: {}",
                entry.path().display()
            );
            digest.update(b"file");
            digest.update(entry.metadata()?.len().to_le_bytes());
            io::copy(&mut File::open(entry.path())?, &mut digest)?;
        }
    }
    Ok(Some(hex::encode(digest.finalize())))
}

impl Change {
    fn slot(&self, which: &str) -> PathBuf {
        self.work.join(which).join(self.path.file_name().unwrap())
    }

    fn publish(&self) -> Result<()> {
        ensure!(
            fingerprint(&self.path)? == self.before,
            "{} changed during save",
            self.path.display()
        );
        if self.before.is_some() {
            if self.after.is_some() && self.path.is_file() {
                fs::copy(&self.path, self.slot("old"))?;
            } else {
                fs::rename(&self.path, self.slot("old"))?;
            }
        }
        if self.after.is_some() {
            fs::rename(self.slot("new"), &self.path)?;
        }
        Ok(())
    }
}

fn recover(journal: &Path) -> Result<()> {
    let Some(text) = original(journal)? else {
        return Ok(());
    };
    let changes: Vec<Change> = serde_json::from_str(&text)?;
    for change in changes.iter().rev() {
        let old = change.slot("old");
        let new = change.slot("new");
        if !old.try_exists()? && (change.before.is_some() || new.try_exists()?) {
            continue;
        }
        let current = fingerprint(&change.path)?;
        if current == change.before {
            continue;
        }
        ensure!(
            (current == change.after || current.is_none()) && fingerprint(&old)? == change.before,
            "{} changed during interrupted save; check {}",
            change.path.display(),
            journal.display()
        );
        if current.is_some() {
            fs::rename(&change.path, new)?;
        }
        if change.before.is_some() {
            fs::rename(old, &change.path)?;
        }
    }
    fs::remove_file(journal)?;
    for change in changes {
        let _ = fs::remove_dir_all(change.work);
    }
    Ok(())
}

fn commit(root: &Path, journal: &Path, files: Pending) -> Result<()> {
    let mut changes = Vec::new();
    let mut paths = files.removed.clone();
    for (parent, work) in &files.dirs {
        for entry in fs::read_dir(work.path().join("new"))? {
            paths.insert(parent.join(entry?.file_name()));
        }
    }
    for path in paths {
        let staged = files.staged(&path).context("missing staging directory")?;
        let before = fingerprint(&path)?;
        let after = fingerprint(&staged)?;
        if before == after {
            continue;
        }
        if before.is_some() {
            let meta = path.metadata()?;
            ensure!(
                !meta.permissions().readonly(),
                "{} is read-only",
                path.display()
            );
            if after.is_some() {
                ensure!(
                    path.is_dir() == staged.is_dir(),
                    "unexpected artifact type: {}",
                    path.display()
                );
                fs::set_permissions(&staged, meta.permissions())?;
            }
        }
        if staged.is_file() {
            File::options().write(true).open(&staged)?.sync_all()?;
        }
        let work = files.dirs[path.parent().unwrap()].path().to_owned();
        changes.push(Change {
            path,
            work,
            before,
            after,
        });
    }
    for (path, input) in &files.inputs {
        ensure!(
            original(path)? == *input,
            "{} changed during transaction",
            path.display()
        );
    }
    if changes.is_empty() {
        return Ok(());
    }
    // Publish the two pins before any corresponding host references.
    changes.sort_by_key(|c| {
        c.path != root.join(super::MANIFEST_FILE) && c.path != root.join(super::LOCK_FILE)
    });
    let mut undo = tempfile::NamedTempFile::new_in(journal.parent().unwrap())?;
    serde_json::to_writer(&mut undo, &changes)?;
    undo.flush()?;
    undo.as_file().sync_all()?;
    undo.persist_noclobber(journal)?;
    let result = changes
        .iter()
        .try_for_each(|c| {
            c.publish()
                .with_context(|| format!("write {}", c.path.display()))
        })
        .and_then(|()| Ok(fs::remove_file(journal)?));
    if result.is_err()
        && let Err(error) = recover(journal)
    {
        for work in files.dirs.into_values() {
            let _ = work.keep();
        }
        return Err(error);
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
    PENDING.set(Some(Pending::default()));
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
    let native = dir.path().join("native");
    fs::create_dir(&native).unwrap();
    fs::write(native.join("lib"), [0, 255]).unwrap();
    fs::write(&manifest, "before").unwrap();
    fs::write(&host, "before").unwrap();
    let mut pending = Pending::default();
    let stage = pending.dir(dir.path()).unwrap();
    let changes = [&manifest, &lock, &native, &host].map(|path| {
        let staged = stage.join(path.file_name().unwrap());
        if path != &native {
            fs::write(&staged, "after").unwrap();
        }
        Change {
            path: path.clone(),
            work: stage.parent().unwrap().into(),
            before: fingerprint(path).unwrap(),
            after: fingerprint(&staged).unwrap(),
        }
    });
    fs::write(&journal, serde_json::to_string(&changes).unwrap()).unwrap();
    for change in &changes[..3] {
        change.publish().unwrap();
    }
    assert!(!native.exists());
    recover(&journal).unwrap();
    recover(&journal).unwrap();
    assert_eq!(fs::read_to_string(manifest).unwrap(), "before");
    assert!(!lock.exists());
    assert_eq!(fs::read(native.join("lib")).unwrap(), [0, 255]);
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
        let text = read(path).with_context(|| format!("read {}", path.display()))?;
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
