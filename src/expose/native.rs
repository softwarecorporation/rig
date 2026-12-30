//! Build cargo cdylib façades (or passthrough upstream cdylibs) into `target/rig/<pkg>/`.

use super::shim::{self, ShimArtifacts};
use crate::manifest::Dependency;
use crate::resolve::ResolvedPackage;
use crate::util::AppCtx;
use anyhow::{Context, Result, bail};
use std::process::Command;

pub struct NativeBuild {
    pub artifacts: ShimArtifacts,
    pub lib_path: std::path::PathBuf,
}

/// Build the release library and install it into the native output directory.
pub fn build_cargo_cdylib(
    ctx: &AppCtx,
    name: &str,
    resolved: Option<&ResolvedPackage>,
    dep: &Dependency,
) -> Result<NativeBuild> {
    let artifacts = shim::ensure_shim(ctx, name, resolved, dep)?;
    // Each transaction stages a fresh shim. Keep dependency builds across syncs.
    let target_dir = ctx
        .root
        .join(&ctx.manifest.expose.cache)
        .join("cargo")
        .join(name);
    let mut cargo = Command::new("cargo");
    cargo
        .args(["rustc", "--lib"])
        .arg("--release")
        .arg("--target-dir")
        .arg(&target_dir)
        .arg("--manifest-path")
        .arg(artifacts.shim_dir.join("Cargo.toml"))
        .current_dir(&artifacts.shim_dir);
    if !artifacts.passthrough {
        // The generated guard must also be able to catch panics in dependencies.
        cargo.env("CARGO_PROFILE_RELEASE_PANIC", "unwind");
    }
    // Mach-O consumers must not record the ephemeral build path as a dependency.
    #[cfg(target_os = "macos")]
    cargo.args(["--", "-C"]).arg(format!(
        "link-arg=-Wl,-install_name,@rpath/lib{}.dylib",
        artifacts.lib_name
    ));
    let status = cargo.status().context("spawn cargo build for rig shim")?;
    if !status.success() {
        bail!(
            "cargo build failed for shim {} (status {status})",
            artifacts.shim_dir.display()
        );
    }
    let staged = shim::install_artifacts(&artifacts, &target_dir)?;
    let lib_path = shim::native_out_dir(ctx, name).join(staged.file_name().unwrap());
    Ok(NativeBuild {
        artifacts,
        lib_path,
    })
}
