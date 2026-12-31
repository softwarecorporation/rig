use crate::cli::commands::RemoveArgs;
use crate::cli::globals::Globals;
use crate::expose;
use crate::manifest;
use crate::util::{self, edit};
use anyhow::{Result, bail};
use std::collections::BTreeMap;

pub fn run(args: &RemoveArgs, g: &Globals) -> Result<u8> {
    if args.packages.is_empty() {
        bail!("no packages specified");
    }
    manifest::lock::transaction(g.dry_run, || remove(args, g))
}

fn remove(args: &RemoveArgs, g: &Globals) -> Result<u8> {
    let mut ctx = util::load_ctx(g, true)?;
    let mut removed_deps = BTreeMap::new();
    for name in &args.packages {
        let Some((name, removed)) = ctx.manifest.dependencies.remove_entry(name) else {
            eprintln!("warn: {name} not in rig.toml");
            continue;
        };
        if g.dry_run {
            println!("would remove {name}");
            continue;
        }
        ctx.lock.remove(&name);
        removed_deps.insert(name, removed);
    }
    // Aggregate host references must see only the dependencies that will remain.
    for (name, removed) in &removed_deps {
        if removed.ecosystem == "cargo" {
            edit::cargo_remove_dep(&ctx.root.join("Cargo.toml"), name)?;
        }
        expose::remove_artifacts(&ctx, name, &removed.ecosystem, &removed_deps)?;
        println!("removed {name}");
    }
    if !g.dry_run {
        manifest::save_manifest(&ctx.manifest_path, &ctx.manifest)?;
        ctx.lock.save(&ctx.lock_path)?;
        expose::resync_all(&ctx)?;
    }
    Ok(0)
}
