use crate::cli::commands::RemoveArgs;
use crate::cli::globals::Globals;
use crate::expose;
use crate::manifest;
use crate::util::{self, edit};
use anyhow::{Result, bail};

pub fn run(args: &RemoveArgs, g: &Globals) -> Result<u8> {
    if args.packages.is_empty() {
        bail!("no packages specified");
    }
    manifest::lock::transaction(g.dry_run, || remove(args, g))
}

fn remove(args: &RemoveArgs, g: &Globals) -> Result<u8> {
    let mut ctx = util::load_ctx(g, true)?;
    for name in &args.packages {
        let Some(removed) = ctx.manifest.dependencies.remove(name) else {
            eprintln!("warn: {name} not in rig.toml");
            continue;
        };
        if g.dry_run {
            println!("would remove {name}");
            continue;
        }
        ctx.lock.remove(name);
        if removed.ecosystem == "cargo" && ctx.host.language == crate::detect::Language::Rust {
            edit::cargo_remove_dep(&ctx.root.join("Cargo.toml"), name)?;
        }
        expose::remove_artifacts(&ctx, name, &removed.ecosystem, Some(&removed))?;
        println!("removed {name}");
    }
    if !g.dry_run {
        manifest::save_manifest(&ctx.manifest_path, &ctx.manifest)?;
        ctx.lock.save(&ctx.lock_path)?;
        expose::resync_all(&ctx)?;
    }
    Ok(0)
}
