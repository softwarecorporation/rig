# zig-host-rx4

The Zig host reads the crate name, ABI revision and version from the `rx4_ffi` library that rig builds.

```bash
cd examples/zig-host-rx4
cargo install rigpkg   # or: cargo install --path ../.. / --git https://github.com/softwarecorporation/rig
rig init
rig add --rust rx4
zig build run
```

Example output (versions vary):

```text
zig-host-rx4: native rx4 ABI=2 version=0.9.0
```

`rig add` builds a thin `rx4_ffi` cdylib façade (crates.io `rx4` has no `cdylib`),
writes `src/rig_bindings/rx4_bindings.zig` (equilibrium-ffi imports + portable externs),
and patches `build.zig` to link `target/rig/rx4`.

The example uses `rx4_abi_version`, `rx4_version` and `rx4_name`. The generic façade reports ABI 1 for markers alone and ABI 2 when the scan finds callable exports.
