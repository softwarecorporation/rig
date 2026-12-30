# zig-host-multi

Zig host demo: call **multiple** cargo crates (`rx4` + `sha2`) via rig’s generic C ABI façades.

```bash
cd examples/zig-host-multi
cargo install rigpkg   # or: cargo install --path ../..
rig init
rig add --rust rx4 sha2
zig build run
```

After the first run, use `rig sync` to rebuild the libraries and bindings from the saved manifest. Example output (versions vary):

```text
zig-host-multi: rx4 ABI=2 version=0.9.0
zig-host-multi: sha2 ABI=3 version=0.11.3
```

## Symbols

| Crate | Lib | Symbols |
|-------|-----|---------|
| `rx4` | `rx4_ffi` | `rx4_abi_version`, `rx4_version`, `rx4_name` |
| `sha2` | `sha2_ffi` | `sha2_abi_version`, `sha2_version`, `sha2_name`, `sha2_hash_256`, `sha2_hash_512` |

Both libraries expose the same discovery markers. The generic `rx4` façade reports ABI 1 for markers alone or ABI 2 when the scan finds callable exports. The `sha2` façade adds two hash functions and reports ABI 3.
