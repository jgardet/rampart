# Rampart

Rust workspace: OIDC identity provider. Crates: `cli` (binary `rampart`), `core`, `store`, `web`, `oidc`, `admin`.

## Build & test (this machine, Windows)

Toolchain: rustup `stable-x86_64-pc-windows-gnu`. A C toolchain is required because
`openssl = { features = ["vendored"] }` in `crates/oidc` compiles OpenSSL from source,
and `windows-sys` needs `dlltool`.

MSYS2 was installed via winget (`MSYS2.MSYS2`) with packages:
`mingw-w64-x86_64-toolchain`, `mingw-w64-x86_64-make`, `perl`.

`make` is provided as a copy of `mingw32-make.exe` at `C:\msys64\mingw64\bin\make.exe`
(openssl-src invokes `make` on windows-gnu).

Git's bundled perl lacks `Locale::Maketext::Simple`, so MSYS2 perl must come first on PATH.

Commands:

```sh
export PATH="/c/msys64/mingw64/bin:/c/msys64/usr/bin:$PATH"
cargo build --workspace   # ~18 min cold (OpenSSL C build)
cargo test --workspace    # 30 tests
```

Debug binary: `target/debug/rampart.exe` (large; slow first launch).
