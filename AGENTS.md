# Rampart

Rust workspace: OIDC identity provider. Crates: `cli` (binary `rampart`), `core`, `store`, `web`, `oidc`, `admin`.

## Build & test (this machine, Windows)

The active Rust toolchain is `stable-x86_64-pc-windows-msvc`; Visual Studio C++ build tools are
available. On Windows, Rampart uses Schannel through `native-tls`, and `webauthn-rs` 0.6 uses
RustCrypto, so the normal Windows build does **not** compile vendored OpenSSL.

For native Windows verification:

```sh
cargo test --workspace
```

The workspace currently has 71 tests. A cold build is dominated by ordinary Rust dependencies;
incremental test runs are much faster.

OpenSSL is still vendored for Linux/other Unix `native-tls` builds so those binaries do not need a
runtime `libssl`. A Linux Docker toolchain is the useful cross-check for that configuration:

```sh
MSYS_NO_PATHCONV=1 docker run --rm \
  -v /c/Work/research/rampart:/src -w /src \
  -v rampart-cargo-registry:/usr/local/cargo/registry \
  -v rampart-target-linux:/src/target \
  rust:bookworm sh -c 'cargo test --workspace'
```

The named volumes keep the cargo cache and Linux target directory out of the Windows `target/`.
