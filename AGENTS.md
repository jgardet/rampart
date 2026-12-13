# Rampart

Rust workspace: OIDC identity provider. Crates: `cli` (binary `rampart`), `core`, `store`, `web`, `oidc`, `admin`.

## Build & test (this machine, Windows)

The native Rust toolchain is currently `stable-x86_64-pc-windows-msvc`; `/c/msys64` is absent.
Because `openssl = { features = ["vendored"] }` in `crates/oidc` compiles OpenSSL from source,
use the Linux Docker toolchain for normal verification rather than the native Windows toolchain:

```sh
MSYS_NO_PATHCONV=1 docker run --rm \
  -v /c/Work/research/rampart:/src -w /src \
  -v rampart-cargo-registry:/usr/local/cargo/registry \
  -v rampart-target-linux:/src/target \
  rust:bookworm sh -c 'cargo test --workspace'
```

The named volumes keep the cargo cache and Linux target directory out of the Windows `target/`.
A cold build is slow because OpenSSL is compiled from C; incremental test runs are much faster.
After roles/groups, token exchange and CORS the workspace has 84 tests.

For a scan/debug binary:

```sh
MSYS_NO_PATHCONV=1 docker run --rm \
  -v /c/Work/research/rampart:/src -w /src \
  -v rampart-cargo-registry:/usr/local/cargo/registry \
  -v rampart-target-linux:/src/target \
  rust:bookworm cargo build --bin rampart
```

The Linux binary is then `/target/debug/rampart` inside the `rampart-target-linux` volume.
