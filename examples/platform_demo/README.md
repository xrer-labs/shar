# Platform Demo

This demo shows how a hosting platform can embed SHAR as a Rust library to run a user WASM function with policy and audit checks.

## Build user WASM

From the repository root:

```powershell
rustup target add wasm32-wasip1
cargo build --manifest-path examples/platform_demo/apps/echo/Cargo.toml --target wasm32-wasip1 --release
Copy-Item examples/platform_demo/apps/echo/target/wasm32-wasip1/release/echo.wasm examples/platform_demo/apps/echo/app.wasm -Force
```

If your machine has multiple Rust installations in `PATH`, pin `RUSTC` to your rustup toolchain:

```powershell
cmd /c "set \"RUSTC=%USERPROFILE%\.rustup\toolchains\stable-x86_64-pc-windows-msvc\bin\rustc.exe\" && %USERPROFILE%\.cargo\bin\cargo.exe build --manifest-path examples/platform_demo/apps/echo/Cargo.toml --target wasm32-wasip1 --release"
```

## Run platform runtime demo

From the repository root:

```powershell
cargo run --example platform_demo
```

Pinned-toolchain variant:

```powershell
cmd /c "set \"RUSTC=%USERPROFILE%\.rustup\toolchains\stable-x86_64-pc-windows-msvc\bin\rustc.exe\" && %USERPROFILE%\.cargo\bin\cargo.exe run --example platform_demo"
```

Expected behavior:

- Runs the same request twice through SHAR library API.
- Prints response, `run_hash`, and violations count for both runs.
- Asserts deterministic response + hash equality.
