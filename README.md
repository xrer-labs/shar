# SHAR

**Isolation of execution without virtualization, enforced at the behavior level
rather than the OS level.**

**[Documentation →](https://xrer.space/shar)**

SHAR is a host policy layer that sits in front of a WASI/WASIX runtime. Every
capability a guest module can exercise — filesystem access, environment
variables, network, resource limits — is derived from an explicit `policy.toml`.
If it's not in the policy, it's denied. No exceptions.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                          shar run <app_dir>                     │
└──────────────────────────────┬──────────────────────────────────┘
                               │
                    ┌──────────▼──────────┐
                    │   policy.toml        │  ← parsed & validated
                    │   app.wasm           │  ← sha256-hashed
                    │   shar.sig (opt)     │  ← ed25519 verified
                    └──────────┬──────────┘
                               │
          ┌────────────────────▼────────────────────┐
          │             SHAR Runner                  │
          │                                          │
          │  ┌──────────┐     ┌──────────────────┐  │
          │  │  Policy   │────▶│  WASI ctx builder │  │
          │  │  engine   │     │  (fs / env / net) │  │
          │  └──────────┘     └────────┬─────────┘  │
          │                            │             │
          │  ┌─────────────────────────▼──────────┐  │
          │  │         wasmtime engine             │  │
          │  │  (preview1 core | preview2 component│  │
          │  │   fuel limit | epoch wall-time)     │  │
          │  └─────────────────────────┬──────────┘  │
          │                            │             │
          │  ┌─────────────────────────▼──────────┐  │
          │  │         Audit log (JSONL)           │  │
          │  │  start → stdout/stderr → exit       │  │
          │  └────────────────────────────────────┘  │
          └─────────────────────────────────────────┘
                               │
                       stdout: JSONL audit stream
```

---

## Quickstart

```bash
cargo install --path .
```

An app dir needs exactly two files:

```
my-app/
  policy.toml   ← capability declarations
  app.wasm      ← your wasm module
```

Run it:

```bash
shar run my-app/
```

Output is a JSONL audit stream on stdout.

---

## policy.toml

```toml
# Filesystem — paths relative to the app dir
fs_read  = ["data", "config"]
fs_write = ["tmp"]

# Environment variables the guest is allowed to read
env = ["HOME", "LANG"]

# Network — deny by default
[net]
outbound = "allow"
allow    = ["api.example.com:443", "*.cdn.example.com:443"]

# Resource limits
[limits]
memory_mb        = 128
fuel             = 5_000_000   # wasm instructions
wall_time_ms     = 3_000
max_output_bytes = 524_288
```

Everything not listed is denied at the host level before the guest even runs. No
syscall filtering, no kernel tricks — the capability simply doesn't exist in the
WASI context.

---

## Audit log

Every `shar run` writes a JSONL audit stream to stdout. Pipe it anywhere.

```
$ shar run my-app/ | jq .
```

```jsonl
{"event":"start","run_hash":"e3b0c44298fc1c14...","app_dir":"my-app","wasm":"my-app/app.wasm","wasi_mode":"preview1","signature":"absent"}
{"event":"stdout","run_hash":"e3b0c44298fc1c14...","line":"processing batch 1"}
{"event":"stdout","run_hash":"e3b0c44298fc1c14...","line":"processing batch 2"}
{"event":"policy_denied","run_hash":"e3b0c44298fc1c14...","capability":"env","detail":"requested environment variable is unavailable: SECRET_KEY"}
{"event":"exit","run_hash":"e3b0c44298fc1c14...","code":0}
```

If a limit is hit:

```jsonl
{"event":"start","run_hash":"a4f2...","app_dir":"my-app","wasm":"my-app/app.wasm","wasi_mode":"preview1","signature":"absent"}
{"event":"limit_hit","run_hash":"a4f2...","kind":"fuel"}
{"event":"exit","run_hash":"a4f2...","code":1}
```

Every event carries `run_hash` — SHA-256 of `(wasm bytes ‖ policy bytes)` — so
the log is self-describing and tamper-evident.

---

## CLI reference

```
shar run    <app_dir> [--require-signature --pub <ed25519_pub>]
shar sign   <app_dir> --key <ed25519_priv>
shar verify <app_dir> --pub <ed25519_pub>
shar oci    run <bundle_dir>
```

**Signing workflow:**

```bash
# Generate key pair (any ed25519 tool works)
openssl genpkey -algorithm ed25519 -out priv.pem
openssl pkey -in priv.pem -pubout -out pub.pem

# Sign the app dir (writes shar.sig)
shar sign my-app/ --key priv.pem

# Run with signature enforcement
shar run my-app/ --require-signature --pub pub.pem
```

---

## Why not X?

### wasmtime / wasmer directly

You get execution, not policy. The host has full ambient authority. There's no
audit trail, no deny-by-default for env/fs/net, no resource budget. You'd have
to wire all that yourself — and audit it. SHAR is that wiring, done once,
tested, and with a stable output contract.

### extism

Extism is a plugin system: the host embeds plugins and calls them. SHAR runs
standalone WASI binaries with an external policy file. Different threat model —
Extism assumes you trust the plugin author, SHAR assumes you don't.

### deno_core

Deno's sandboxing is JS-first. The security boundary is built around V8 and
Deno's own permission flags. If you're not running JS/TS, you're on your own.
SHAR is language-agnostic — anything that compiles to WASI works.

### Docker / containers

Containers isolate using Linux namespaces and cgroups. You need a Linux kernel,
a container daemon, and an image. SHAR needs none of that. It runs on any host
wasmtime supports, has no image format, and starts in milliseconds. The
tradeoff: containers can run arbitrary native binaries; SHAR only runs WASI.

### Policy-enforcement-level isolation (seccomp, AppArmor)

These operate at syscall level — they're a last line of defense, not a design
contract. The policy is implicit (deny specific syscalls), brittle (syscall
numbers change), and produces no structured audit log. SHAR's policy is
explicit, versioned, human-readable, and the audit output is machine-parseable
JSONL.

---

## Building

```bash
cargo build --release
cargo test
```

Requires Rust stable (1.75+). No C deps beyond what wasmtime pulls in.

---

## License

Apache-2.0
