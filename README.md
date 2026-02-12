## SHAR Execution Model
SHAR provides "isolation of execution without virtualization, enforced at the behavior level rather than the OS level."
It is a host policy layer in front of a WASI/WASIX runtime.
All guest-visible capabilities are derived from an explicit policy and denied by default.
SHAR controls host interactions (filesystem, env, networking) and records them as audit events.
SHAR is not Docker/containers: it does not rely on Linux namespaces, cgroups, or container image semantics.
SHAR is not a virtual machine: it does not emulate hardware, run a guest kernel, or create VM boundaries.
SHAR is not a WASM runtime: it does not replace wasmtime/wasmer/wasmedge execution engines.
The runtime is replaceable; policy enforcement and audit behavior are the stable contract.