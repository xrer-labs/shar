use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use bytes::{Bytes, BytesMut};
use wasmtime::component::{Component, Linker as ComponentLinker};
use wasmtime::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, Trap};
use wasmtime_wasi::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::preview1;
use wasmtime_wasi::preview1::WasiP1Ctx;
use wasmtime_wasi::{
    DirPerms, FilePerms, HostOutputStream, I32Exit, ResourceTable, StdoutStream, Subscribe,
    WasiCtx, WasiCtxBuilder, WasiView,
};

use crate::audit::{AuditEvent, AuditLog};
use crate::hash::compute_run_hash;
use crate::policy::{Limits, NetOutbound, NetPolicy, Policy};
use crate::signature::{verify_for_run, VerificationOptions};

const POLICY_FILE: &str = "policy.toml";
const APP_FILE: &str = "app.wasm";
const SHAR_VERSION: &str = env!("CARGO_PKG_VERSION");
const PREVIEW2_RUN_INTERFACE: &str = "wasi:cli/run@0.2.0";

struct PreopenSpec<'a> {
    capability: &'a str,
    dir_perms: DirPerms,
    file_perms: FilePerms,
}

#[derive(Clone)]
struct OutputPipe {
    limit: usize,
    state: Arc<Mutex<StreamingOutputState>>,
}

struct StreamingOutputState {
    buffer: BytesMut,
    written: usize,
    hit: bool,
    log: Arc<Mutex<AuditLog>>,
    run_hash: String,
    is_stdout: bool,
    last_newline_idx: usize,
}

impl OutputPipe {
    fn new(
        limit: Option<usize>,
        log: Arc<Mutex<AuditLog>>,
        run_hash: String,
        is_stdout: bool,
    ) -> Self {
        Self {
            limit: limit.unwrap_or(usize::MAX),
            state: Arc::new(Mutex::new(StreamingOutputState {
                buffer: BytesMut::new(),
                written: 0,
                hit: false,
                log,
                run_hash,
                is_stdout,
                last_newline_idx: 0,
            })),
        }
    }

    fn contents(&self) -> Vec<u8> {
        self.state.lock().unwrap().buffer.clone().freeze().to_vec()
    }

    fn limit_hit(&self) -> bool {
        self.state.lock().unwrap().hit
    }

    fn flush_remaining(&self) {
        let mut state = self.state.lock().unwrap();
        let start = state.last_newline_idx;
        if start < state.buffer.len() {
            let mut line = String::from_utf8_lossy(&state.buffer[start..]).to_string();
            if line.ends_with('\r') {
                line.pop();
            }
            if !line.is_empty() {
                let event = if state.is_stdout {
                    AuditEvent::Stdout {
                        run_hash: state.run_hash.clone(),
                        line,
                    }
                } else {
                    AuditEvent::Stderr {
                        run_hash: state.run_hash.clone(),
                        line,
                    }
                };
                let _ = state.log.lock().unwrap().push(event);
            }
            state.last_newline_idx = state.buffer.len();
        }
    }
}

impl StdoutStream for OutputPipe {
    fn stream(&self) -> Box<dyn HostOutputStream> {
        Box::new(StreamingOutputStream {
            limit: self.limit,
            state: Arc::clone(&self.state),
        })
    }

    fn isatty(&self) -> bool {
        false
    }
}

struct StreamingOutputStream {
    limit: usize,
    state: Arc<Mutex<StreamingOutputState>>,
}

impl HostOutputStream for StreamingOutputStream {
    fn write(&mut self, bytes: Bytes) -> Result<(), wasmtime_wasi::StreamError> {
        let mut state = self.state.lock().unwrap();
        if state.hit {
            return Ok(());
        }
        let remaining = self.limit - state.written;
        let chunk = if bytes.len() > remaining {
            state.hit = true;
            &bytes[..remaining]
        } else {
            bytes.as_ref()
        };
        state.written += chunk.len();
        let start_idx = state.buffer.len();
        state.buffer.extend_from_slice(chunk);

        let mut idx = start_idx;
        while let Some(relative_idx) = state.buffer[idx..].iter().position(|&b| b == b'\n') {
            let newline_idx = idx + relative_idx;
            let mut line =
                String::from_utf8_lossy(&state.buffer[state.last_newline_idx..newline_idx])
                    .to_string();
            if line.ends_with('\r') {
                line.pop();
            }
            let event = if state.is_stdout {
                AuditEvent::Stdout {
                    run_hash: state.run_hash.clone(),
                    line,
                }
            } else {
                AuditEvent::Stderr {
                    run_hash: state.run_hash.clone(),
                    line,
                }
            };
            let _ = state.log.lock().unwrap().push(event);
            state.last_newline_idx = newline_idx + 1;
            idx = state.last_newline_idx;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), wasmtime_wasi::StreamError> {
        Ok(())
    }

    fn check_write(&mut self) -> Result<usize, wasmtime_wasi::StreamError> {
        Ok(usize::MAX)
    }
}

#[wasmtime_wasi::async_trait]
impl Subscribe for StreamingOutputStream {
    async fn ready(&mut self) {}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LimitHitKind {
    Fuel,
    WallTime,
}

struct LimitState {
    wall_time_done: Option<Arc<(Mutex<bool>, Condvar)>>,
    unenforced: Vec<&'static str>,
}

impl LimitState {
    fn empty() -> Self {
        Self {
            wall_time_done: None,
            unenforced: Vec::new(),
        }
    }
}

struct WallTimeGuard {
    done: Option<Arc<(Mutex<bool>, Condvar)>>,
}

impl WallTimeGuard {
    fn new(done: Option<Arc<(Mutex<bool>, Condvar)>>) -> Self {
        Self { done }
    }
}

impl Drop for WallTimeGuard {
    fn drop(&mut self) {
        if let Some(done) = &self.done {
            let (lock, cvar) = &**done;
            let mut finished = lock.lock().unwrap();
            *finished = true;
            cvar.notify_one();
        }
    }
}

struct ExecutionOutcome {
    exit_code: i32,
    limit_hit: Option<LimitHitKind>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct RunResult {
    pub audit_jsonl: String,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OptFormat {
    Jsonl,
    Human,
}

impl Default for OptFormat {
    fn default() -> Self {
        Self::Jsonl
    }
}

#[derive(Default)]
pub struct RunOptions {
    pub stdin: Vec<u8>,
    pub verification: Option<VerificationOptions>,
    pub format: OptFormat,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

impl From<Option<VerificationOptions>> for RunOptions {
    fn from(value: Option<VerificationOptions>) -> Self {
        Self {
            stdin: Vec::new(),
            verification: value,
            format: OptFormat::default(),
            args: Vec::new(),
            env: Vec::new(),
        }
    }
}

impl From<VerificationOptions> for RunOptions {
    fn from(value: VerificationOptions) -> Self {
        Self {
            stdin: Vec::new(),
            verification: Some(value),
            format: OptFormat::default(),
            args: Vec::new(),
            env: Vec::new(),
        }
    }
}

struct Preview1State {
    ctx: WasiP1Ctx,
    limits: StoreLimits,
}

impl Preview1State {
    fn new(ctx: WasiP1Ctx) -> Self {
        Self {
            ctx,
            limits: StoreLimits::default(),
        }
    }
}

trait LimitStore {
    fn limits_mut(&mut self) -> &mut StoreLimits;
}

impl LimitStore for Preview1State {
    fn limits_mut(&mut self) -> &mut StoreLimits {
        &mut self.limits
    }
}

struct Preview2State {
    ctx: WasiCtx,
    table: ResourceTable,
    limits: StoreLimits,
}

impl Preview2State {
    fn new(ctx: WasiCtx) -> Self {
        Self {
            ctx,
            table: ResourceTable::new(),
            limits: StoreLimits::default(),
        }
    }
}

impl WasiView for Preview2State {
    fn table(&mut self) -> &mut ResourceTable {
        &mut self.table
    }

    fn ctx(&mut self) -> &mut WasiCtx {
        &mut self.ctx
    }
}

impl LimitStore for Preview2State {
    fn limits_mut(&mut self) -> &mut StoreLimits {
        &mut self.limits
    }
}

pub fn run_app(app_dir: &Path) -> Result<RunResult> {
    run_app_with_verification(app_dir, RunOptions::default())
}

pub fn run_app_with_verification(
    app_dir: &Path,
    options: impl Into<RunOptions>,
) -> Result<RunResult> {
    let options = options.into();
    let manifest = app_dir.join(POLICY_FILE);
    let wasm = app_dir.join(APP_FILE);

    let policy_manifest = std::fs::read_to_string(&manifest)
        .with_context(|| format!("failed to read policy file: {}", manifest.display()))?;
    let policy = Policy::from_toml_str(&policy_manifest)?;
    let wasm_bytes = std::fs::read(&wasm)
        .with_context(|| format!("failed to read wasm module: {}", wasm.display()))?;
    let run_hash = compute_run_hash(&wasm_bytes, policy_manifest.as_bytes());

    let audit_log = Arc::new(Mutex::new(AuditLog::new(options.format)));
    let wasi_mode = if policy.wasi_preview2 {
        "preview2"
    } else {
        "preview1"
    };
    let verification_result = match verify_for_run(app_dir, options.verification.as_ref()) {
        Ok(result) => result,
        Err(err) => {
            let signature = if app_dir.join("shar.sig").is_file() {
                "present".to_string()
            } else {
                "absent".to_string()
            };
            {
                let mut audit = audit_log.lock().unwrap();
                let _ = audit.push(AuditEvent::Start {
                    run_hash: run_hash.clone(),
                    app_dir: normalize_path_for_audit(app_dir),
                    wasm: normalize_path_for_audit(&wasm),
                    wasi_mode: wasi_mode.to_string(),
                    signature,
                    signature_verified: Some(false),
                });
                let _ = audit.push(AuditEvent::Error {
                    run_hash: run_hash.clone(),
                    reason: format!("{err:#}"),
                });
                let _ = audit.push(AuditEvent::Exit {
                    run_hash: run_hash.clone(),
                    code: 1,
                });
            }
            let audit_jsonl = Arc::try_unwrap(audit_log)
                .unwrap()
                .into_inner()
                .unwrap()
                .lines
                .join("\n")
                + "\n";
            return Ok(RunResult {
                audit_jsonl,
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 1,
            });
        }
    };
    let net_policy = policy.effective_net();
    let limits = policy.limits.clone();

    {
        let mut audit = audit_log.lock().unwrap();
        let _ = audit.push(AuditEvent::Start {
            run_hash: run_hash.clone(),
            app_dir: normalize_path_for_audit(app_dir),
            wasm: normalize_path_for_audit(&wasm),
            wasi_mode: wasi_mode.to_string(),
            signature: if verification_result.signature_present {
                "present".to_string()
            } else {
                "absent".to_string()
            },
            signature_verified: verification_result.verified,
        });

        if verification_result.verified == Some(false) {
            let _ = audit.push(AuditEvent::Error {
                run_hash: run_hash.clone(),
                reason: verification_result
                    .failure_reason
                    .clone()
                    .unwrap_or_else(|| "signature verification failed".to_string()),
            });
            let _ = audit.push(AuditEvent::Exit {
                run_hash: run_hash.clone(),
                code: 1,
            });
            drop(audit);
            let audit_jsonl = Arc::try_unwrap(audit_log)
                .unwrap()
                .into_inner()
                .unwrap()
                .lines
                .join("\n")
                + "\n";
            return Ok(RunResult {
                audit_jsonl,
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 1,
            });
        }
        if net_policy.outbound == NetOutbound::Allow && !net_policy.allow.is_empty() {
            let _ = audit.push(AuditEvent::NetUnenforced {
                run_hash: run_hash.clone(),
                detail: "allowlist is configured but not enforceable yet".to_string(),
            });
        }
    }
    let output_limit = limits
        .as_ref()
        .map(|limits| limits.max_output_bytes.try_into())
        .transpose()
        .context("limits.max_output_bytes is too large for this host")?;
    let stdout_pipe = OutputPipe::new(output_limit, audit_log.clone(), run_hash.clone(), true);
    let stderr_pipe = OutputPipe::new(output_limit, audit_log.clone(), run_hash.clone(), false);

    if policy.wasi_preview2 && !policy.component {
        return Err(anyhow!(
            "wasi_preview2 requires component = true (component model is experimental)"
        ));
    }
    if !policy.wasi_preview2 && policy.component {
        return Err(anyhow!(
            "component = true requires wasi_preview2 = true (preview1 uses core modules)"
        ));
    }

    let exit_code = if policy.wasi_preview2 {
        run_preview2(
            app_dir,
            &wasm,
            &wasm_bytes,
            &policy,
            &net_policy,
            limits.as_ref(),
            &options.stdin,
            &options.args,
            &options.env,
            &run_hash,
            stdout_pipe.clone(),
            stderr_pipe.clone(),
            &audit_log,
        )?
    } else {
        run_preview1(
            app_dir,
            &wasm,
            &wasm_bytes,
            &policy,
            &net_policy,
            limits.as_ref(),
            &options.stdin,
            &options.args,
            &options.env,
            &run_hash,
            stdout_pipe.clone(),
            stderr_pipe.clone(),
            &audit_log,
        )?
    };

    stdout_pipe.flush_remaining();
    stderr_pipe.flush_remaining();

    {
        let mut audit = audit_log.lock().unwrap();
        if let Some(limit_hit) = exit_code.limit_hit {
            let _ = audit.push(AuditEvent::LimitHit {
                run_hash: run_hash.clone(),
                kind: match limit_hit {
                    LimitHitKind::Fuel => "fuel",
                    LimitHitKind::WallTime => "wall_time",
                }
                .to_string(),
            });
        }
        if stdout_pipe.limit_hit() || stderr_pipe.limit_hit() {
            let _ = audit.push(AuditEvent::LimitHit {
                run_hash: run_hash.clone(),
                kind: "output".to_string(),
            });
        }

        if exit_code.exit_code != 0 {
            let _ = audit.push(AuditEvent::PolicyDenied {
                run_hash: run_hash.clone(),
                capability: "runtime".to_string(),
                detail: format!("guest exited with non-zero code {}", exit_code.exit_code),
            });
        }

        let _ = audit.push(AuditEvent::Exit {
            run_hash: run_hash.clone(),
            code: exit_code.exit_code,
        });
    }

    let stdout = pipe_to_string(&stdout_pipe, "stdout")?;
    let stderr = pipe_to_string(&stderr_pipe, "stderr")?;

    let audit_jsonl = Arc::try_unwrap(audit_log)
        .unwrap()
        .into_inner()
        .unwrap()
        .lines
        .join("\n")
        + "\n";

    Ok(RunResult {
        audit_jsonl,
        stdout,
        stderr,
        exit_code: exit_code.exit_code,
    })
}

fn run_preview1(
    app_dir: &Path,
    wasm: &Path,
    wasm_bytes: &[u8],
    policy: &Policy,
    net_policy: &NetPolicy,
    limits: Option<&Limits>,
    stdin_bytes: &[u8],
    args: &[String],
    env_overrides: &[(String, String)],
    run_hash: &str,
    stdout_pipe: OutputPipe,
    stderr_pipe: OutputPipe,
    audit: &Arc<Mutex<AuditLog>>,
) -> Result<ExecutionOutcome> {
    let engine = build_engine(limits, false)
        .with_context(|| format!("failed to configure wasm engine: {}", wasm.display()))?;

    let engine_clone = engine.clone();
    let _ = ctrlc::set_handler(move || {
        engine_clone.increment_epoch();
    });

    let module = Module::from_binary(&engine, wasm_bytes)
        .with_context(|| format!("failed to load wasm module: {}", wasm.display()))?;

    let mut builder = build_wasi_builder(
        app_dir,
        policy,
        net_policy,
        stdin_bytes,
        args,
        env_overrides,
        run_hash,
        stdout_pipe,
        stderr_pipe,
        audit,
    )?;
    let mut store = Store::new(&engine, Preview1State::new(builder.build_p1()));
    let LimitState {
        wall_time_done,
        unenforced,
    } = apply_execution_limits(&engine, &mut store, limits)?;
    for kind in unenforced {
        let _ = audit.lock().unwrap().push(AuditEvent::LimitUnenforced {
            run_hash: run_hash.to_string(),
            kind: kind.to_string(),
        });
    }
    let _wall_time_guard = WallTimeGuard::new(wall_time_done);

    let mut linker = Linker::new(&engine);
    preview1::add_to_linker_sync(&mut linker, |state: &mut Preview1State| &mut state.ctx)
        .context("failed to wire wasi linker")?;

    let instance = linker
        .instantiate(&mut store, &module)
        .context("failed to instantiate wasm module")?;
    let start = instance
        .get_typed_func::<(), ()>(&mut store, "_start")
        .context("missing _start function")?;

    let outcome = match start.call(&mut store, ()) {
        Ok(()) => Ok(ExecutionOutcome {
            exit_code: 0,
            limit_hit: None,
        }),
        Err(err) => {
            if let Some(exit) = err.downcast_ref::<I32Exit>() {
                Ok(ExecutionOutcome {
                    exit_code: exit.0,
                    limit_hit: None,
                })
            } else if let Some(kind) = classify_limit_trap(&err, limits) {
                Ok(ExecutionOutcome {
                    exit_code: 1,
                    limit_hit: Some(kind),
                })
            } else {
                Err(err).context("guest execution failed")
            }
        }
    };

    outcome
}

fn run_preview2(
    app_dir: &Path,
    wasm: &Path,
    wasm_bytes: &[u8],
    policy: &Policy,
    net_policy: &NetPolicy,
    limits: Option<&Limits>,
    stdin_bytes: &[u8],
    args: &[String],
    env_overrides: &[(String, String)],
    run_hash: &str,
    stdout_pipe: OutputPipe,
    stderr_pipe: OutputPipe,
    audit: &Arc<Mutex<AuditLog>>,
) -> Result<ExecutionOutcome> {
    let engine = build_engine(limits, true).context("failed to configure wasm component engine")?;

    let engine_clone = engine.clone();
    let _ = ctrlc::set_handler(move || {
        engine_clone.increment_epoch();
    });

    let component = Component::from_binary(&engine, wasm_bytes)
        .with_context(|| format!("failed to load wasm component: {}", wasm.display()))?;

    let mut builder = build_wasi_builder(
        app_dir,
        policy,
        net_policy,
        stdin_bytes,
        args,
        env_overrides,
        run_hash,
        stdout_pipe,
        stderr_pipe,
        audit,
    )?;
    let ctx = builder.build();
    let mut store = Store::new(&engine, Preview2State::new(ctx));
    let LimitState {
        wall_time_done,
        unenforced,
    } = apply_execution_limits(&engine, &mut store, limits)?;
    for kind in unenforced {
        let _ = audit.lock().unwrap().push(AuditEvent::LimitUnenforced {
            run_hash: run_hash.to_string(),
            kind: kind.to_string(),
        });
    }
    let _wall_time_guard = WallTimeGuard::new(wall_time_done);

    let mut linker = ComponentLinker::new(&engine);
    wasmtime_wasi::add_to_linker_sync(&mut linker)
        .context("failed to wire wasi component linker")?;

    let instance = linker
        .instantiate(&mut store, &component)
        .context("failed to instantiate wasm component")?;

    let run = {
        let mut exports = instance.exports(&mut store);
        let mut run_instance = exports
            .instance(PREVIEW2_RUN_INTERFACE)
            .ok_or_else(|| anyhow!("missing `{}` export instance", PREVIEW2_RUN_INTERFACE))?;
        run_instance
            .typed_func::<(), (std::result::Result<(), ()>,)>("run")
            .with_context(|| {
                format!(
                    "missing `run` function in `{}` instance",
                    PREVIEW2_RUN_INTERFACE
                )
            })?
    };

    let outcome = match run.call(&mut store, ()) {
        Ok((result,)) => Ok(ExecutionOutcome {
            exit_code: match result {
                Ok(()) => 0,
                Err(()) => 1,
            },
            limit_hit: None,
        }),
        Err(err) => {
            if let Some(exit) = err.downcast_ref::<I32Exit>() {
                Ok(ExecutionOutcome {
                    exit_code: exit.0,
                    limit_hit: None,
                })
            } else if let Some(kind) = classify_limit_trap(&err, limits) {
                Ok(ExecutionOutcome {
                    exit_code: 1,
                    limit_hit: Some(kind),
                })
            } else {
                Err(err).context("guest execution failed")
            }
        }
    };

    outcome
}

fn build_engine(limits: Option<&Limits>, component: bool) -> Result<Engine> {
    let mut config = Config::new();
    config.wasm_component_model(component);
    config.epoch_interruption(true);
    if limits.is_some() {
        config.consume_fuel(true);
    }
    Engine::new(&config).context("failed to create wasm engine")
}

fn apply_execution_limits<T: LimitStore>(
    engine: &Engine,
    store: &mut Store<T>,
    limits: Option<&Limits>,
) -> Result<LimitState> {
    let mut state = LimitState::empty();

    store.set_epoch_deadline(1);
    store.epoch_deadline_trap();

    let Some(limits) = limits else {
        return Ok(state);
    };
    let memory_bytes = limits
        .memory_mb
        .checked_mul(1_048_576)
        .and_then(|bytes| usize::try_from(bytes).ok());
    if let Some(memory_bytes) = memory_bytes {
        *store.data_mut().limits_mut() =
            StoreLimitsBuilder::new().memory_size(memory_bytes).build();
        store.limiter(|state| state.limits_mut());
    } else {
        state.unenforced.push("memory");
    }

    store
        .set_fuel(limits.fuel)
        .context("failed to set fuel limit")?;

    if limits.wall_time_ms > 0 {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let done_clone = Arc::clone(&done);
        let engine = engine.clone();
        let duration = Duration::from_millis(limits.wall_time_ms);
        let _ = std::thread::spawn(move || {
            let (lock, cvar) = &*done_clone;
            let mut finished = lock.lock().unwrap();
            let result = cvar.wait_timeout(finished, duration).unwrap();
            finished = result.0;
            if !*finished {
                engine.increment_epoch();
            }
        });
        state.wall_time_done = Some(done);
    }

    Ok(state)
}

fn classify_limit_trap(err: &anyhow::Error, limits: Option<&Limits>) -> Option<LimitHitKind> {
    let _ = limits?;
    let trap = err.downcast_ref::<Trap>()?;
    match trap {
        Trap::OutOfFuel => Some(LimitHitKind::Fuel),
        Trap::Interrupt => Some(LimitHitKind::WallTime),
        _ => None,
    }
}

fn build_wasi_builder(
    app_dir: &Path,
    policy: &Policy,
    net_policy: &NetPolicy,
    stdin_bytes: &[u8],
    args: &[String],
    env_overrides: &[(String, String)],
    run_hash: &str,
    stdout_pipe: OutputPipe,
    stderr_pipe: OutputPipe,
    audit: &Arc<Mutex<AuditLog>>,
) -> Result<WasiCtxBuilder> {
    let mut builder = WasiCtxBuilder::new();
    if !stdin_bytes.is_empty() {
        builder.stdin(MemoryInputPipe::new(Bytes::copy_from_slice(stdin_bytes)));
    }
    for arg in args {
        builder.arg(arg);
    }
    builder.stdout(stdout_pipe);
    builder.stderr(stderr_pipe);

    match net_policy.outbound {
        NetOutbound::Allow => {
            builder.inherit_network();
            builder.allow_tcp(true);
            builder.allow_udp(true);
            builder.allow_ip_name_lookup(true);

            let allowlist = net_policy.allow.clone();
            if !allowlist.is_empty() {
                builder.socket_addr_check(move |addr, _use| {
                    for entry in &allowlist {
                        if !entry.starts_with('*') {
                            if let Ok(addrs) =
                                std::net::ToSocketAddrs::to_socket_addrs(entry.as_str())
                            {
                                if addrs.into_iter().any(|a| a.ip() == addr.ip()) {
                                    return true;
                                }
                            }
                        }
                    }
                    false
                });
            }
        }
        NetOutbound::Deny => {
            builder.socket_addr_check(|_, _| false);
            builder.allow_tcp(false);
            builder.allow_udp(false);
            builder.allow_ip_name_lookup(false);
        }
    }

    let env_keys = BTreeSet::from_iter(policy.env.iter().cloned());
    for key in env_keys {
        if let Some((_, val)) = env_overrides.iter().find(|(k, _)| k == &key) {
            builder.env(&key, val);
        } else if let Ok(value) = std::env::var(&key) {
            builder.env(&key, &value);
        } else {
            let _ = audit.lock().unwrap().push(AuditEvent::PolicyDenied {
                run_hash: run_hash.to_string(),
                capability: "env".to_string(),
                detail: format!("requested environment variable is unavailable: {key}"),
            });
        }
    }

    for path in &policy.fs_read {
        add_preopen(
            &mut builder,
            app_dir,
            path,
            PreopenSpec {
                capability: "fs_read",
                dir_perms: DirPerms::READ,
                file_perms: FilePerms::READ,
            },
            run_hash,
            audit,
        )?;
    }

    for path in &policy.fs_write {
        if policy.fs_read.contains(path) {
            return Err(anyhow!(
                "path {} cannot be in both fs_read and fs_write",
                path.display()
            ));
        }
        add_preopen(
            &mut builder,
            app_dir,
            path,
            PreopenSpec {
                capability: "fs_write",
                dir_perms: DirPerms::READ | DirPerms::MUTATE,
                file_perms: FilePerms::READ | FilePerms::WRITE,
            },
            run_hash,
            audit,
        )?;
    }

    Ok(builder)
}

fn add_preopen(
    builder: &mut WasiCtxBuilder,
    app_dir: &Path,
    requested: &Path,
    spec: PreopenSpec<'_>,
    run_hash: &str,
    audit: &Arc<Mutex<AuditLog>>,
) -> Result<()> {
    let resolved = resolve_path(app_dir, requested).with_context(|| {
        format!(
            "failed to resolve {} path {}",
            spec.capability,
            requested.display()
        )
    })?;

    if !resolved.is_dir() {
        let _ = audit.lock().unwrap().push(AuditEvent::PolicyDenied {
            run_hash: run_hash.to_string(),
            capability: spec.capability.to_string(),
            detail: format!("preopen path is not a directory: {}", resolved.display()),
        });
        return Err(anyhow!(
            "preopen path is not a directory: {}",
            resolved.display()
        ));
    }

    let guest_alias = format!("/{}", capability_path_fragment(spec.capability, requested));

    builder
        .preopened_dir(&resolved, &guest_alias, spec.dir_perms, spec.file_perms)
        .with_context(|| format!("failed to preopen directory: {}", resolved.display()))?;

    Ok(())
}

fn capability_path_fragment(capability: &str, requested: &Path) -> String {
    let mut out = capability.to_string();
    out.push('/');
    out.push_str(
        requested
            .to_string_lossy()
            .replace('\\', "/")
            .trim_start_matches('/'),
    );
    out
}

fn resolve_path(app_dir: &Path, requested: &Path) -> Result<PathBuf> {
    let candidate = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        app_dir.join(requested)
    };
    let resolved = candidate
        .canonicalize()
        .with_context(|| format!("failed to canonicalize {}", candidate.display()))?;

    let canonical_app_dir = app_dir
        .canonicalize()
        .with_context(|| format!("failed to canonicalize app_dir {}", app_dir.display()))?;

    if !resolved.starts_with(&canonical_app_dir) {
        return Err(anyhow!(
            "path {} resolves outside of app_dir",
            requested.display()
        ));
    }

    Ok(resolved)
}

fn pipe_to_string(pipe: &OutputPipe, name: &str) -> Result<String> {
    String::from_utf8(pipe.contents()).with_context(|| format!("{name} is not valid utf-8"))
}

fn normalize_path_for_audit(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use crate::hash::compute_run_hash;

    #[test]
    fn same_input_produces_same_run_hash() {
        let wasm = br#"\0asmtest"#;
        let policy = b"env = [\"A\"]";

        let one = compute_run_hash(wasm, policy);
        let two = compute_run_hash(wasm, policy);

        assert_eq!(one, two);
    }
}
