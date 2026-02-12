use std::fs;

use shar::run_app;
use tempfile::TempDir;

const OUTPUT_WAT: &str = r#"
(module
  (import "wasi_snapshot_preview1" "fd_write"
    (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory 1)
  (export "memory" (memory 0))
  (data (i32.const 8) "0123456789ABCDEF0123456789ABCDEF")
  (func $write
    (i32.store (i32.const 0) (i32.const 8))
    (i32.store (i32.const 4) (i32.const 32))
    (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16))
    drop)
  (func (export "_start")
    call $write)
)
"#;

const SPIN_WAT: &str = r#"
(module
  (func $spin (loop $loop br $loop))
  (func (export "_start")
    call $spin)
)
"#;

#[test]
fn max_output_bytes_caps_stdout() {
    let app = TempDir::new().expect("temp app dir");

    fs::write(
        app.path().join("policy.toml"),
        r#"
fs_read = []
fs_write = []
env = []
net_outbound = false
limits = { max_output_bytes = 16 }
"#,
    )
    .expect("write policy");

    let wasm = wat::parse_str(OUTPUT_WAT).expect("parse wat");
    fs::write(app.path().join("app.wasm"), wasm).expect("write wasm");

    let result = run_app(app.path()).expect("run app");

    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout.len(), 16);
    assert!(result.audit_jsonl.contains("\"event\":\"limit_hit\""));
    assert!(result.audit_jsonl.contains("\"kind\":\"output\""));
}

#[test]
#[ignore = "wall time enforcement can be nondeterministic in CI"]
fn wall_time_limit_triggers_limit_hit() {
    let app = TempDir::new().expect("temp app dir");

    fs::write(
        app.path().join("policy.toml"),
        r#"
fs_read = []
fs_write = []
env = []
net_outbound = false
limits = { wall_time_ms = 10, fuel = 1000000000000 }
"#,
    )
    .expect("write policy");

    let wasm = wat::parse_str(SPIN_WAT).expect("parse wat");
    fs::write(app.path().join("app.wasm"), wasm).expect("write wasm");

    let result = run_app(app.path()).expect("run app");

    assert_ne!(result.exit_code, 0);
    assert!(result.audit_jsonl.contains("\"event\":\"limit_hit\""));
    assert!(result.audit_jsonl.contains("\"kind\":\"wall_time\""));
}
