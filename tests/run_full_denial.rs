use std::fs;
use std::path::PathBuf;

use shar::{run_app, Policy};
use tempfile::TempDir;

#[test]
fn policy_from_file_parses_all_fields() {
    let dir = TempDir::new().expect("temp dir");
    let manifest = dir.path().join("policy.toml");
    fs::write(
        &manifest,
        r#"
fs_read = ["inputs"]
fs_write = ["outputs"]
env = ["HOME"]
net_outbound = false
wasi_preview2 = true
component = true
"#,
    )
    .expect("write manifest");

    let policy = Policy::from_file(&manifest).expect("parse manifest");

    assert_eq!(policy.fs_read, vec![PathBuf::from("inputs")]);
    assert_eq!(policy.fs_write, vec![PathBuf::from("outputs")]);
    assert!(policy.env.contains("HOME"));
    assert_eq!(policy.net_outbound, Some(false));
    assert!(policy.wasi_preview2);
    assert!(policy.component);
}

#[test]
fn run_app_errors_when_wasm_is_missing() {
    let app = TempDir::new().expect("temp app dir");
    fs::write(
        app.path().join("policy.toml"),
        r#"
fs_read = []
fs_write = []
env = []
net_outbound = false
"#,
    )
    .expect("write policy");

    let err = run_app(app.path()).expect_err("run should fail without app.wasm");
    let text = format!("{err:#}");
    assert!(text.contains("app.wasm"));
}

#[test]
#[ignore = "requires a host toolchain/runtime combination without wasmtime preview1 trap aborts"]
fn runs_wasm_under_full_denial_and_emits_audit_jsonl() {
    let app = TempDir::new().expect("temp app dir");

    fs::write(
        app.path().join("policy.toml"),
        r#"
fs_read = []
fs_write = []
env = []
net_outbound = false
"#,
    )
    .expect("write policy");

    let wasm = wat::parse_file("tests/fixtures/deny_module.wat").expect("parse wat fixture");
    fs::write(app.path().join("app.wasm"), wasm).expect("write wasm");

    let result = run_app(app.path()).expect("run app");

    assert_eq!(result.stdout, "hello from wasm\n");
    assert_eq!(result.stderr, "");
    assert_ne!(result.exit_code, 0);

    let lines: Vec<&str> = result.audit_jsonl.lines().collect();
    assert!(!lines.is_empty());
    assert!(lines
        .iter()
        .any(|line| line.contains("\"event\":\"start\"")));
    assert!(lines
        .iter()
        .any(|line| line.contains("\"event\":\"stdout\"")));
    assert!(lines
        .iter()
        .any(|line| line.contains("\"event\":\"policy_denied\"")));
    assert!(lines.iter().any(|line| line.contains("\"event\":\"exit\"")));
}
