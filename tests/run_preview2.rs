use std::fs;

use shar::run_app;
use tempfile::TempDir;

#[test]
fn runs_preview2_component() {
    let app = TempDir::new().expect("temp app dir");

    fs::write(
        app.path().join("policy.toml"),
        r#"
fs_read = []
fs_write = []
env = []
net_outbound = false
wasi_preview2 = true
component = true
"#,
    )
    .expect("write policy");

    // WASI preview2 requires the component model, so we keep a minimal component
    // in WAT and compile it via `wat` to avoid shipping a binary fixture.
    let wasm =
        wat::parse_file("tests/fixtures/preview2_component.wat").expect("parse preview2 component");
    fs::write(app.path().join("app.wasm"), wasm).expect("write wasm");

    let result = run_app(app.path()).expect("run app");

    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, "");
    assert_eq!(result.stderr, "");
    assert!(result.audit_jsonl.contains("\"wasi_mode\":\"preview2\""));
}
