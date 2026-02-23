use shar::runner::OptFormat;
use shar::{run_app_with_verification, RunOptions};
use std::fs;
use tempfile::TempDir;

#[test]
fn runs_wasm_with_stdin_and_emits_stdout() {
    let app = TempDir::new().expect("temp app dir");

    fs::write(
        app.path().join("policy.toml"),
        r#"
fs_read = []
fs_write = []
env = []
net_outbound = "Deny"
"#,
    )
    .expect("write policy");

    // The fixture echo.wat simply reads from stdin and writes that exact data to stdout
    let wasm = wat::parse_file("tests/fixtures/echo.wat").expect("parse wat fixture");
    fs::write(app.path().join("app.wasm"), wasm).expect("write wasm");

    let options = RunOptions {
        stdin: b"hello stdin testing!".to_vec(),
        verification: None,
        format: OptFormat::Jsonl,
        args: vec![],
        env: vec![],
    };

    let result = run_app_with_verification(app.path(), options).expect("run app");

    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, "hello stdin testing!");
}
