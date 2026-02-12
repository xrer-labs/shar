use std::fs;
use std::process::Command;

use tempfile::TempDir;

const EMPTY_WAT: &str = r#"
(module
  (func (export "_start"))
)
"#;

#[test]
fn oci_run_executes_app_dir() {
    let bundle = TempDir::new().expect("bundle dir");
    let bundle_path = bundle.path();
    fs::create_dir_all(bundle_path.join("rootfs")).expect("rootfs");

    let app_dir = bundle_path.join("app");
    fs::create_dir_all(&app_dir).expect("app dir");
    fs::write(
        app_dir.join("policy.toml"),
        r#"
fs_read = []
fs_write = []
env = []
net_outbound = false
"#,
    )
    .expect("policy");
    let wasm = wat::parse_str(EMPTY_WAT).expect("wat");
    fs::write(app_dir.join("app.wasm"), wasm).expect("wasm");

    let config = r#"{
  "process": { "args": ["app"] },
  "annotations": {
    "shar.app_dir": "app"
  }
}"#;
    fs::write(bundle_path.join("config.json"), config).expect("config");

    let output = Command::new(env!("CARGO_BIN_EXE_shar"))
        .args(["oci", "run", bundle_path.to_str().expect("bundle path")])
        .output()
        .expect("run shar oci");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"event\":\"start\""));
}
