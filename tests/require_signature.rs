use std::fs;
use std::process::Command;

use base64::Engine;
use tempfile::TempDir;

#[test]
fn run_requires_signature_blocks_unsigned_app() {
    let app = TempDir::new().expect("app dir");
    fs::write(
        app.path().join("policy.toml"),
        r#"
fs_read = []
fs_write = []
env = []
net_outbound = false
"#,
    )
    .expect("policy");
    let wasm = wat::parse_str(
        r#"
(module
  (func (export "_start"))
)
"#,
    )
    .expect("wat");
    fs::write(app.path().join("app.wasm"), wasm).expect("wasm");

    let pub_path = app.path().join("verify.pub");
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
    let verifying_key = signing_key.verifying_key();
    fs::write(
        &pub_path,
        base64::engine::general_purpose::STANDARD.encode(verifying_key.to_bytes()),
    )
    .expect("pubkey");

    let output = Command::new(env!("CARGO_BIN_EXE_shar"))
        .args([
            "run",
            app.path().to_str().expect("app path"),
            "--require-signature",
            "--pub",
            pub_path.to_str().expect("pub path"),
        ])
        .output()
        .expect("run shar");

    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"event\":\"error\""));
}
