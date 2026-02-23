use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::hash;

const WASM_FILE: &str = "app.wasm";
const POLICY_FILE: &str = "policy.toml";
const SIGNATURE_FILE: &str = "shar.sig";

pub struct VerificationOptions {
    pub pubkey_path: PathBuf,
    pub require: bool,
}

pub struct VerificationResult {
    pub signature_present: bool,
    pub verified: Option<bool>,
    pub failure_reason: Option<String>,
}

pub fn sign_app(app_dir: &Path, key_path: &Path) -> Result<()> {
    let digest = compute_digest(app_dir)?;
    let key_bytes = read_key_bytes(key_path, "ed25519 private key", 32)?;
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let signature = signing_key.sign(&digest);
    let encoded = STANDARD.encode(signature.to_bytes());
    let sig_path = app_dir.join(SIGNATURE_FILE);
    std::fs::write(&sig_path, encoded.as_bytes())
        .with_context(|| format!("failed to write signature: {}", sig_path.display()))?;
    Ok(())
}

pub fn verify_app(app_dir: &Path, pubkey_path: &Path) -> Result<bool> {
    let digest = compute_digest(app_dir)?;
    let signature = read_signature(app_dir)?;
    let key_bytes = read_key_bytes(pubkey_path, "ed25519 public key", 32)?;
    let verifying_key =
        VerifyingKey::from_bytes(&key_bytes).context("failed to parse ed25519 public key")?;
    Ok(verifying_key.verify_strict(&digest, &signature).is_ok())
}

pub fn verify_for_run(
    app_dir: &Path,
    options: Option<&VerificationOptions>,
) -> Result<VerificationResult> {
    let signature_present = app_dir.join(SIGNATURE_FILE).is_file();
    let (verified, failure_reason) = if let Some(options) = options {
        if !options.require {
            (None, None)
        } else if !signature_present {
            (
                Some(false),
                Some("signature is required but shar.sig is missing".to_string()),
            )
        } else {
            let ok = verify_app(app_dir, &options.pubkey_path)?;
            if ok {
                (Some(true), None)
            } else {
                (
                    Some(false),
                    Some("signature verification failed".to_string()),
                )
            }
        }
    } else {
        (None, None)
    };

    Ok(VerificationResult {
        signature_present,
        verified,
        failure_reason,
    })
}

pub fn signature_path(app_dir: &Path) -> PathBuf {
    app_dir.join(SIGNATURE_FILE)
}

fn compute_digest(app_dir: &Path) -> Result<[u8; 32]> {
    let wasm_path = app_dir.join(WASM_FILE);
    let policy_path = app_dir.join(POLICY_FILE);
    let wasm = std::fs::read(&wasm_path)
        .with_context(|| format!("failed to read wasm: {}", wasm_path.display()))?;
    let policy = std::fs::read(&policy_path)
        .with_context(|| format!("failed to read policy: {}", policy_path.display()))?;

    let digest = hash::compute_digest(&wasm, &policy);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn read_signature(app_dir: &Path) -> Result<Signature> {
    let sig_path = app_dir.join(SIGNATURE_FILE);
    let raw = std::fs::read_to_string(&sig_path)
        .with_context(|| format!("failed to read signature: {}", sig_path.display()))?;
    let decoded = STANDARD
        .decode(raw.trim())
        .context("failed to decode base64 signature")?;
    let bytes: [u8; 64] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("signature must be 64 bytes"))?;
    Ok(Signature::from_bytes(&bytes))
}

fn read_key_bytes(path: &Path, label: &str, len: usize) -> Result<[u8; 32]> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {label}: {}", path.display()))?;

    let trimmed = raw.trim();
    // Strip PEM headers and whitespaces if present
    let base64_data = if trimmed.starts_with("-----BEGIN") {
        trimmed
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>()
    } else {
        trimmed.to_string()
    };
    let base64_data = base64_data.replace(|c: char| c.is_whitespace(), "");

    let decoded = STANDARD
        .decode(&base64_data)
        .with_context(|| format!("failed to decode base64 {label}"))?;
    if decoded.len() != len {
        return Err(anyhow!(
            "{label} must be {len} bytes, got {}",
            decoded.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{sign_app, verify_app};
    use std::fs;

    use base64::Engine;
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use tempfile::TempDir;

    fn write_keys(dir: &TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key: VerifyingKey = signing_key.verifying_key();

        let priv_path = dir.path().join("sign.key");
        let pub_path = dir.path().join("verify.pub");
        fs::write(
            &priv_path,
            base64::engine::general_purpose::STANDARD.encode(signing_key.to_bytes()),
        )
        .expect("write private key");
        fs::write(
            &pub_path,
            base64::engine::general_purpose::STANDARD.encode(verifying_key.to_bytes()),
        )
        .expect("write public key");
        (priv_path, pub_path)
    }

    fn write_minimal_app(dir: &TempDir) {
        fs::write(dir.path().join("policy.toml"), "fs_read = []\n").expect("policy");
        let wasm = wat::parse_str(
            r#"
(module
  (func (export "_start"))
)
"#,
        )
        .expect("wat");
        fs::write(dir.path().join("app.wasm"), wasm).expect("wasm");
    }

    #[test]
    fn sign_then_verify_succeeds() {
        let dir = TempDir::new().expect("temp");
        write_minimal_app(&dir);
        let (priv_path, pub_path) = write_keys(&dir);

        sign_app(dir.path(), &priv_path).expect("sign");
        assert!(verify_app(dir.path(), &pub_path).expect("verify"));
    }

    #[test]
    fn verify_fails_after_mutation() {
        let dir = TempDir::new().expect("temp");
        write_minimal_app(&dir);
        let (priv_path, pub_path) = write_keys(&dir);

        sign_app(dir.path(), &priv_path).expect("sign");
        fs::write(dir.path().join("policy.toml"), "fs_read = [\"x\"]\n").expect("mutate");
        assert!(!verify_app(dir.path(), &pub_path).expect("verify"));
    }
}
