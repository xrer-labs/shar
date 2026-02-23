use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use shar::runner::OptFormat;
use shar::signature::{sign_app, verify_app, VerificationOptions};
use shar::{run_app_with_verification, RunOptions, RunResult};
use std::io::{IsTerminal, Read};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OciConfig {
    process: Option<OciProcess>,
    annotations: Option<HashMap<String, String>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OciProcess {
    args: Option<Vec<String>>,
    env: Option<Vec<String>>,
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<String>>();
    let code = match args.first().map(|s| s.as_str()) {
        Some("run") => handle_run(&args[1..]),
        Some("sign") => handle_sign(&args[1..]),
        Some("verify") => handle_verify(&args[1..]),
        Some("oci") => handle_oci(&args[1..]),
        _ => usage(),
    };

    std::process::exit(code);
}

fn handle_run(args: &[String]) -> i32 {
    let mut iter = args.iter();
    let Some(app_dir) = iter.next() else {
        eprintln!("missing app_dir");
        return usage();
    };

    let mut require_signature = false;
    let mut pubkey = None;
    let mut format = OptFormat::Jsonl;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--require-signature" => require_signature = true,
            "--format" => {
                let Some(value) = iter.next() else {
                    eprintln!("--format requires a value (jsonl or human)");
                    return 2;
                };
                match value.as_str() {
                    "jsonl" => format = OptFormat::Jsonl,
                    "human" => format = OptFormat::Human,
                    _ => {
                        eprintln!("unknown format: {}", value);
                        return 2;
                    }
                }
            }
            "--pub" => {
                let Some(value) = iter.next() else {
                    eprintln!("--pub requires a value");
                    return 2;
                };
                pubkey = Some(value.to_string());
            }
            _ => {
                eprintln!("unknown flag: {flag}");
                return 2;
            }
        }
    }

    if require_signature && pubkey.is_none() {
        eprintln!("--require-signature requires --pub <ed25519_public_key_file>");
        return 2;
    }
    if pubkey.is_some() && !require_signature {
        eprintln!("--pub can only be used with --require-signature");
        return 2;
    }

    let verification = if require_signature {
        Some(VerificationOptions {
            pubkey_path: PathBuf::from(pubkey.expect("pubkey")),
            require: true,
        })
    } else {
        None
    };

    let mut stdin_bytes = Vec::new();
    if !std::io::stdin().is_terminal() {
        std::io::stdin().read_to_end(&mut stdin_bytes).ok();
    }

    let options = RunOptions {
        stdin: stdin_bytes,
        verification,
        format,
        args: Vec::new(),
        env: Vec::new(),
    };

    match run_app_with_verification(Path::new(app_dir), options) {
        Ok(result) => {
            if format == OptFormat::Jsonl {
                print!("{}", result.audit_jsonl);
            }
            result.exit_code
        }
        Err(err) => {
            eprintln!("{err:#}");
            1
        }
    }
}

fn handle_sign(args: &[String]) -> i32 {
    let mut iter = args.iter();
    let Some(app_dir) = iter.next() else {
        eprintln!("missing app_dir");
        return usage();
    };

    let mut key_path = None;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--key" => {
                let Some(value) = iter.next() else {
                    eprintln!("--key requires a value");
                    return 2;
                };
                key_path = Some(value.to_string());
            }
            _ => {
                eprintln!("unknown flag: {flag}");
                return 2;
            }
        }
    }

    let Some(key_path) = key_path else {
        eprintln!("--key is required");
        return 2;
    };

    match sign_app(Path::new(app_dir), Path::new(&key_path)) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("{err:#}");
            1
        }
    }
}

fn handle_verify(args: &[String]) -> i32 {
    let mut iter = args.iter();
    let Some(app_dir) = iter.next() else {
        eprintln!("missing app_dir");
        return usage();
    };

    let mut pub_path = None;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--pub" => {
                let Some(value) = iter.next() else {
                    eprintln!("--pub requires a value");
                    return 2;
                };
                pub_path = Some(value.to_string());
            }
            _ => {
                eprintln!("unknown flag: {flag}");
                return 2;
            }
        }
    }

    let Some(pub_path) = pub_path else {
        eprintln!("--pub is required");
        return 2;
    };

    match verify_app(Path::new(app_dir), Path::new(&pub_path)) {
        Ok(true) => 0,
        Ok(false) => {
            eprintln!("signature verification failed");
            1
        }
        Err(err) => {
            eprintln!("{err:#}");
            1
        }
    }
}

fn handle_oci(args: &[String]) -> i32 {
    match (args.get(0).map(|s| s.as_str()), args.get(1), args.len()) {
        (Some("run"), Some(bundle_dir), 2) => match run_oci(bundle_dir) {
            Ok(result) => {
                print!("{}", result.audit_jsonl);
                result.exit_code
            }
            Err(err) => {
                eprintln!("{err:#}");
                1
            }
        },
        _ => {
            eprintln!("usage: shar oci run <bundle_dir>");
            2
        }
    }
}

fn run_oci(bundle_dir: &str) -> Result<RunResult> {
    let bundle_dir = Path::new(bundle_dir);
    let config_path = bundle_dir.join("config.json");
    let config_raw = std::fs::read_to_string(&config_path)
        .with_context(|| format!("failed to read OCI config: {}", config_path.display()))?;
    let config: OciConfig =
        serde_json::from_str(&config_raw).context("failed to parse OCI config.json")?;

    let annotations = config.annotations.clone().unwrap_or_default();
    let app_dir = resolve_app_dir(bundle_dir, &config, &annotations)?;
    validate_policy_annotation(bundle_dir, &annotations, &app_dir)?;

    let mut stdin_bytes = Vec::new();
    if !std::io::stdin().is_terminal() {
        std::io::stdin().read_to_end(&mut stdin_bytes).ok();
    }

    let oci_args = config
        .process
        .as_ref()
        .and_then(|p| p.args.clone())
        .unwrap_or_default();
    let oci_env_raw = config
        .process
        .as_ref()
        .and_then(|p| p.env.clone())
        .unwrap_or_default();
    let mut oci_env = Vec::new();
    for e in oci_env_raw {
        if let Some((k, v)) = e.split_once('=') {
            oci_env.push((k.to_string(), v.to_string()));
        }
    }

    let options = RunOptions {
        stdin: stdin_bytes,
        verification: None,
        format: OptFormat::Jsonl,
        args: oci_args,
        env: oci_env,
    };

    run_app_with_verification(&app_dir, options)
}

fn resolve_app_dir(
    bundle_dir: &Path,
    config: &OciConfig,
    annotations: &HashMap<String, String>,
) -> Result<PathBuf> {
    if let Some(app_dir) = annotations.get("shar.app_dir") {
        return resolve_relative_dir(bundle_dir, app_dir, "shar.app_dir");
    }

    if let Some(policy_path) = annotations.get("shar.policy") {
        let policy_path = resolve_relative_path(bundle_dir, policy_path, "shar.policy")?;
        let parent = policy_path
            .parent()
            .ok_or_else(|| anyhow!("shar.policy must reference a file within the bundle"))?;
        return Ok(parent.to_path_buf());
    }

    let args = config
        .process
        .as_ref()
        .and_then(|process| process.args.as_ref())
        .ok_or_else(|| anyhow!("config.json is missing process.args"))?;
    let first = args
        .first()
        .ok_or_else(|| anyhow!("process.args must include a SHAR app_dir"))?;
    resolve_relative_dir(bundle_dir, first, "process.args[0]")
}

fn validate_policy_annotation(
    bundle_dir: &Path,
    annotations: &HashMap<String, String>,
    app_dir: &Path,
) -> Result<()> {
    let Some(policy_path) = annotations.get("shar.policy") else {
        return Ok(());
    };
    let policy_path = resolve_relative_path(bundle_dir, policy_path, "shar.policy")?;
    let file_name = policy_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("shar.policy must reference a UTF-8 path"))?;
    if file_name != "policy.toml" {
        return Err(anyhow!(
            "shar.policy must point to policy.toml (custom policy names are unsupported)"
        ));
    }
    let expected_dir = policy_path
        .parent()
        .ok_or_else(|| anyhow!("shar.policy must reference a file within the bundle"))?;
    if expected_dir != app_dir {
        return Err(anyhow!(
            "shar.policy does not match shar.app_dir/process.args location"
        ));
    }
    Ok(())
}

fn resolve_relative_dir(bundle_dir: &Path, rel: &str, field: &str) -> Result<PathBuf> {
    let path = resolve_relative_path(bundle_dir, rel, field)?;
    if !path.is_dir() {
        return Err(anyhow!(
            "{field} must reference a directory within the bundle"
        ));
    }
    Ok(path)
}

fn resolve_relative_path(bundle_dir: &Path, rel: &str, field: &str) -> Result<PathBuf> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(anyhow!("{field} must be a relative path within the bundle"));
    }
    Ok(bundle_dir.join(rel_path))
}

fn usage() -> i32 {
    eprintln!(
        "usage: shar run <app_dir> [--require-signature --pub <ed25519_public_key_file>] [--format <jsonl|human>]\n       shar sign <app_dir> --key <ed25519_private_key_file>\n       shar verify <app_dir> --pub <ed25519_public_key_file>\n       shar oci run <bundle_dir>"
    );
    2
}
