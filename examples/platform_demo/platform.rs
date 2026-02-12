use std::path::Path;

use anyhow::{anyhow, ensure, Context, Result};
use serde::Serialize;
use serde_json::Value;
use shar::{run_app_with_verification, RunOptions};

#[derive(Serialize)]
struct Request {
    path: String,
    method: String,
    body: String,
}

struct PlatformRun {
    response: String,
    run_hash: String,
    violations: usize,
}

fn main() -> Result<()> {
    let app_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/platform_demo/apps/echo");
    let request = Request {
        path: "/echo".to_string(),
        method: "POST".to_string(),
        body: "hello from platform".to_string(),
    };

    let first = run_once(&app_dir, &request)?;
    let second = run_once(&app_dir, &request)?;

    ensure!(
        first.run_hash == second.run_hash,
        "run_hash mismatch between identical runs: {} != {}",
        first.run_hash,
        second.run_hash
    );
    ensure!(
        first.response == second.response,
        "response mismatch between identical runs: {:?} != {:?}",
        first.response,
        second.response
    );

    print_summary("run_1", &first);
    print_summary("run_2", &second);

    Ok(())
}

fn run_once(app_dir: &Path, request: &Request) -> Result<PlatformRun> {
    let stdin = serde_json::to_vec(request).context("failed to serialize platform request JSON")?;
    let result = run_app_with_verification(
        app_dir,
        RunOptions {
            stdin,
            verification: None,
        },
    )
    .with_context(|| format!("failed to run app in {}", app_dir.display()))?;

    if result.exit_code != 0 {
        return Err(anyhow!(
            "guest exited with non-zero code {}",
            result.exit_code
        ));
    }

    let (run_hash, violations) = summarize_audit(&result.audit_jsonl)?;
    Ok(PlatformRun {
        response: result.stdout.trim().to_string(),
        run_hash,
        violations,
    })
}

fn summarize_audit(audit_jsonl: &str) -> Result<(String, usize)> {
    let mut run_hash: Option<String> = None;
    let mut violations = 0usize;

    for line in audit_jsonl.lines() {
        let event: Value =
            serde_json::from_str(line).context("failed to parse audit JSONL entry as JSON")?;
        let event_run_hash = event
            .get("run_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("audit event is missing run_hash"))?;

        if let Some(existing) = &run_hash {
            ensure!(
                existing == event_run_hash,
                "audit log contains inconsistent run_hash values"
            );
        } else {
            run_hash = Some(event_run_hash.to_string());
        }

        match event.get("event").and_then(Value::as_str) {
            Some("policy_denied") | Some("error") | Some("limit_hit") => violations += 1,
            _ => {}
        }
    }

    Ok((
        run_hash.ok_or_else(|| anyhow!("audit log is empty; no run_hash found"))?,
        violations,
    ))
}

fn print_summary(label: &str, run: &PlatformRun) {
    println!("{label} response: {}", run.response);
    println!("{label} run_hash: {}", run.run_hash);
    println!("{label} violations count: {}", run.violations);
}
