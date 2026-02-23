use crate::runner::OptFormat;
use anyhow::{Context, Result};
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEvent {
    Start {
        run_hash: String,
        app_dir: String,
        wasm: String,
        wasi_mode: String,
        signature: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        signature_verified: Option<bool>,
    },
    Stdout {
        run_hash: String,
        line: String,
    },
    Stderr {
        run_hash: String,
        line: String,
    },
    NetUnenforced {
        run_hash: String,
        detail: String,
    },
    LimitUnenforced {
        run_hash: String,
        kind: String,
    },
    LimitHit {
        run_hash: String,
        kind: String,
    },
    Error {
        run_hash: String,
        reason: String,
    },
    PolicyDenied {
        run_hash: String,
        capability: String,
        detail: String,
    },
    Exit {
        run_hash: String,
        code: i32,
    },
}

#[derive(Debug)]
pub struct AuditLog {
    format: OptFormat,
    pub lines: Vec<String>,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self {
            format: OptFormat::Jsonl,
            lines: Vec::new(),
        }
    }
}

impl AuditLog {
    pub fn new(format: OptFormat) -> Self {
        Self {
            format,
            lines: Vec::new(),
        }
    }

    pub fn push(&mut self, event: AuditEvent) -> Result<()> {
        let line = serde_json::to_string(&event).context("failed to serialize audit event")?;

        match self.format {
            OptFormat::Jsonl => {
                println!("{}", line);
            }
            OptFormat::Human => match &event {
                AuditEvent::Stdout { line, .. } => println!("{}", line),
                AuditEvent::Stderr { line, .. } => eprintln!("{}", line),
                AuditEvent::Start { .. } => eprintln!("[Audit] Started"),
                AuditEvent::Exit { code, .. } => eprintln!("[Audit] Exit code: {}", code),
                AuditEvent::Error { reason, .. } => eprintln!("[Error] {}", reason),
                AuditEvent::PolicyDenied {
                    capability, detail, ..
                } => eprintln!("[Denied] {} - {}", capability, detail),
                AuditEvent::LimitHit { kind, .. } => eprintln!("[Limit Hit] {}", kind),
                AuditEvent::LimitUnenforced { kind, .. } => {
                    eprintln!("[Limit Unenforced] {}", kind)
                }
                AuditEvent::NetUnenforced { detail, .. } => {
                    eprintln!("[Net Unenforced] {}", detail)
                }
            },
        }

        self.lines.push(line);
        Ok(())
    }

    pub fn into_jsonl(self) -> String {
        if self.lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", self.lines.join("\n"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AuditEvent, AuditLog};

    #[test]
    fn policy_denied_uses_stable_structure() {
        let mut log = AuditLog::default();
        log.push(AuditEvent::PolicyDenied {
            run_hash: "abc".to_string(),
            capability: "env".to_string(),
            detail: "missing HOME".to_string(),
        })
        .expect("serialize first event");
        log.push(AuditEvent::PolicyDenied {
            run_hash: "abc".to_string(),
            capability: "runtime".to_string(),
            detail: "guest exited with non-zero code 1".to_string(),
        })
        .expect("serialize second event");

        let jsonl = log.into_jsonl();
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            keys_in_order(lines[0]),
            vec!["event", "run_hash", "capability", "detail"]
        );
        assert_eq!(
            keys_in_order(lines[1]),
            vec!["event", "run_hash", "capability", "detail"]
        );
    }

    #[test]
    fn all_events_include_run_hash() {
        let mut log = AuditLog::default();
        log.push(AuditEvent::Start {
            run_hash: "abc".to_string(),
            app_dir: "/app".to_string(),
            wasm: "/app/app.wasm".to_string(),
            wasi_mode: "preview1".to_string(),
            signature: "absent".to_string(),
            signature_verified: None,
        })
        .expect("serialize start");
        log.push(AuditEvent::Stdout {
            run_hash: "abc".to_string(),
            line: "hello".to_string(),
        })
        .expect("serialize stdout");
        log.push(AuditEvent::Stderr {
            run_hash: "abc".to_string(),
            line: "warn".to_string(),
        })
        .expect("serialize stderr");
        log.push(AuditEvent::Exit {
            run_hash: "abc".to_string(),
            code: 0,
        })
        .expect("serialize exit");

        let jsonl = log.into_jsonl();
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 4);

        assert_eq!(
            keys_in_order(lines[0]),
            vec![
                "event",
                "run_hash",
                "app_dir",
                "wasm",
                "wasi_mode",
                "signature"
            ]
        );
        assert_eq!(keys_in_order(lines[1]), vec!["event", "run_hash", "line"]);
        assert_eq!(keys_in_order(lines[2]), vec!["event", "run_hash", "line"]);
        assert_eq!(keys_in_order(lines[3]), vec!["event", "run_hash", "code"]);

        for line in lines {
            assert!(line.contains("\"run_hash\":\"abc\""));
        }
    }

    #[test]
    fn preserves_event_emission_order() {
        let mut log = AuditLog::default();
        log.push(AuditEvent::Start {
            run_hash: "abc".to_string(),
            app_dir: "/app".to_string(),
            wasm: "/app/app.wasm".to_string(),
            wasi_mode: "preview1".to_string(),
            signature: "present".to_string(),
            signature_verified: Some(true),
        })
        .expect("serialize start");
        log.push(AuditEvent::Stdout {
            run_hash: "abc".to_string(),
            line: "first".to_string(),
        })
        .expect("serialize first stdout");
        log.push(AuditEvent::Stdout {
            run_hash: "abc".to_string(),
            line: "second".to_string(),
        })
        .expect("serialize second stdout");

        let jsonl = log.into_jsonl();
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("\"event\":\"start\""));
        assert!(lines[1].contains("\"line\":\"first\""));
        assert!(lines[2].contains("\"line\":\"second\""));
    }

    fn keys_in_order(line: &str) -> Vec<&str> {
        let mut keys = Vec::new();
        let mut bytes = line.as_bytes();

        while let Some(first_quote) = bytes.iter().position(|b| *b == b'"') {
            bytes = &bytes[first_quote + 1..];
            let Some(second_quote) = bytes.iter().position(|b| *b == b'"') else {
                break;
            };
            let key = &bytes[..second_quote];
            let rest = &bytes[second_quote + 1..];
            if rest.first() == Some(&b':') {
                if let Ok(key_str) = std::str::from_utf8(key) {
                    keys.push(key_str);
                }
            }
            bytes = rest;
        }

        keys
    }
}
