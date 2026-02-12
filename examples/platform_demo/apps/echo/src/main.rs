use std::io::{self, Read};

use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Request {
    #[serde(rename = "path")]
    _path: String,
    #[serde(rename = "method")]
    _method: String,
    body: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let request: Request = serde_json::from_str(&input)?;
    let response = json!({
        "ok": true,
        "echo": request.body,
    });
    print!("{response}");
    Ok(())
}
