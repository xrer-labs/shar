use shar::Policy;
use std::fs;
use tempfile::TempDir;

#[test]
fn fuzz_policy_toml_parsing_generative() {
    let dir = TempDir::new().expect("temp app dir");
    let manifest = dir.path().join("policy.toml");

    // Generate simple deterministic strings to test parsing without external fuzzers
    let chars = ['[', ']', '=', '\n', '\"', 'a', 'b', ',', '\\', ' '];
    for length in 0..500 {
        let mut state = length as u32;
        let mut s = String::new();
        for _ in 0..length {
            state = state.wrapping_mul(1103515245).wrapping_add(12345);
            s.push(chars[(state as usize) % chars.len()]);
        }
        let _ = fs::write(&manifest, &s);
        let _ = Policy::from_file(&manifest); // Should not panic
    }
}
