pub(crate) fn compute_run_hash(wasm_bytes: &[u8], policy_manifest: &[u8]) -> String {
    let digest = compute_digest(wasm_bytes, policy_manifest);
    format!("{:x}", digest)
}

pub(crate) fn compute_digest(
    wasm_bytes: &[u8],
    policy_manifest: &[u8],
) -> sha2::digest::generic_array::GenericArray<u8, sha2::digest::typenum::U32> {
    use sha2::{Digest, Sha256};

    // shar-hash-v1 to prevent breaks on version bumps, previously "shar-run-v1" + SHAR_VERSION
    let mut hasher = Sha256::new();
    hasher.update(b"shar-hash-v1");
    hash_section(&mut hasher, b"policy", policy_manifest);
    hash_section(&mut hasher, b"wasm", wasm_bytes);
    hasher.finalize()
}

fn hash_section(hasher: &mut sha2::Sha256, label: &[u8], payload: &[u8]) {
    use sha2::Digest;
    hasher.update((label.len() as u64).to_le_bytes());
    hasher.update(label);
    hasher.update((payload.len() as u64).to_le_bytes());
    hasher.update(payload);
}
