use super::*;

fn test_identity() -> ModelIdentity {
    ModelIdentity {
        model_sha256: "a".repeat(64),
        bio_policy_sha256: "b".repeat(64),
        tokenizer_sha256: "c".repeat(64),
        runtime_id: "ort-1.32.0".into(),
        max_len: 384,
        overlap: 64,
    }
}

fn sample_record(view_hex: &str) -> EvidenceRecord {
    EvidenceRecord {
        norm_view_sha256: view_hex.into(),
        peak_risk: 0.42,
        chunk_risk_logits: vec![[0.5, -0.2]],
        viterbi_spans: vec![SpanOffset {
            start_byte: 0,
            end_byte: 6,
            kind: 1,
        }],
        n_tokens: 12,
        infer_us: 350,
        integrity_sha256: String::new(),
    }
}

fn temp_cache_dir(tag: &str) -> Result<PathBuf> {
    let dir = PathBuf::from(format!(
        "/dev/shm/bench-v2-cache-ut-{tag}-{}",
        std::process::id()
    ));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    Ok(dir)
}

#[test]
fn roundtrip_and_tamper_rejection_are_fail_closed() -> Result<()> {
    let dir = temp_cache_dir("tamper")?;
    let id = test_identity();
    let view = sha256_bytes(b"normalized view");
    let mut cache = EvidenceCache::open(Some(&dir), id.clone())?;
    cache.insert(sample_record(&view));
    cache.save()?;

    // 1. Intact reload succeeds.
    let reloaded = EvidenceCache::open(Some(&dir), id.clone())?;
    assert_eq!(reloaded.len(), 1);
    assert!(reloaded.get(&view).is_some());

    let file = dir.join(format!("{}.evcache.json", &id.key_hex()[..24]));
    let orig_json: serde_json::Value = serde_json::from_slice(&fs::read(&file)?)?;
    let ek = id.entry_key(&view);

    // 2. Injecting an extra plaintext field fails closed via deny_unknown_fields.
    let mut extra = orig_json.clone();
    extra["records"][&ek]["substring"] = serde_json::json!("raw-pii-leak");
    fs::write(&file, serde_json::to_vec(&extra)?)?;
    assert!(EvidenceCache::open(Some(&dir), id.clone()).is_err());

    // 3. Altering peak_risk fails closed via per-record integrity_sha256.
    let mut bad_peak = orig_json.clone();
    bad_peak["records"][&ek]["peak_risk"] = serde_json::json!(0.01);
    fs::write(&file, serde_json::to_vec(&bad_peak)?)?;
    assert!(EvidenceCache::open(Some(&dir), id.clone()).is_err());

    // 4. Removing a viterbi span fails closed.
    let mut bad_span = orig_json.clone();
    bad_span["records"][&ek]["viterbi_spans"] = serde_json::json!([]);
    fs::write(&file, serde_json::to_vec(&bad_span)?)?;
    assert!(EvidenceCache::open(Some(&dir), id.clone()).is_err());

    // 5. Swapping entry key / view-digest fails closed.
    let mut bad_key = orig_json.clone();
    let rec_val = bad_key["records"][&ek].clone();
    bad_key["records"] = serde_json::json!({ "0".repeat(64): rec_val });
    fs::write(&file, serde_json::to_vec(&bad_key)?)?;
    assert!(EvidenceCache::open(Some(&dir), id.clone()).is_err());

    // 6. Deleting a record (altering record set without updating manifest) fails closed.
    let mut bad_manifest = orig_json;
    bad_manifest["records"] = serde_json::json!({});
    fs::write(&file, serde_json::to_vec(&bad_manifest)?)?;
    assert!(EvidenceCache::open(Some(&dir), id).is_err());

    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn rejects_duplicate_blc3_record_keys_fail_closed() -> Result<()> {
    let dir = temp_cache_dir("dup-keys")?;
    let id = test_identity();
    let view = sha256_bytes(b"duplicate key view");
    let mut cache = EvidenceCache::open(Some(&dir), id.clone())?;
    cache.insert(sample_record(&view));
    cache.save()?;

    let file = dir.join(format!("{}.evcache.json", &id.key_hex()[..24]));
    let orig: serde_json::Value = serde_json::from_slice(&fs::read(&file)?)?;
    let ek = id.entry_key(&view);
    let rec_str = serde_json::to_string(&orig["records"][&ek])?;
    let mut poisoned = orig["records"][&ek].clone();
    poisoned["peak_risk"] = serde_json::json!(0.01);
    let poisoned_str = serde_json::to_string(&poisoned)?;
    let id_str = serde_json::to_string(&orig["identity"])?;
    let manifest = orig["manifest_sha256"].as_str().ok_or("missing manifest")?;

    // Case A: identical duplicate record key must fail closed.
    let dup_same = format!(
        r#"{{"version":3,"identity":{id_str},"manifest_sha256":"{manifest}","records":{{"{ek}":{rec_str},"{ek}":{rec_str}}}}}"#
    );
    fs::write(&file, dup_same)?;
    let err_same = EvidenceCache::open(Some(&dir), id.clone())
        .err()
        .ok_or("identical duplicate key unexpectedly accepted")?;
    assert!(
        err_same.to_string().contains("duplicate"),
        "unexpected error for identical duplicate key: {err_same}"
    );

    // Case B: poisoned first entry shadowed by valid second entry must fail closed.
    let dup_shadow = format!(
        r#"{{"version":3,"identity":{id_str},"manifest_sha256":"{manifest}","records":{{"{ek}":{poisoned_str},"{ek}":{rec_str}}}}}"#
    );
    fs::write(&file, dup_shadow)?;
    let err_shadow = EvidenceCache::open(Some(&dir), id)
        .err()
        .ok_or("shadowed duplicate key unexpectedly accepted")?;
    assert!(
        err_shadow.to_string().contains("duplicate"),
        "unexpected error for shadowed duplicate key: {err_shadow}"
    );

    fs::remove_dir_all(&dir)?;
    Ok(())
}
