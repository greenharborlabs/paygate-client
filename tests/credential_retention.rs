//! Saving one credential must not discard others whose secret can't be read
//! right now, for example while the OS keyring is busy or waiting for approval.
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use paygate::state::cache::{CachedCredential, CredentialScope, FileCredentialCache};

fn credential(id: &str) -> CachedCredential {
    CachedCredential {
        credential_id: id.into(),
        scope: CredentialScope {
            namespace: "default".into(),
            request_key: format!("request-{id}"),
            origin_host: Some(format!("{id}.test:443")),
            service: Some("orders".into()),
            protocol: "Payment".into(),
            payer_backend: "breez".into(),
            policy_hash: "policy".into(),
        },
        authorization: format!("Payment secret-{id}"),
        created_at: 1,
        expires_at: None,
        max_uses: None,
        use_count: 0,
        last_success_at: None,
        last_rejected_at: None,
        payment_hash: None,
        challenge_id: None,
        secret_storage: None,
    }
}

fn ids(cache: &FileCredentialCache) -> Vec<String> {
    cache
        .list_metadata()
        .unwrap()
        .into_iter()
        .map(|credential| credential.credential_id)
        .collect()
}

#[test]
fn saving_keeps_other_credentials_whose_secret_is_unreadable() {
    let root = std::env::temp_dir().join(format!("paygate-retention-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();
    let path = root.join("credentials.json");
    // The metadata points at a keyring secret that no store can return.
    let unreadable = format!("unreadable-{}", std::process::id());
    let mut entry = serde_json::to_value(credential(&unreadable)).unwrap();
    entry["authorization"] = serde_json::Value::Null;
    entry["secretStorage"] = "keyring".into();
    fs::write(
        &path,
        serde_json::json!({"version": 1, "credentials": [entry]}).to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let cache = FileCredentialCache::new(&path, None).unwrap();
    let saved = format!("saved-{}", std::process::id());
    let both = [unreadable.clone(), saved.clone()];

    cache.put(credential(&saved)).unwrap();
    assert_eq!(ids(&cache), both);
    cache.mark_success(&saved, 5).unwrap();
    assert_eq!(ids(&cache), both);
    let readable = cache.list().unwrap();
    assert_eq!(readable.len(), 1);
    assert_eq!(readable[0].authorization, format!("Payment secret-{saved}"));
    assert_eq!(readable[0].last_success_at, Some(5));

    // The unreadable credential still blocks its own request before payment.
    let scope = credential(&unreadable).scope;
    assert!(cache.claim_scoped_fail_closed(&scope, 6).is_err());

    cache.delete(&saved).unwrap();
    assert_eq!(ids(&cache), [unreadable]);
    assert_eq!(cache.purge(None, None, true).unwrap(), 1);
    assert!(ids(&cache).is_empty());
    fs::remove_dir_all(root).unwrap();
}
