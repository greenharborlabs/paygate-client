//! A machine without a keyring service, such as a headless Linux server, must
//! keep credentials in the owner-only file instead of failing to save them.
#![cfg(target_os = "linux")]
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use paygate::state::cache::{CachedCredential, CredentialScope, FileCredentialCache};

const CHILD: &str = "PAYGATE_TEST_WITHOUT_KEYRING";

#[test]
fn credentials_use_the_owner_only_file_when_no_keyring_service_exists() {
    // The keyring address is process-wide, so point a child process at a bus
    // that does not exist rather than changing this one.
    if std::env::var_os(CHILD).is_none() {
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture"])
            .arg("credentials_use_the_owner_only_file_when_no_keyring_service_exists")
            .env(CHILD, "1")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/nonexistent/paygate-test-bus",
            )
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let root = std::env::temp_dir().join(format!("paygate-no-keyring-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let path = root.join("credentials.json");
    let scope = CredentialScope {
        namespace: "default".into(),
        request_key: "request".into(),
        origin_host: Some("a.test:443".into()),
        service: Some("orders".into()),
        protocol: "Payment".into(),
        payer_backend: "breez".into(),
        policy_hash: "policy".into(),
    };
    let cache = FileCredentialCache::new(&path, Some("default")).unwrap();
    // Saving is the first keyring access a paid request makes.
    cache
        .put(CachedCredential {
            credential_id: "one".into(),
            scope: scope.clone(),
            authorization: "Payment secret-one".into(),
            created_at: 1,
            expires_at: None,
            max_uses: None,
            use_count: 0,
            last_success_at: None,
            last_rejected_at: None,
            payment_hash: None,
            challenge_id: None,
            secret_storage: None,
        })
        .expect("save without a keyring service");

    let fallback = path.with_extension("keyring.json");
    let mode = fs::metadata(&fallback).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!fs::read_to_string(&path).unwrap().contains("secret-one"));

    let claimed = cache.claim_scoped_fail_closed(&scope, 2).unwrap().unwrap();
    assert_eq!(claimed.authorization, "Payment secret-one");
    assert_eq!(cache.purge(None, None, true).unwrap(), 1);
    assert!(
        !fs::read_to_string(&fallback)
            .unwrap()
            .contains("secret-one")
    );
    fs::remove_dir_all(root).unwrap();
}
