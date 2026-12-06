use rampart_core::model::{TotpRecord, User};
use rampart_core::Store;
use rampart_store::SqliteStore;

fn rec(secret: &str) -> TotpRecord {
    TotpRecord { realm: "demo".into(), user_id: "u1".into(), secret: secret.into(), created_at: 100, last_step: Some(10), recovery_count: 2 }
}

#[test]
fn totp_storage_replays_recovery_codes_and_delete_are_atomic() {
    let store = SqliteStore::open(":memory:").unwrap();
    let hashes = vec!["h1".to_string(), "h2".to_string()];
    assert!(store.create_totp(&rec("SECRET"), &hashes).unwrap());
    assert!(!store.create_totp(&rec("ATTACKER"), &["evil".into()]).unwrap(), "creation never replaces an existing enrollment");
    assert_eq!(store.get_totp("demo", "u1").unwrap().unwrap().secret, "SECRET");
    assert!(!store.consume_totp_recovery("demo", "u1", "evil").unwrap());
    let got = store.get_totp("demo", "u1").unwrap().unwrap();
    assert_eq!((got.secret.as_str(), got.last_step, got.recovery_count), ("SECRET", Some(10), 2));
    assert_eq!(store.list_totp("demo").unwrap().len(), 1);

    assert!(!store.mark_totp_step("demo", "u1", 10).unwrap(), "same step is replay");
    assert!(!store.mark_totp_step("demo", "u1", 9).unwrap(), "older step is replay");
    assert!(store.mark_totp_step("demo", "u1", 11).unwrap());
    assert!(!store.mark_totp_step("demo", "u1", 10).unwrap());

    assert!(store.consume_totp_recovery("demo", "u1", "h1").unwrap());
    assert!(!store.consume_totp_recovery("demo", "u1", "h1").unwrap(), "one use only");
    assert!(!store.consume_totp_recovery("demo", "u1", "wrong").unwrap());
    assert_eq!(store.get_totp("demo", "u1").unwrap().unwrap().recovery_count, 1);

    store.save_totp(&rec("NEWSECRET"), &["h3".into()]).unwrap();
    let got = store.get_totp("demo", "u1").unwrap().unwrap();
    assert_eq!((got.secret.as_str(), got.recovery_count), ("NEWSECRET", 1));
    store.set_totp_secret("demo", "u1", "SEALED").unwrap();
    assert_eq!(store.get_totp("demo", "u1").unwrap().unwrap().secret, "SEALED");

    store
        .upsert_user(&User { id: "u1".into(), realm: "demo".into(), username: "alice".into(), email: None, password_hash: None, enabled: true })
        .unwrap();
    assert!(store.delete_user("demo", "u1").unwrap());
    assert!(store.get_totp("demo", "u1").unwrap().is_none(), "user deletion removes TOTP state");
}

#[test]
fn delete_totp_removes_secret_and_recovery_codes() {
    let store = SqliteStore::open(":memory:").unwrap();
    store.save_totp(&rec("SECRET"), &["h1".into()]).unwrap();
    assert!(store.delete_totp("demo", "u1").unwrap());
    assert!(!store.delete_totp("demo", "u1").unwrap());
    assert!(store.get_totp("demo", "u1").unwrap().is_none());
    assert!(!store.consume_totp_recovery("demo", "u1", "h1").unwrap());
}
