//! A database created by v0.2 (no family/used/sid columns) must open and keep working.
use rampart_core::store::RefreshTake;
use rampart_core::Store;
use rampart_store::SqliteStore;

#[test]
fn opens_v02_database_and_adds_columns() {
    let path = std::env::temp_dir().join(format!("rampart-migrate-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE auth_codes(code_hash TEXT PRIMARY KEY, realm TEXT NOT NULL, client_id TEXT NOT NULL, user_id TEXT NOT NULL,
               redirect_uri TEXT NOT NULL, scope TEXT NOT NULL, nonce TEXT, code_challenge TEXT NOT NULL,
               expires_at INTEGER NOT NULL, auth_time INTEGER NOT NULL);
             CREATE TABLE refresh_tokens(token_hash TEXT PRIMARY KEY, realm TEXT NOT NULL, client_id TEXT NOT NULL, user_id TEXT NOT NULL,
               scope TEXT NOT NULL, expires_at INTEGER NOT NULL, auth_time INTEGER NOT NULL);
             CREATE TABLE realms(name TEXT PRIMARY KEY, display_name TEXT NOT NULL, access_ttl INTEGER NOT NULL, refresh_ttl INTEGER NOT NULL);
             INSERT INTO realms VALUES('r','Realm',300,2592000);
             INSERT INTO refresh_tokens VALUES('old-hash','r','c','u','openid',9999999999,1);",
        )
        .unwrap();
    }
    let store = SqliteStore::open(path.to_str().unwrap()).expect("migration must succeed");
    match store.take_refresh("old-hash").unwrap() {
        RefreshTake::Fresh(t) => assert_eq!((t.family.as_str(), t.sid), ("", None)),
        _ => panic!("pre-migration token should still be redeemable once"),
    }
    assert!(matches!(store.take_refresh("old-hash").unwrap(), RefreshTake::Reused(_)));
    assert!(matches!(store.take_refresh("nope").unwrap(), RefreshTake::Unknown));
    assert!(!store.get_realm("r").unwrap().unwrap().require_totp, "existing realms keep TOTP opt-in");
    // reopening is idempotent
    SqliteStore::open(path.to_str().unwrap()).unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn legacy_signing_keys_become_the_active_key() {
    let path = std::env::temp_dir().join(format!("rampart-keys-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE signing_keys(realm TEXT PRIMARY KEY, pem TEXT NOT NULL); INSERT INTO signing_keys VALUES('demo','LEGACY-PEM');",
        )
        .unwrap();
    }
    let store = SqliteStore::open(path.to_str().unwrap()).unwrap();
    let keys = store.list_keys("demo").unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!((keys[0].pem.as_str(), keys[0].retired_at), ("LEGACY-PEM", None));
    let c = rusqlite::Connection::open(&path).unwrap();
    let left: i64 = c.query_row("SELECT count(*) FROM sqlite_master WHERE name='signing_keys'", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 0, "legacy table is dropped");
    SqliteStore::open(path.to_str().unwrap()).unwrap(); // reopening is idempotent
    assert_eq!(store.list_keys("demo").unwrap().len(), 1);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn rotation_is_atomic_and_ensure_is_a_no_op_when_a_key_exists() {
    let store = SqliteStore::open(":memory:").unwrap();
    store.ensure_active_key("r", "K1", 10).unwrap();
    store.ensure_active_key("r", "K2", 11).unwrap(); // must not add a second active key
    assert_eq!(store.list_keys("r").unwrap().len(), 1);
    store.rotate_key("r", "K3", 20).unwrap();
    let keys = store.list_keys("r").unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!((keys[0].pem.as_str(), keys[0].retired_at), ("K3", None), "newest first, active");
    assert_eq!((keys[1].pem.as_str(), keys[1].retired_at), ("K1", Some(20)));
    assert!(store.list_keys("other").unwrap().is_empty(), "keys are per realm");
}
