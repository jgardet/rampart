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
    // reopening is idempotent
    SqliteStore::open(path.to_str().unwrap()).unwrap();
    let _ = std::fs::remove_file(&path);
}
