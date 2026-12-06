//! A database created by v0.2 (no family/used/sid columns) must open and keep working.
use rampart_core::spec::{apply, RealmSpec};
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
             INSERT INTO refresh_tokens VALUES('old-hash','r','c','u','openid',9999999999,1);
             CREATE TABLE clients(realm TEXT NOT NULL, client_id TEXT NOT NULL, secret_hash TEXT,
               redirect_uris TEXT NOT NULL, public INTEGER NOT NULL, PRIMARY KEY(realm, client_id));
             INSERT INTO clients VALUES('r','old-client',NULL,'[]',1);",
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
    assert_eq!(
        store.get_client("r", "old-client").unwrap().unwrap().id_token_signed_response_alg,
        "ES256",
        "pre-migration clients default to the historical signing algorithm"
    );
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
        c.execute_batch("CREATE TABLE signing_keys(realm TEXT PRIMARY KEY, pem TEXT NOT NULL); INSERT INTO signing_keys VALUES('demo','LEGACY-PEM');").unwrap();
    }
    let store = SqliteStore::open(path.to_str().unwrap()).unwrap();
    let keys = store.list_keys("demo").unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!((keys[0].alg.as_str(), keys[0].pem.as_str(), keys[0].retired_at), ("ES256", "LEGACY-PEM", None));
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
    store.ensure_active_key("r", "ES256", "K1", 10).unwrap();
    store.ensure_active_key("r", "ES256", "K2", 11).unwrap(); // must not add a second active key
    assert_eq!(store.list_keys("r").unwrap().len(), 1);
    store.rotate_key("r", "ES256", "K3", 20).unwrap();
    let keys = store.list_keys("r").unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!((keys[0].pem.as_str(), keys[0].retired_at), ("K3", None), "newest first, active");
    assert_eq!((keys[1].pem.as_str(), keys[1].retired_at), ("K1", Some(20)));
    assert!(store.list_keys("other").unwrap().is_empty(), "keys are per realm");
}


#[test]
fn realm_keys_gain_algorithm_metadata_on_open() {
    let path = std::env::temp_dir().join(format!("rampart-keyalg-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE realm_keys(id INTEGER PRIMARY KEY AUTOINCREMENT, realm TEXT NOT NULL, pem TEXT NOT NULL,
               created_at INTEGER NOT NULL, retired_at INTEGER);
             INSERT INTO realm_keys(realm,pem,created_at) VALUES('demo','OLD-PEM',1);",
        )
        .unwrap();
    }
    let store = SqliteStore::open(path.to_str().unwrap()).unwrap();
    let keys = store.list_keys("demo").unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].alg, "ES256");
    SqliteStore::open(path.to_str().unwrap()).unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn key_rotation_is_independent_per_algorithm() {
    let store = SqliteStore::open(":memory:").unwrap();
    store.ensure_active_key("r", "ES256", "EC1", 10).unwrap();
    store.ensure_active_key("r", "FUTURE", "PQ1", 10).unwrap();
    store.rotate_key("r", "ES256", "EC2", 20).unwrap();
    let keys = store.list_keys("r").unwrap();
    assert_eq!(keys.len(), 3);
    assert_eq!(
        keys.iter().filter(|k| k.retired_at.is_none()).map(|k| k.alg.as_str()).collect::<Vec<_>>(),
        vec!["ES256", "FUTURE"],
        "one active key per algorithm"
    );
    let future = keys.iter().find(|k| k.alg == "FUTURE").unwrap();
    assert_eq!((future.pem.as_str(), future.retired_at), ("PQ1", None), "ES256 rotation leaves other algorithms active");
    let retired_ec = keys.iter().find(|k| k.pem == "EC1").unwrap();
    assert_eq!(retired_ec.retired_at, Some(20));
}


#[test]
fn client_signing_algorithm_defaults_and_is_preserved_when_spec_omits_it() {
    let store = SqliteStore::open(":memory:").unwrap();
    let spec = RealmSpec::from_yaml(
        r#"
realm: demo
clients:
  - client_id: web
    public: true
    redirect_uris: ["https://app.example/cb"]
"#,
    )
    .unwrap();
    apply(&store, &spec, false).unwrap();
    assert_eq!(
        store.get_client("demo", "web").unwrap().unwrap().id_token_signed_response_alg,
        "ES256",
        "a new client receives the historical default"
    );

    // Simulate a future algorithm outside the spec layer: the store is deliberately algorithm-agnostic.
    let mut client = store.get_client("demo", "web").unwrap().unwrap();
    client.id_token_signed_response_alg = "FUTURE".into();
    store.upsert_client(&client).unwrap();
    apply(&store, &spec, false).unwrap();
    assert_eq!(
        store.get_client("demo", "web").unwrap().unwrap().id_token_signed_response_alg,
        "FUTURE",
        "omitting the optional spec field must not reset a migrated client"
    );
}
