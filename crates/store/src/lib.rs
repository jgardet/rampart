//! SQLite backend for `rampart_core::Store`.
use rampart_core::model::*;
use rampart_core::store::RefreshTake;
use rampart_core::{Store, StoreError, StoreResult};
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::sync::{Mutex, MutexGuard};

fn e(err: rusqlite::Error) -> StoreError {
    StoreError(err.to_string())
}

pub struct SqliteStore {
    conn: Mutex<Connection>,
}

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS realms(
  name TEXT PRIMARY KEY, display_name TEXT NOT NULL,
  access_ttl INTEGER NOT NULL, refresh_ttl INTEGER NOT NULL,
  require_totp INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS clients(
  realm TEXT NOT NULL, client_id TEXT NOT NULL, secret_hash TEXT,
  redirect_uris TEXT NOT NULL, public INTEGER NOT NULL, web_origins TEXT NOT NULL DEFAULT '[]',
  audience TEXT,
  PRIMARY KEY(realm, client_id));
CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY, realm TEXT NOT NULL, username TEXT NOT NULL, email TEXT,
  password_hash TEXT, enabled INTEGER NOT NULL, UNIQUE(realm, username));
CREATE TABLE IF NOT EXISTS auth_codes(
  code_hash TEXT PRIMARY KEY, realm TEXT NOT NULL, client_id TEXT NOT NULL, user_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL, scope TEXT NOT NULL, nonce TEXT, code_challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL, auth_time INTEGER NOT NULL, sid TEXT);
CREATE TABLE IF NOT EXISTS refresh_tokens(
  token_hash TEXT PRIMARY KEY, realm TEXT NOT NULL, client_id TEXT NOT NULL, user_id TEXT NOT NULL,
  scope TEXT NOT NULL, expires_at INTEGER NOT NULL, auth_time INTEGER NOT NULL,
  family TEXT NOT NULL DEFAULT '', used INTEGER NOT NULL DEFAULT 0, sid TEXT);
CREATE INDEX IF NOT EXISTS refresh_family ON refresh_tokens(family);
CREATE INDEX IF NOT EXISTS refresh_sid ON refresh_tokens(sid);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, realm TEXT NOT NULL, user_id TEXT NOT NULL,
  auth_time INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS passkeys(
  id TEXT NOT NULL, realm TEXT NOT NULL, user_id TEXT NOT NULL, name TEXT NOT NULL, data TEXT NOT NULL,
  created_at INTEGER NOT NULL, last_used INTEGER, PRIMARY KEY(realm, id));
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(realm, user_id);
CREATE TABLE IF NOT EXISTS user_totp(
  realm TEXT NOT NULL, user_id TEXT NOT NULL, secret TEXT NOT NULL,
  created_at INTEGER NOT NULL, last_step INTEGER, PRIMARY KEY(realm, user_id));
CREATE TABLE IF NOT EXISTS totp_recovery(
  realm TEXT NOT NULL, user_id TEXT NOT NULL, code_hash TEXT NOT NULL,
  PRIMARY KEY(realm, user_id, code_hash));
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, realm TEXT, actor TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE TABLE IF NOT EXISTS identity_providers(
  realm TEXT NOT NULL, alias TEXT NOT NULL, kind TEXT NOT NULL, client_id TEXT NOT NULL,
  client_secret TEXT NOT NULL, issuer TEXT, tenant TEXT, allowed_domains TEXT NOT NULL,
  auto_create INTEGER NOT NULL, PRIMARY KEY(realm, alias));
CREATE TABLE IF NOT EXISTS federated_identities(
  realm TEXT NOT NULL, alias TEXT NOT NULL, subject TEXT NOT NULL, user_id TEXT NOT NULL,
  email TEXT, created_at INTEGER NOT NULL, last_login INTEGER, PRIMARY KEY(realm, alias, subject));
CREATE INDEX IF NOT EXISTS federated_user ON federated_identities(realm, user_id);
CREATE TABLE IF NOT EXISTS realm_roles(
  realm TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(realm, name));
CREATE TABLE IF NOT EXISTS realm_groups(
  realm TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(realm, name));
CREATE TABLE IF NOT EXISTS user_roles(
  realm TEXT NOT NULL, user_id TEXT NOT NULL, role TEXT NOT NULL, PRIMARY KEY(realm, user_id, role));
CREATE TABLE IF NOT EXISTS user_groups(
  realm TEXT NOT NULL, user_id TEXT NOT NULL, group_name TEXT NOT NULL, PRIMARY KEY(realm, user_id, group_name));
CREATE TABLE IF NOT EXISTS client_roles(
  realm TEXT NOT NULL, client_id TEXT NOT NULL, role TEXT NOT NULL, PRIMARY KEY(realm, client_id, role));
CREATE TABLE IF NOT EXISTS realm_keys(
  id INTEGER PRIMARY KEY AUTOINCREMENT, realm TEXT NOT NULL, pem TEXT NOT NULL,
  created_at INTEGER NOT NULL, retired_at INTEGER);
CREATE INDEX IF NOT EXISTS realm_keys_realm ON realm_keys(realm);
";

impl SqliteStore {
    pub fn open(path: &str) -> StoreResult<Self> {
        let conn = if path == ":memory:" { Connection::open_in_memory() } else { Connection::open(path) }.map_err(e)?;
        // databases created by v0.2 lack these columns; add them before creating indexes that use them
        let has = |t: &str, col: &str| -> StoreResult<Option<bool>> {
            let mut st = conn.prepare(&format!("PRAGMA table_info({t})")).map_err(e)?;
            let names: Vec<String> = st.query_map([], |r| r.get::<_, String>(1)).map_err(e)?.collect::<Result<_, _>>().map_err(e)?;
            Ok(if names.is_empty() { None } else { Some(names.iter().any(|n| n == col)) })
        };
        for (t, col, ddl) in [
            ("refresh_tokens", "family", "TEXT NOT NULL DEFAULT ''"),
            ("refresh_tokens", "used", "INTEGER NOT NULL DEFAULT 0"),
            ("refresh_tokens", "sid", "TEXT"),
            ("auth_codes", "sid", "TEXT"),
            ("realms", "require_totp", "INTEGER NOT NULL DEFAULT 0"),
            ("clients", "web_origins", "TEXT NOT NULL DEFAULT '[]'"),
            ("clients", "audience", "TEXT"),
        ] {
            if has(t, col)? == Some(false) {
                conn.execute(&format!("ALTER TABLE {t} ADD COLUMN {col} {ddl}"), []).map_err(e)?;
            }
        }
        conn.execute_batch(SCHEMA).map_err(e)?;
        // v0.2/v0.3 kept one key per realm in `signing_keys`; carry it over as the active key (its age is
        // unknown, so the rotation clock starts now) and drop the old table.
        let legacy: i64 =
            conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='signing_keys'", [], |r| r.get(0)).map_err(e)?;
        if legacy > 0 {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
            conn.execute(
                "INSERT INTO realm_keys(realm,pem,created_at) SELECT realm,pem,?1 FROM signing_keys WHERE realm NOT IN (SELECT realm FROM realm_keys)",
                [now],
            )
            .map_err(e)?;
            conn.execute_batch("DROP TABLE signing_keys;").map_err(e)?;
        }
        Ok(Self { conn: Mutex::new(conn) })
    }
    fn c(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }
}

fn client_row(r: &Row) -> rusqlite::Result<Client> {
    let uris: String = r.get(3)?;
    let origins: String = r.get(5)?;
    Ok(Client {
        realm: r.get(0)?,
        client_id: r.get(1)?,
        secret_hash: r.get(2)?,
        redirect_uris: serde_json::from_str(&uris).unwrap_or_default(),
        public: r.get::<_, i64>(4)? != 0,
        web_origins: serde_json::from_str(&origins).unwrap_or_default(),
        audience: r.get(6)?,
    })
}

fn user_row(r: &Row) -> rusqlite::Result<User> {
    Ok(User { id: r.get(0)?, realm: r.get(1)?, username: r.get(2)?, email: r.get(3)?, password_hash: r.get(4)?, enabled: r.get::<_, i64>(5)? != 0 })
}

const IDP_COLS: &str = "realm, alias, kind, client_id, client_secret, issuer, tenant, allowed_domains, auto_create";
const FED_COLS: &str = "realm, alias, subject, user_id, email, created_at, last_login";

fn idp_row(r: &Row) -> rusqlite::Result<IdentityProvider> {
    let domains: String = r.get(7)?;
    Ok(IdentityProvider {
        realm: r.get(0)?,
        alias: r.get(1)?,
        kind: r.get(2)?,
        client_id: r.get(3)?,
        client_secret: r.get(4)?,
        issuer: r.get(5)?,
        tenant: r.get(6)?,
        allowed_domains: serde_json::from_str(&domains).unwrap_or_default(),
        auto_create: r.get::<_, i64>(8)? != 0,
    })
}

fn fed_row(r: &Row) -> rusqlite::Result<FederatedIdentity> {
    Ok(FederatedIdentity {
        realm: r.get(0)?,
        alias: r.get(1)?,
        subject: r.get(2)?,
        user_id: r.get(3)?,
        email: r.get(4)?,
        created_at: r.get(5)?,
        last_login: r.get(6)?,
    })
}

const USER_COLS: &str = "id, realm, username, email, password_hash, enabled";
const CLIENT_COLS: &str = "realm, client_id, secret_hash, redirect_uris, public, web_origins, audience";

impl Store for SqliteStore {
    fn list_realms(&self) -> StoreResult<Vec<Realm>> {
        let c = self.c();
        let mut st = c.prepare("SELECT name,display_name,access_ttl,refresh_ttl,require_totp FROM realms ORDER BY name").map_err(e)?;
        let rows = st
            .query_map([], |r| {
                Ok(Realm {
                    name: r.get(0)?,
                    display_name: r.get(1)?,
                    access_token_ttl_secs: r.get(2)?,
                    refresh_token_ttl_secs: r.get(3)?,
                    require_totp: r.get::<_, i64>(4)? != 0,
                })
            })
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn revoke_user_grants(&self, realm: &str, user_id: &str) -> StoreResult<()> {
        let c = self.c();
        c.execute("DELETE FROM sessions WHERE realm=?1 AND user_id=?2", params![realm, user_id]).map_err(e)?;
        c.execute("DELETE FROM refresh_tokens WHERE realm=?1 AND user_id=?2", params![realm, user_id]).map_err(e)?;
        Ok(())
    }

    fn add_audit(&self, ev: &AuditEvent) -> StoreResult<()> {
        self.c()
            .execute(
                "INSERT INTO audit(ts,realm,actor,action,detail) VALUES(?1,?2,?3,?4,?5)",
                params![ev.ts, ev.realm, ev.actor, ev.action, ev.detail],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn list_audit(&self, realm: Option<&str>, limit: usize) -> StoreResult<Vec<AuditEvent>> {
        let c = self.c();
        let map = |r: &Row| -> rusqlite::Result<AuditEvent> {
            Ok(AuditEvent { ts: r.get(0)?, realm: r.get(1)?, actor: r.get(2)?, action: r.get(3)?, detail: r.get(4)? })
        };
        let lim = limit.min(1000) as i64;
        match realm {
            Some(rl) => {
                let mut st = c.prepare("SELECT ts,realm,actor,action,detail FROM audit WHERE realm=?1 ORDER BY id DESC LIMIT ?2").map_err(e)?;
                let rows = st.query_map(params![rl, lim], map).map_err(e)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(e)
            }
            None => {
                let mut st = c.prepare("SELECT ts,realm,actor,action,detail FROM audit ORDER BY id DESC LIMIT ?1").map_err(e)?;
                let rows = st.query_map(params![lim], map).map_err(e)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(e)
            }
        }
    }

    fn upsert_realm(&self, r: &Realm) -> StoreResult<()> {
        self.c()
            .execute(
                "INSERT INTO realms(name,display_name,access_ttl,refresh_ttl,require_totp) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(name) DO UPDATE SET display_name=?2, access_ttl=?3, refresh_ttl=?4, require_totp=?5",
                params![r.name, r.display_name, r.access_token_ttl_secs, r.refresh_token_ttl_secs, r.require_totp as i64],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn get_realm(&self, name: &str) -> StoreResult<Option<Realm>> {
        self.c()
            .query_row("SELECT name,display_name,access_ttl,refresh_ttl,require_totp FROM realms WHERE name=?1", [name], |r| {
                Ok(Realm {
                    name: r.get(0)?,
                    display_name: r.get(1)?,
                    access_token_ttl_secs: r.get(2)?,
                    refresh_token_ttl_secs: r.get(3)?,
                    require_totp: r.get::<_, i64>(4)? != 0,
                })
            })
            .optional()
            .map_err(e)
    }

    fn upsert_client(&self, c: &Client) -> StoreResult<()> {
        let uris = serde_json::to_string(&c.redirect_uris).map_err(|x| StoreError(x.to_string()))?;
        let origins = serde_json::to_string(&c.web_origins).map_err(|x| StoreError(x.to_string()))?;
        self.c()
            .execute(
                "INSERT INTO clients(realm,client_id,secret_hash,redirect_uris,public,web_origins,audience) VALUES(?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(realm,client_id) DO UPDATE SET secret_hash=?3, redirect_uris=?4, public=?5, web_origins=?6, audience=?7",
                params![c.realm, c.client_id, c.secret_hash, uris, c.public as i64, origins, c.audience],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn get_client(&self, realm: &str, client_id: &str) -> StoreResult<Option<Client>> {
        self.c()
            .query_row(&format!("SELECT {CLIENT_COLS} FROM clients WHERE realm=?1 AND client_id=?2"), params![realm, client_id], client_row)
            .optional()
            .map_err(e)
    }

    fn list_clients(&self, realm: &str) -> StoreResult<Vec<Client>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT {CLIENT_COLS} FROM clients WHERE realm=?1 ORDER BY client_id")).map_err(e)?;
        let rows = st.query_map([realm], client_row).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn upsert_user(&self, u: &User) -> StoreResult<()> {
        self.c()
            .execute(
                "INSERT INTO users(id,realm,username,email,password_hash,enabled) VALUES(?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(id) DO UPDATE SET email=?4, password_hash=?5, enabled=?6",
                params![u.id, u.realm, u.username, u.email, u.password_hash, u.enabled as i64],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn get_user_by_username(&self, realm: &str, username: &str) -> StoreResult<Option<User>> {
        self.c()
            .query_row(&format!("SELECT {USER_COLS} FROM users WHERE realm=?1 AND username=?2"), params![realm, username], user_row)
            .optional()
            .map_err(e)
    }

    fn get_user_by_id(&self, realm: &str, id: &str) -> StoreResult<Option<User>> {
        self.c().query_row(&format!("SELECT {USER_COLS} FROM users WHERE realm=?1 AND id=?2"), params![realm, id], user_row).optional().map_err(e)
    }

    fn list_users(&self, realm: &str) -> StoreResult<Vec<User>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT {USER_COLS} FROM users WHERE realm=?1 ORDER BY username")).map_err(e)?;
        let rows = st.query_map([realm], user_row).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn delete_user(&self, realm: &str, user_id: &str) -> StoreResult<bool> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        for table in ["sessions", "refresh_tokens", "passkeys", "auth_codes", "federated_identities", "user_totp", "totp_recovery", "user_roles", "user_groups"] {
            tx.execute(&format!("DELETE FROM {table} WHERE realm=?1 AND user_id=?2"), params![realm, user_id]).map_err(e)?;
        }
        let n = tx.execute("DELETE FROM users WHERE realm=?1 AND id=?2", params![realm, user_id]).map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(n > 0)
    }

    fn save_auth_code(&self, a: &AuthCode) -> StoreResult<()> {
        self.c()
            .execute(
                "INSERT INTO auth_codes(code_hash,realm,client_id,user_id,redirect_uri,scope,nonce,code_challenge,expires_at,auth_time,sid)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    a.code_hash,
                    a.realm,
                    a.client_id,
                    a.user_id,
                    a.redirect_uri,
                    a.scope,
                    a.nonce,
                    a.code_challenge,
                    a.expires_at,
                    a.auth_time,
                    a.sid
                ],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn take_auth_code(&self, code_hash: &str) -> StoreResult<Option<AuthCode>> {
        self.c()
            .query_row(
                "DELETE FROM auth_codes WHERE code_hash=?1 RETURNING
                 code_hash,realm,client_id,user_id,redirect_uri,scope,nonce,code_challenge,expires_at,auth_time,sid",
                [code_hash],
                |r| {
                    Ok(AuthCode {
                        code_hash: r.get(0)?,
                        realm: r.get(1)?,
                        client_id: r.get(2)?,
                        user_id: r.get(3)?,
                        redirect_uri: r.get(4)?,
                        scope: r.get(5)?,
                        nonce: r.get(6)?,
                        code_challenge: r.get(7)?,
                        expires_at: r.get(8)?,
                        auth_time: r.get(9)?,
                        sid: r.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(e)
    }

    fn save_refresh(&self, t: &RefreshToken) -> StoreResult<()> {
        self.c()
            .execute(
                "INSERT INTO refresh_tokens(token_hash,realm,client_id,user_id,scope,expires_at,auth_time,family,sid)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![t.token_hash, t.realm, t.client_id, t.user_id, t.scope, t.expires_at, t.auth_time, t.family, t.sid],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn take_refresh(&self, token_hash: &str) -> StoreResult<RefreshTake> {
        let c = self.c();
        let fresh = c
            .query_row(
                "UPDATE refresh_tokens SET used=1 WHERE token_hash=?1 AND used=0 RETURNING
                 token_hash,realm,client_id,user_id,scope,expires_at,auth_time,family,sid",
                [token_hash],
                |r| {
                    Ok(RefreshToken {
                        token_hash: r.get(0)?,
                        realm: r.get(1)?,
                        client_id: r.get(2)?,
                        user_id: r.get(3)?,
                        scope: r.get(4)?,
                        expires_at: r.get(5)?,
                        auth_time: r.get(6)?,
                        family: r.get(7)?,
                        sid: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(e)?;
        if let Some(t) = fresh {
            return Ok(RefreshTake::Fresh(t));
        }
        let fam: Option<String> =
            c.query_row("SELECT family FROM refresh_tokens WHERE token_hash=?1", [token_hash], |r| r.get(0)).optional().map_err(e)?;
        Ok(match fam {
            Some(f) => RefreshTake::Reused(f),
            None => RefreshTake::Unknown,
        })
    }

    fn delete_refresh(&self, token_hash: &str, realm: &str, client_id: &str) -> StoreResult<()> {
        self.c()
            .execute(
                "DELETE FROM refresh_tokens WHERE family=(SELECT family FROM refresh_tokens WHERE token_hash=?1 AND realm=?2 AND client_id=?3)",
                params![token_hash, realm, client_id],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn delete_family(&self, family: &str) -> StoreResult<()> {
        self.c().execute("DELETE FROM refresh_tokens WHERE family=?1", [family]).map(|_| ()).map_err(e)
    }

    fn delete_refresh_by_session(&self, sid: &str) -> StoreResult<()> {
        self.c().execute("DELETE FROM refresh_tokens WHERE sid=?1", [sid]).map(|_| ()).map_err(e)
    }

    fn list_keys(&self, realm: &str) -> StoreResult<Vec<KeyRecord>> {
        let c = self.c();
        let mut st = c.prepare("SELECT id,realm,pem,created_at,retired_at FROM realm_keys WHERE realm=?1 ORDER BY id DESC").map_err(e)?;
        let rows = st
            .query_map([realm], |r| Ok(KeyRecord { id: r.get(0)?, realm: r.get(1)?, pem: r.get(2)?, created_at: r.get(3)?, retired_at: r.get(4)? }))
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn ensure_active_key(&self, realm: &str, candidate_pem: &str, now: i64) -> StoreResult<()> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        let active: i64 = tx.query_row("SELECT count(*) FROM realm_keys WHERE realm=?1 AND retired_at IS NULL", [realm], |r| r.get(0)).map_err(e)?;
        if active == 0 {
            tx.execute("INSERT INTO realm_keys(realm,pem,created_at) VALUES(?1,?2,?3)", params![realm, candidate_pem, now]).map_err(e)?;
        }
        tx.commit().map_err(e)
    }

    fn rotate_key(&self, realm: &str, new_pem: &str, now: i64) -> StoreResult<()> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute("UPDATE realm_keys SET retired_at=?2 WHERE realm=?1 AND retired_at IS NULL", params![realm, now]).map_err(e)?;
        tx.execute("INSERT INTO realm_keys(realm,pem,created_at) VALUES(?1,?2,?3)", params![realm, new_pem, now]).map_err(e)?;
        tx.commit().map_err(e)
    }

    fn set_key_pem(&self, id: i64, pem: &str) -> StoreResult<()> {
        self.c().execute("UPDATE realm_keys SET pem=?2 WHERE id=?1", params![id, pem]).map(|_| ()).map_err(e)
    }

    fn add_passkey(&self, p: &PasskeyRecord) -> StoreResult<()> {
        self.c()
            .execute(
                "INSERT INTO passkeys(id,realm,user_id,name,data,created_at,last_used) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![p.id, p.realm, p.user_id, p.name, p.data, p.created_at, p.last_used],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn list_passkeys(&self, realm: &str, user_id: &str) -> StoreResult<Vec<PasskeyRecord>> {
        let c = self.c();
        let mut st = c
            .prepare("SELECT id,realm,user_id,name,data,created_at,last_used FROM passkeys WHERE realm=?1 AND user_id=?2 ORDER BY created_at, id")
            .map_err(e)?;
        let rows = st
            .query_map(params![realm, user_id], |r| {
                Ok(PasskeyRecord {
                    id: r.get(0)?,
                    realm: r.get(1)?,
                    user_id: r.get(2)?,
                    name: r.get(3)?,
                    data: r.get(4)?,
                    created_at: r.get(5)?,
                    last_used: r.get(6)?,
                })
            })
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn update_passkey(&self, realm: &str, id: &str, data: &str, last_used: i64) -> StoreResult<()> {
        self.c()
            .execute("UPDATE passkeys SET data=?3, last_used=?4 WHERE realm=?1 AND id=?2", params![realm, id, data, last_used])
            .map(|_| ())
            .map_err(e)
    }

    fn delete_passkey(&self, realm: &str, user_id: &str, id: &str) -> StoreResult<bool> {
        self.c().execute("DELETE FROM passkeys WHERE realm=?1 AND user_id=?2 AND id=?3", params![realm, user_id, id]).map(|n| n > 0).map_err(e)
    }

    fn upsert_idp(&self, p: &IdentityProvider) -> StoreResult<()> {
        let domains = serde_json::to_string(&p.allowed_domains).map_err(|x| StoreError(x.to_string()))?;
        self.c()
            .execute(
                "INSERT INTO identity_providers(realm,alias,kind,client_id,client_secret,issuer,tenant,allowed_domains,auto_create)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 ON CONFLICT(realm,alias) DO UPDATE SET kind=?3,client_id=?4,client_secret=?5,issuer=?6,tenant=?7,allowed_domains=?8,auto_create=?9",
                params![p.realm, p.alias, p.kind, p.client_id, p.client_secret, p.issuer, p.tenant, domains, p.auto_create as i64],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn list_idps(&self, realm: &str) -> StoreResult<Vec<IdentityProvider>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT {IDP_COLS} FROM identity_providers WHERE realm=?1 ORDER BY alias")).map_err(e)?;
        let rows = st.query_map([realm], idp_row).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn get_idp(&self, realm: &str, alias: &str) -> StoreResult<Option<IdentityProvider>> {
        self.c()
            .query_row(&format!("SELECT {IDP_COLS} FROM identity_providers WHERE realm=?1 AND alias=?2"), params![realm, alias], idp_row)
            .optional()
            .map_err(e)
    }

    fn set_idp_secret(&self, realm: &str, alias: &str, secret: &str) -> StoreResult<()> {
        self.c()
            .execute("UPDATE identity_providers SET client_secret=?3 WHERE realm=?1 AND alias=?2", params![realm, alias, secret])
            .map(|_| ())
            .map_err(e)
    }

    fn find_identity(&self, realm: &str, alias: &str, subject: &str) -> StoreResult<Option<FederatedIdentity>> {
        self.c()
            .query_row(
                &format!("SELECT {FED_COLS} FROM federated_identities WHERE realm=?1 AND alias=?2 AND subject=?3"),
                params![realm, alias, subject],
                fed_row,
            )
            .optional()
            .map_err(e)
    }

    fn link_identity(&self, f: &FederatedIdentity) -> StoreResult<bool> {
        self.c()
            .execute(
                "INSERT OR IGNORE INTO federated_identities(realm,alias,subject,user_id,email,created_at,last_login) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![f.realm, f.alias, f.subject, f.user_id, f.email, f.created_at, f.last_login],
            )
            .map(|n| n > 0)
            .map_err(e)
    }

    fn list_identities(&self, realm: &str, user_id: &str) -> StoreResult<Vec<FederatedIdentity>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT {FED_COLS} FROM federated_identities WHERE realm=?1 AND user_id=?2 ORDER BY alias")).map_err(e)?;
        let rows = st.query_map(params![realm, user_id], fed_row).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn unlink_identity(&self, realm: &str, user_id: &str, alias: &str) -> StoreResult<bool> {
        self.c()
            .execute("DELETE FROM federated_identities WHERE realm=?1 AND user_id=?2 AND alias=?3", params![realm, user_id, alias])
            .map(|n| n > 0)
            .map_err(e)
    }

    fn touch_identity(&self, realm: &str, alias: &str, subject: &str, now: i64) -> StoreResult<()> {
        self.c()
            .execute("UPDATE federated_identities SET last_login=?4 WHERE realm=?1 AND alias=?2 AND subject=?3", params![realm, alias, subject, now])
            .map(|_| ())
            .map_err(e)
    }

    fn find_users_by_email(&self, realm: &str, email: &str) -> StoreResult<Vec<User>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT {USER_COLS} FROM users WHERE realm=?1 AND lower(email)=lower(?2) ORDER BY username")).map_err(e)?;
        let rows = st.query_map(params![realm, email], user_row).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn create_totp(&self, rec: &TotpRecord, recovery_hashes: &[String]) -> StoreResult<bool> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO user_totp(realm,user_id,secret,created_at,last_step) VALUES(?1,?2,?3,?4,?5)",
                params![rec.realm, rec.user_id, rec.secret, rec.created_at, rec.last_step],
            )
            .map_err(e)?;
        if inserted == 0 {
            return Ok(false);
        }
        for h in recovery_hashes {
            tx.execute("INSERT INTO totp_recovery(realm,user_id,code_hash) VALUES(?1,?2,?3)", params![rec.realm, rec.user_id, h]).map_err(e)?;
        }
        tx.commit().map_err(e)?;
        Ok(true)
    }

    fn save_totp(&self, rec: &TotpRecord, recovery_hashes: &[String]) -> StoreResult<()> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute(
            "INSERT INTO user_totp(realm,user_id,secret,created_at,last_step) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(realm,user_id) DO UPDATE SET secret=?3, last_step=?5",
            params![rec.realm, rec.user_id, rec.secret, rec.created_at, rec.last_step],
        )
        .map_err(e)?;
        tx.execute("DELETE FROM totp_recovery WHERE realm=?1 AND user_id=?2", params![rec.realm, rec.user_id]).map_err(e)?;
        for h in recovery_hashes {
            tx.execute("INSERT INTO totp_recovery(realm,user_id,code_hash) VALUES(?1,?2,?3)", params![rec.realm, rec.user_id, h]).map_err(e)?;
        }
        tx.commit().map_err(e)
    }

    fn get_totp(&self, realm: &str, user_id: &str) -> StoreResult<Option<TotpRecord>> {
        let c = self.c();
        c.query_row(
            "SELECT t.secret,t.created_at,t.last_step,(SELECT count(*) FROM totp_recovery r WHERE r.realm=t.realm AND r.user_id=t.user_id)
             FROM user_totp t WHERE t.realm=?1 AND t.user_id=?2",
            params![realm, user_id],
            |r| {
                Ok(TotpRecord {
                    realm: realm.to_string(),
                    user_id: user_id.to_string(),
                    secret: r.get(0)?,
                    created_at: r.get(1)?,
                    last_step: r.get(2)?,
                    recovery_count: r.get::<_, i64>(3)? as usize,
                })
            },
        )
        .optional()
        .map_err(e)
    }

    fn list_totp(&self, realm: &str) -> StoreResult<Vec<TotpRecord>> {
        let c = self.c();
        let mut st = c
            .prepare(
                "SELECT t.user_id,t.secret,t.created_at,t.last_step,(SELECT count(*) FROM totp_recovery r WHERE r.realm=t.realm AND r.user_id=t.user_id)
                 FROM user_totp t WHERE t.realm=?1 ORDER BY t.user_id",
            )
            .map_err(e)?;
        let rows = st
            .query_map([realm], |r| {
                Ok(TotpRecord {
                    realm: realm.to_string(),
                    user_id: r.get(0)?,
                    secret: r.get(1)?,
                    created_at: r.get(2)?,
                    last_step: r.get(3)?,
                    recovery_count: r.get::<_, i64>(4)? as usize,
                })
            })
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn delete_totp(&self, realm: &str, user_id: &str) -> StoreResult<bool> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute("DELETE FROM totp_recovery WHERE realm=?1 AND user_id=?2", params![realm, user_id]).map_err(e)?;
        let n = tx.execute("DELETE FROM user_totp WHERE realm=?1 AND user_id=?2", params![realm, user_id]).map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(n > 0)
    }

    fn mark_totp_step(&self, realm: &str, user_id: &str, step: i64) -> StoreResult<bool> {
        self.c()
            .execute(
                "UPDATE user_totp SET last_step=?3 WHERE realm=?1 AND user_id=?2 AND (last_step IS NULL OR last_step<?3)",
                params![realm, user_id, step],
            )
            .map(|n| n > 0)
            .map_err(e)
    }

    fn consume_totp_recovery(&self, realm: &str, user_id: &str, code_hash: &str) -> StoreResult<bool> {
        self.c()
            .execute("DELETE FROM totp_recovery WHERE realm=?1 AND user_id=?2 AND code_hash=?3", params![realm, user_id, code_hash])
            .map(|n| n > 0)
            .map_err(e)
    }

    fn set_totp_secret(&self, realm: &str, user_id: &str, secret: &str) -> StoreResult<()> {
        self.c().execute("UPDATE user_totp SET secret=?3 WHERE realm=?1 AND user_id=?2", params![realm, user_id, secret]).map(|_| ()).map_err(e)
    }

    fn upsert_role(&self, realm: &str, name: &str) -> StoreResult<()> {
        self.c().execute("INSERT OR IGNORE INTO realm_roles(realm,name) VALUES(?1,?2)", params![realm, name]).map(|_| ()).map_err(e)
    }

    fn list_roles(&self, realm: &str) -> StoreResult<Vec<String>> {
        let c = self.c();
        let mut st = c.prepare("SELECT name FROM realm_roles WHERE realm=?1 ORDER BY name").map_err(e)?;
        let rows = st.query_map([realm], |r| r.get(0)).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn upsert_group(&self, realm: &str, name: &str) -> StoreResult<()> {
        self.c().execute("INSERT OR IGNORE INTO realm_groups(realm,name) VALUES(?1,?2)", params![realm, name]).map(|_| ()).map_err(e)
    }

    fn list_groups(&self, realm: &str) -> StoreResult<Vec<String>> {
        let c = self.c();
        let mut st = c.prepare("SELECT name FROM realm_groups WHERE realm=?1 ORDER BY name").map_err(e)?;
        let rows = st.query_map([realm], |r| r.get(0)).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn set_user_roles(&self, realm: &str, user_id: &str, roles: &[String]) -> StoreResult<()> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute("DELETE FROM user_roles WHERE realm=?1 AND user_id=?2", params![realm, user_id]).map_err(e)?;
        for r in roles {
            tx.execute("INSERT OR IGNORE INTO user_roles(realm,user_id,role) VALUES(?1,?2,?3)", params![realm, user_id, r]).map_err(e)?;
        }
        tx.commit().map_err(e)
    }

    fn user_roles(&self, realm: &str, user_id: &str) -> StoreResult<Vec<String>> {
        let c = self.c();
        let mut st = c.prepare("SELECT role FROM user_roles WHERE realm=?1 AND user_id=?2 ORDER BY role").map_err(e)?;
        let rows = st.query_map(params![realm, user_id], |r| r.get(0)).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn set_user_groups(&self, realm: &str, user_id: &str, groups: &[String]) -> StoreResult<()> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute("DELETE FROM user_groups WHERE realm=?1 AND user_id=?2", params![realm, user_id]).map_err(e)?;
        for g in groups {
            tx.execute("INSERT OR IGNORE INTO user_groups(realm,user_id,group_name) VALUES(?1,?2,?3)", params![realm, user_id, g]).map_err(e)?;
        }
        tx.commit().map_err(e)
    }

    fn user_groups(&self, realm: &str, user_id: &str) -> StoreResult<Vec<String>> {
        let c = self.c();
        let mut st = c.prepare("SELECT group_name FROM user_groups WHERE realm=?1 AND user_id=?2 ORDER BY group_name").map_err(e)?;
        let rows = st.query_map(params![realm, user_id], |r| r.get(0)).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn set_client_roles(&self, realm: &str, client_id: &str, roles: &[String]) -> StoreResult<()> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute("DELETE FROM client_roles WHERE realm=?1 AND client_id=?2", params![realm, client_id]).map_err(e)?;
        for r in roles {
            tx.execute("INSERT OR IGNORE INTO client_roles(realm,client_id,role) VALUES(?1,?2,?3)", params![realm, client_id, r]).map_err(e)?;
        }
        tx.commit().map_err(e)
    }

    fn client_roles(&self, realm: &str, client_id: &str) -> StoreResult<Vec<String>> {
        let c = self.c();
        let mut st = c.prepare("SELECT role FROM client_roles WHERE realm=?1 AND client_id=?2 ORDER BY role").map_err(e)?;
        let rows = st.query_map(params![realm, client_id], |r| r.get(0)).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn save_session(&self, x: &Session) -> StoreResult<()> {
        self.c()
            .execute(
                "INSERT INTO sessions(token_hash,realm,user_id,auth_time,expires_at) VALUES(?1,?2,?3,?4,?5)",
                params![x.token_hash, x.realm, x.user_id, x.auth_time, x.expires_at],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn get_session(&self, token_hash: &str) -> StoreResult<Option<Session>> {
        self.c()
            .query_row("SELECT token_hash,realm,user_id,auth_time,expires_at FROM sessions WHERE token_hash=?1", [token_hash], |r| {
                Ok(Session { token_hash: r.get(0)?, realm: r.get(1)?, user_id: r.get(2)?, auth_time: r.get(3)?, expires_at: r.get(4)? })
            })
            .optional()
            .map_err(e)
    }

    fn delete_session(&self, token_hash: &str) -> StoreResult<()> {
        self.c().execute("DELETE FROM sessions WHERE token_hash=?1", [token_hash]).map(|_| ()).map_err(e)
    }

    fn purge_expired(&self, now: i64) -> StoreResult<usize> {
        let c = self.c();
        let sess = c.execute("DELETE FROM sessions WHERE expires_at<?1", [now]).map_err(e)?;
        let a = c.execute("DELETE FROM auth_codes WHERE expires_at<?1", [now]).map_err(e)?;
        let b = c.execute("DELETE FROM refresh_tokens WHERE expires_at<?1", [now]).map_err(e)?;
        let aud = c.execute("DELETE FROM audit WHERE ts<?1", [now - 180 * 86400]).map_err(e)?;
        // retired signing keys: far beyond any token lifetime
        let keys = c.execute("DELETE FROM realm_keys WHERE retired_at IS NOT NULL AND retired_at<?1", [now - 90 * 86400]).map_err(e)?;
        Ok(a + b + sess + aud + keys)
    }
}
