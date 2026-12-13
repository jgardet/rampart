use crate::model::*;
use std::fmt;

#[derive(Debug)]
pub struct StoreError(pub String);
impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "store error: {}", self.0)
    }
}
impl std::error::Error for StoreError {}
/// Outcome of redeeming a refresh token.
pub enum RefreshTake {
    Fresh(RefreshToken),
    /// The token was already used: carries its family so the caller can revoke it.
    Reused(String),
    Unknown,
}
pub type StoreResult<T> = Result<T, StoreError>;

/// Persistence boundary. Synchronous on purpose: backends are expected to be fast
/// (SQLite now, Postgres later behind a pool); callers wrap heavy work in `spawn_blocking`.
pub trait Store: Send + Sync {
    fn list_realms(&self) -> StoreResult<Vec<Realm>>;
    /// Ends every SSO session and deletes every refresh token (offline ones included) of a user.
    fn revoke_user_grants(&self, realm: &str, user_id: &str) -> StoreResult<()>;
    fn add_audit(&self, e: &AuditEvent) -> StoreResult<()>;
    /// Newest first.
    fn list_audit(&self, realm: Option<&str>, limit: usize) -> StoreResult<Vec<AuditEvent>>;

    fn upsert_realm(&self, r: &Realm) -> StoreResult<()>;
    fn get_realm(&self, name: &str) -> StoreResult<Option<Realm>>;

    fn upsert_client(&self, c: &Client) -> StoreResult<()>;
    fn get_client(&self, realm: &str, client_id: &str) -> StoreResult<Option<Client>>;
    fn list_clients(&self, realm: &str) -> StoreResult<Vec<Client>>;

    fn upsert_user(&self, u: &User) -> StoreResult<()>;
    fn get_user_by_username(&self, realm: &str, username: &str) -> StoreResult<Option<User>>;
    fn get_user_by_id(&self, realm: &str, id: &str) -> StoreResult<Option<User>>;
    fn list_users(&self, realm: &str) -> StoreResult<Vec<User>>;
    /// Deletes the user together with their sessions, refresh tokens, pending auth codes and passkeys.
    /// Returns whether the user existed.
    fn delete_user(&self, realm: &str, user_id: &str) -> StoreResult<bool>;

    fn save_auth_code(&self, c: &AuthCode) -> StoreResult<()>;
    /// Atomically fetch-and-delete: a code can be redeemed exactly once.
    fn take_auth_code(&self, code_hash: &str) -> StoreResult<Option<AuthCode>>;

    fn save_refresh(&self, t: &RefreshToken) -> StoreResult<()>;
    /// Atomically marks the token used (rotation). Used tokens are kept until they expire so that
    /// a replay can be told apart from an unknown token.
    fn take_refresh(&self, token_hash: &str) -> StoreResult<RefreshTake>;
    /// Revokes the whole family of the given token (RFC 7009 revocation).
    fn delete_refresh(&self, token_hash: &str, realm: &str, client_id: &str) -> StoreResult<()>;
    fn delete_family(&self, family: &str) -> StoreResult<()>;
    fn delete_refresh_by_session(&self, sid: &str) -> StoreResult<()>;

    /// All keys of a realm, newest first. The active key is the one with `retired_at == None`.
    fn list_keys(&self, realm: &str) -> StoreResult<Vec<KeyRecord>>;
    /// Inserts `candidate_pem` as the active key unless the realm already has one (race-safe).
    fn ensure_active_key(&self, realm: &str, candidate_pem: &str, now: i64) -> StoreResult<()>;
    /// Atomically retires the active key (at `now`) and inserts `new_pem` as the new active key.
    fn rotate_key(&self, realm: &str, new_pem: &str, now: i64) -> StoreResult<()>;
    fn set_key_pem(&self, id: i64, pem: &str) -> StoreResult<()>;

    fn add_passkey(&self, p: &PasskeyRecord) -> StoreResult<()>;
    fn list_passkeys(&self, realm: &str, user_id: &str) -> StoreResult<Vec<PasskeyRecord>>;
    fn update_passkey(&self, realm: &str, id: &str, data: &str, last_used: i64) -> StoreResult<()>;
    /// Returns whether a credential was removed.
    fn delete_passkey(&self, realm: &str, user_id: &str, id: &str) -> StoreResult<bool>;

    fn upsert_idp(&self, p: &IdentityProvider) -> StoreResult<()>;
    fn list_idps(&self, realm: &str) -> StoreResult<Vec<IdentityProvider>>;
    fn get_idp(&self, realm: &str, alias: &str) -> StoreResult<Option<IdentityProvider>>;
    fn set_idp_secret(&self, realm: &str, alias: &str, secret: &str) -> StoreResult<()>;

    fn find_identity(&self, realm: &str, alias: &str, subject: &str) -> StoreResult<Option<FederatedIdentity>>;
    /// Returns false (and stores nothing) when that provider subject is already linked.
    fn link_identity(&self, f: &FederatedIdentity) -> StoreResult<bool>;
    fn list_identities(&self, realm: &str, user_id: &str) -> StoreResult<Vec<FederatedIdentity>>;
    fn unlink_identity(&self, realm: &str, user_id: &str, alias: &str) -> StoreResult<bool>;
    fn touch_identity(&self, realm: &str, alias: &str, subject: &str, now: i64) -> StoreResult<()>;
    /// Case-insensitive; e-mail addresses are not unique, so this can return several users.
    fn find_users_by_email(&self, realm: &str, email: &str) -> StoreResult<Vec<User>>;

    /// Creates a TOTP enrollment and its recovery-code hashes atomically. False means the user is
    /// already enrolled; unlike `save_totp`, this never replaces an existing authenticator.
    fn create_totp(&self, rec: &TotpRecord, recovery_hashes: &[String]) -> StoreResult<bool>;
    /// Replaces a user's TOTP enrollment and all recovery-code hashes atomically.
    fn save_totp(&self, rec: &TotpRecord, recovery_hashes: &[String]) -> StoreResult<()>;
    fn get_totp(&self, realm: &str, user_id: &str) -> StoreResult<Option<TotpRecord>>;
    fn list_totp(&self, realm: &str) -> StoreResult<Vec<TotpRecord>>;
    /// Deletes the authenticator secret and every recovery code. Returns whether a TOTP record existed.
    fn delete_totp(&self, realm: &str, user_id: &str) -> StoreResult<bool>;
    /// Atomically records `step` when it is newer than the stored one; false means replay.
    fn mark_totp_step(&self, realm: &str, user_id: &str, step: i64) -> StoreResult<bool>;
    /// Atomically consumes a recovery-code hash. False means unknown or already used.
    fn consume_totp_recovery(&self, realm: &str, user_id: &str, code_hash: &str) -> StoreResult<bool>;
    fn set_totp_secret(&self, realm: &str, user_id: &str, secret: &str) -> StoreResult<()>;

    /// Creates the role when missing; roles are never deleted through the store trait.
    fn upsert_role(&self, realm: &str, name: &str) -> StoreResult<()>;
    fn list_roles(&self, realm: &str) -> StoreResult<Vec<String>>;
    fn upsert_group(&self, realm: &str, name: &str) -> StoreResult<()>;
    fn list_groups(&self, realm: &str) -> StoreResult<Vec<String>>;
    /// Replaces the user's role assignments atomically.
    fn set_user_roles(&self, realm: &str, user_id: &str, roles: &[String]) -> StoreResult<()>;
    fn user_roles(&self, realm: &str, user_id: &str) -> StoreResult<Vec<String>>;
    fn set_user_groups(&self, realm: &str, user_id: &str, groups: &[String]) -> StoreResult<()>;
    fn user_groups(&self, realm: &str, user_id: &str) -> StoreResult<Vec<String>>;
    /// Replaces the client's role assignments (service-account roles for client_credentials).
    fn set_client_roles(&self, realm: &str, client_id: &str, roles: &[String]) -> StoreResult<()>;
    fn client_roles(&self, realm: &str, client_id: &str) -> StoreResult<Vec<String>>;

    fn save_session(&self, s: &Session) -> StoreResult<()>;
    fn get_session(&self, token_hash: &str) -> StoreResult<Option<Session>>;
    fn delete_session(&self, token_hash: &str) -> StoreResult<()>;

    fn purge_expired(&self, now: i64) -> StoreResult<usize>;
}
