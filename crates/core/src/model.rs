#[derive(Debug, Clone, PartialEq)]
pub struct Realm {
    pub name: String,
    pub display_name: String,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Client {
    pub realm: String,
    pub client_id: String,
    /// argon2id hash; `None` for public clients.
    pub secret_hash: Option<String>,
    pub redirect_uris: Vec<String>,
    pub public: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub id: String,
    pub realm: String,
    pub username: String,
    pub email: Option<String>,
    pub password_hash: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct AuthCode {
    pub code_hash: String,
    pub realm: String,
    pub client_id: String,
    pub user_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub expires_at: i64,
    pub auth_time: i64,
    /// SSO session this code was issued under (hash), so logout can revoke what it produced.
    pub sid: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RefreshToken {
    pub token_hash: String,
    pub realm: String,
    pub client_id: String,
    pub user_id: String,
    pub scope: String,
    pub expires_at: i64,
    pub auth_time: i64,
    /// All tokens descending from one login share a family; replaying a used token revokes it all.
    pub family: String,
    /// SSO session hash; `None` for offline_access tokens, which outlive logout.
    pub sid: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PasskeyRecord {
    /// Credential id, base64url.
    pub id: String,
    pub realm: String,
    pub user_id: String,
    pub name: String,
    /// Opaque serialized credential (owned by the WebAuthn layer).
    pub data: String,
    pub created_at: i64,
    pub last_used: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub ts: i64,
    /// `None` for events that belong to no realm (admin console sign-in).
    pub realm: Option<String>,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub token_hash: String,
    pub realm: String,
    pub user_id: String,
    pub auth_time: i64,
    pub expires_at: i64,
}
