#[derive(Debug, Clone, PartialEq)]
pub struct Realm {
    pub name: String,
    pub display_name: String,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    /// Password logins must be completed with a TOTP (or one of its recovery codes).
    /// Passkeys and federated sign-ins are independent strong authentication and are exempt.
    pub require_totp: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Client {
    pub realm: String,
    pub client_id: String,
    /// argon2id hash; `None` for public clients.
    pub secret_hash: Option<String>,
    pub redirect_uris: Vec<String>,
    pub public: bool,
    /// Browser origins (scheme + host [+ port], no path) allowed to call the token endpoint
    /// cross-origin. CORS is off for the client when empty.
    pub web_origins: Vec<String>,
    /// Audience of access tokens issued to this client (the resource server they are meant for).
    /// `None`: the client id itself. ID tokens always keep the client id as audience.
    pub audience: Option<String>,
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

/// TOTP enrollment of a user. `secret` is plaintext or `enc:v1:...` when sealed with the master key.
/// Only recovery-code hashes are stored; `recovery_count` is a display/admin convenience.
#[derive(Debug, Clone)]
pub struct TotpRecord {
    pub realm: String,
    pub user_id: String,
    pub secret: String,
    pub created_at: i64,
    /// Newest accepted authenticator time step; prevents replay of a code within the acceptance window.
    pub last_step: Option<i64>,
    pub recovery_count: usize,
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

/// A realm signing key as stored: `pem` is plaintext or `enc:v1:...` (sealed with the master key).
#[derive(Debug, Clone)]
pub struct KeyRecord {
    pub id: i64,
    pub realm: String,
    pub pem: String,
    pub created_at: i64,
    /// `None` for the single active key; retired keys stay published until their tokens have expired.
    pub retired_at: Option<i64>,
}

/// An upstream identity provider (Google, Microsoft or any OIDC issuer) users can sign in with.
#[derive(Debug, Clone, PartialEq)]
pub struct IdentityProvider {
    pub realm: String,
    pub alias: String,
    /// `google`, `microsoft` or `oidc`.
    pub kind: String,
    pub client_id: String,
    /// Plaintext, or `enc:v1:...` when sealed with the master key.
    pub client_secret: String,
    /// Required for `oidc`.
    pub issuer: Option<String>,
    /// `microsoft` only: `common`, `organizations`, `consumers` or a tenant id.
    pub tenant: Option<String>,
    pub allowed_domains: Vec<String>,
    /// Create a local account on first sign-in when nothing matches.
    pub auto_create: bool,
}

/// Links a user to an account at an identity provider. Keyed by the provider's stable subject, never by e-mail.
#[derive(Debug, Clone)]
pub struct FederatedIdentity {
    pub realm: String,
    pub alias: String,
    pub subject: String,
    pub user_id: String,
    pub email: Option<String>,
    pub created_at: i64,
    pub last_login: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub token_hash: String,
    pub realm: String,
    pub user_id: String,
    pub auth_time: i64,
    pub expires_at: i64,
}
