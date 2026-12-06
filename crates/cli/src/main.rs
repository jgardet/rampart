use clap::{Parser, Subcommand};
use rampart_core::{
    audit, crypto,
    keyring::{self, MasterKey},
    spec::{self, Action, Change, RealmSpec},
    Store,
};
use rampart_store::SqliteStore;
use std::{error::Error, path::PathBuf, process::ExitCode, sync::Arc, time::Duration};

#[derive(Parser)]
#[command(name = "rampart", version, about = "A friendlier identity provider: single binary, config-as-code, passkey-ready")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the identity provider (OIDC endpoints + admin API)
    Serve {
        #[arg(long, env = "RAMPART_DB", default_value = "rampart.db")]
        db: String,
        #[arg(long, env = "RAMPART_LISTEN", default_value = "127.0.0.1:8080")]
        listen: String,
        /// Public base URL used as the token issuer, e.g. https://id.example.com
        #[arg(long, env = "RAMPART_ISSUER_BASE")]
        issuer_base: Option<String>,
        /// Bearer token for the admin API; generated and printed once if omitted
        #[arg(long, env = "RAMPART_ADMIN_TOKEN", hide_env_values = true)]
        admin_token: Option<String>,
        /// Realm spec file(s) to apply on startup
        #[arg(long = "apply")]
        apply: Vec<PathBuf>,
        /// Trust X-Forwarded-For (right-most entry) for rate limiting; enable only behind your own proxy
        #[arg(long, env = "RAMPART_TRUST_PROXY")]
        trust_proxy: bool,
        /// Master key (base64, 32 bytes) that seals signing keys at rest; create one with `rampart generate-master-key`
        #[arg(long, env = "RAMPART_MASTER_KEY", hide_env_values = true)]
        master_key: Option<String>,
        /// Rotate each realm's signing key after this many days (0 = never)
        #[arg(long, env = "RAMPART_KEY_ROTATION_DAYS", default_value_t = 90)]
        key_rotation_days: u32,
    },
    /// Print a new random master key for encrypting signing keys at rest
    GenerateMasterKey,
    /// Rotate signing keys now (one realm, or all). Works on a stopped or running database.
    RotateKeys {
        #[arg(long, env = "RAMPART_DB", default_value = "rampart.db")]
        db: String,
        #[arg(long)]
        realm: Option<String>,
        /// Signing algorithm to rotate (currently only ES256 exists; the flag keeps key operations algorithm-aware)
        #[arg(long, default_value = "ES256")]
        algorithm: String,
        #[arg(long, env = "RAMPART_MASTER_KEY", hide_env_values = true)]
        master_key: Option<String>,
    },
    /// Immediately remove a compromised signing key from the database/JWKS. If it is active, a replacement is rotated in first.
    /// Tokens already signed by the removed key stop verifying at once; use only for compromise response.
    RevokeKey {
        #[arg(long, env = "RAMPART_DB", default_value = "rampart.db")]
        db: String,
        #[arg(long)]
        realm: String,
        #[arg(long)]
        key_id: i64,
        /// Confirms immediate invalidation of tokens signed by this key
        #[arg(long)]
        yes: bool,
        #[arg(long, env = "RAMPART_MASTER_KEY", hide_env_values = true)]
        master_key: Option<String>,
    },
    /// Convert a Keycloak realm export (<realm>-realm.json plus <realm>-users-N.json) into a realm spec
    ImportKeycloak {
        /// Export files; the realm file and any users files
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Rename the realm (Rampart realm names are lowercase a-z, 0-9, '-', '_')
        #[arg(long)]
        realm_name: Option<String>,
        /// Write the YAML here instead of stdout
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Apply a declarative realm file; use --dry-run to see the plan only
    Apply {
        file: PathBuf,
        /// Seals identity-provider secrets at rest (same key as for `serve`)
        #[arg(long, env = "RAMPART_MASTER_KEY", hide_env_values = true)]
        master_key: Option<String>,
        #[arg(long, env = "RAMPART_DB", default_value = "rampart.db")]
        db: String,
        #[arg(long)]
        dry_run: bool,
    },
}

fn print_changes(ch: &[Change]) {
    for c in ch {
        let sym = match c.action {
            Action::Create => "+",
            Action::Update => "~",
            Action::Unchanged => "=",
        };
        if c.detail.is_empty() {
            println!("{sym} {}", c.resource);
        } else {
            println!("{sym} {}  ({})", c.resource, c.detail);
        }
    }
    let n = |a: Action| ch.iter().filter(|c| c.action == a).count();
    println!("{} to create, {} to update, {} unchanged", n(Action::Create), n(Action::Update), n(Action::Unchanged));
}

fn load_spec(path: &PathBuf) -> Result<RealmSpec, Box<dyn Error>> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    RealmSpec::from_yaml(&text).map_err(|e| format!("{}: {e}", path.display()).into())
}

fn parse_master(k: Option<String>) -> Result<Option<MasterKey>, Box<dyn Error>> {
    match k.filter(|s| !s.trim().is_empty()) {
        Some(s) => Ok(Some(MasterKey::from_base64(&s)?)),
        None => Ok(None),
    }
}

/// Refuses to start if stored keys cannot be read; seals plaintext keys when a master key is set.
fn prepare_keys(store: &dyn Store, master: Option<&MasterKey>) -> Result<(), Box<dyn Error>> {
    keyring::check_all(store, master)?;
    match master {
        Some(m) => {
            let n = keyring::encrypt_all(store, m)?;
            if n > 0 {
                println!("sealed {n} signing key(s) at rest");
            }
        }
        None => eprintln!(
            "warning: signing keys are stored unencrypted. Set RAMPART_MASTER_KEY (create one with `rampart generate-master-key`) to seal them."
        ),
    }
    Ok(())
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}

async fn run() -> Result<(), Box<dyn Error>> {
    match Cli::parse().cmd {
        Cmd::Apply { file, master_key, db, dry_run } => {
            let master = parse_master(master_key)?;
            let store = SqliteStore::open(&db)?;
            let spec = load_spec(&file)?;
            let changes = spec::apply_with(&store, &spec, dry_run, master.as_ref())?;
            if dry_run {
                println!("Plan (nothing written):");
            }
            print_changes(&changes);
            Ok(())
        }
        Cmd::GenerateMasterKey => {
            println!("{}", MasterKey::generate());
            eprintln!("Keep it in a secret manager and pass it as RAMPART_MASTER_KEY. If it is lost, encrypted signing keys cannot be read and the realms need new keys (all issued tokens stop verifying).");
            Ok(())
        }
        Cmd::RotateKeys { db, realm, algorithm, master_key } => {
            let store = SqliteStore::open(&db)?;
            let master = parse_master(master_key)?;
            keyring::check_all(&store, master.as_ref())?;
            let realms: Vec<String> = match realm {
                Some(r) => {
                    if store.get_realm(&r)?.is_none() {
                        return Err(format!("realm '{r}' does not exist").into());
                    }
                    vec![r]
                }
                None => store.list_realms()?.into_iter().map(|r| r.name).collect(),
            };
            for r in &realms {
                keyring::rotate_alg(&store, master.as_ref(), r, &algorithm, crypto::now())?;
                audit::log(&store, Some(r), "cli", "key.rotate", &format!("manual; alg={algorithm}"));
                println!("rotated the {algorithm} signing key of realm {r}");
            }
            if realms.is_empty() {
                println!("no realms");
            }
            Ok(())
        }
        Cmd::RevokeKey { db, realm, key_id, yes, master_key } => {
            if !yes {
                return Err("refusing to revoke a signing key without --yes; tokens signed by it will stop verifying immediately".into());
            }
            let store = SqliteStore::open(&db)?;
            let master = parse_master(master_key)?;
            keyring::check_all(&store, master.as_ref())?;
            if store.get_realm(&realm)?.is_none() {
                return Err(format!("realm '{realm}' does not exist").into());
            }
            keyring::revoke_key(&store, master.as_ref(), &realm, key_id, crypto::now())?;
            audit::log(&store, Some(&realm), "cli", "key.revoke", &format!("key_id={key_id}"));
            println!("revoked signing key #{key_id} of realm {realm}; it is no longer published");
            Ok(())
        }
        Cmd::ImportKeycloak { files, realm_name, out } => {
            let mut docs = Vec::new();
            for f in &files {
                let text = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
                docs.push(serde_json::from_str(&text).map_err(|e| format!("{}: not valid JSON ({e})", f.display()))?);
            }
            let imp = rampart_core::import_keycloak::from_keycloak(&docs, realm_name.as_deref())?;
            if let Err(e) = imp.spec.validate() {
                return Err(format!("{e}\nfix the source export or pass --realm-name").into());
            }
            let yaml = imp.spec.to_yaml();
            match out {
                Some(p) => std::fs::write(&p, yaml).map_err(|e| format!("{}: {e}", p.display()))?,
                None => print!("{yaml}"),
            }
            eprintln!(
                "imported realm '{}': {} client(s), {} user(s)",
                imp.spec.realm,
                imp.spec.clients.len(),
                imp.spec.users.len()
            );
            for w in &imp.warnings {
                eprintln!("  ! {w}");
            }
            eprintln!("next: rampart apply <file> --dry-run");
            Ok(())
        }
        Cmd::Serve { db, listen, issuer_base, admin_token, apply, trust_proxy, master_key, key_rotation_days } => {
            let store: Arc<dyn Store> = Arc::new(SqliteStore::open(&db)?);
            let master = parse_master(master_key)?;
            prepare_keys(store.as_ref(), master.as_ref())?;
            for f in &apply {
                let spec = load_spec(f)?;
                let st = store.clone();
                let m = master.clone();
                let changes = tokio::task::spawn_blocking(move || spec::apply_with(st.as_ref(), &spec, false, m.as_ref())).await??;
                println!("applied {}:", f.display());
                print_changes(&changes);
            }
            let token = match admin_token.filter(|t| !t.is_empty()) {
                Some(t) => t,
                None => {
                    let t = crypto::random_token(24);
                    eprintln!("generated admin token (set RAMPART_ADMIN_TOKEN to keep it stable): {t}");
                    t
                }
            };
            let issuer_base = issuer_base.unwrap_or_else(|| format!("http://{listen}"));
            let oidc = rampart_oidc::router(Arc::new(rampart_oidc::AppState::new(store.clone(), issuer_base.clone(), trust_proxy).with_master_key(master.clone())));
            let admin = rampart_admin::router(Arc::new(rampart_admin::AdminState::new(store.clone(), token, issuer_base.starts_with("https://"), trust_proxy).with_master_key(master.clone()).with_issuer_base(issuer_base.clone())));
            let app = oidc.merge(admin).route("/healthz", axum::routing::get(|| async { "ok" }));

            let purge = store.clone();
            tokio::spawn(async move {
                let mut t = tokio::time::interval(Duration::from_secs(300));
                loop {
                    t.tick().await;
                    let s = purge.clone();
                    if let Ok(Ok(n)) = tokio::task::spawn_blocking(move || s.purge_expired(crypto::now())).await {
                        if n > 0 {
                            tracing::debug!("purged {n} expired codes/tokens");
                        }
                    }
                }
            });

            if key_rotation_days > 0 {
                let (s, m) = (store.clone(), master.clone());
                tokio::spawn(async move {
                    let mut t = tokio::time::interval(Duration::from_secs(3600));
                    loop {
                        t.tick().await; // first tick is immediate: overdue keys are rotated at startup
                        let (s2, m2) = (s.clone(), m.clone());
                        let res = tokio::task::spawn_blocking(move || {
                            let r = keyring::rotate_due(s2.as_ref(), m2.as_ref(), key_rotation_days as i64 * 86400, crypto::now());
                            if let Ok(realms) = &r {
                                for realm in realms {
                                    audit::log(s2.as_ref(), Some(realm), "system", "key.rotate", "scheduled");
                                }
                            }
                            r
                        })
                        .await;
                        match res {
                            Ok(Ok(v)) if !v.is_empty() => tracing::info!("rotated signing keys of {v:?}"),
                            Ok(Err(e)) => tracing::error!("scheduled key rotation failed: {e}"),
                            _ => {}
                        }
                    }
                });
            }

            let listener = tokio::net::TcpListener::bind(&listen).await.map_err(|e| format!("cannot listen on {listen}: {e}"))?;
            tracing::info!("rampart listening on http://{listen} (issuer base {issuer_base})");
            axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).with_graceful_shutdown(shutdown()).await?;
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
