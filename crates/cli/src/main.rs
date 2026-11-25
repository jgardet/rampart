use clap::{Parser, Subcommand};
use rampart_core::{
    crypto,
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

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}

async fn run() -> Result<(), Box<dyn Error>> {
    match Cli::parse().cmd {
        Cmd::Apply { file, db, dry_run } => {
            let store = SqliteStore::open(&db)?;
            let spec = load_spec(&file)?;
            let changes = spec::apply(&store, &spec, dry_run)?;
            if dry_run {
                println!("Plan (nothing written):");
            }
            print_changes(&changes);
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
        Cmd::Serve { db, listen, issuer_base, admin_token, apply, trust_proxy } => {
            let store: Arc<dyn Store> = Arc::new(SqliteStore::open(&db)?);
            for f in &apply {
                let spec = load_spec(f)?;
                let st = store.clone();
                let changes = tokio::task::spawn_blocking(move || spec::apply(st.as_ref(), &spec, false)).await??;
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
            let oidc = rampart_oidc::router(Arc::new(rampart_oidc::AppState::new(store.clone(), issuer_base.clone(), trust_proxy)));
            let admin = rampart_admin::router(Arc::new(rampart_admin::AdminState::new(store.clone(), token, issuer_base.starts_with("https://"), trust_proxy)));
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
