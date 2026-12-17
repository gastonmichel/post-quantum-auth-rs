//! The binary of the test provider application. `cargo xtask conformance` starts it (QA-16).
//!
//! Its argument is the path of a JSON file with these fields:
//!
//! - `port`: the port of `127.0.0.1` where the application listens.
//! - `base_url`: the HTTPS origin of the proxy in front of the application.
//! - `callback`: the redirect URI of the suite.
//! - `email` and `password`: the test user.
//! - `database`: the path of the new SQLite file.
//! - `clients`: the path where the application writes the JSON of its clients, when it is ready.

use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt as _;
use std::process::ExitCode;

use pqauth_conformance_provider::{Settings, start};
use pqauth_core::ports::Clock as _;
use pqauth_core::{Auth, Keyring, RootKey};
use pqauth_runtime_tokio::{SystemClock, TokioRuntime};
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::Timestamp;
use serde_json::Value;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

type Failure = Box<dyn Error + Send + Sync>;

fn main() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();
    let result = runtime
        .map_err(Failure::from)
        .and_then(|runtime| runtime.block_on(run()));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pqauth-conformance-provider: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Gives the text of one field of the settings file.
fn text(file: &Value, name: &str) -> Result<String, Failure> {
    let value = file.get(name).and_then(Value::as_str);
    Ok(value.ok_or(format!("the settings have no {name}"))?.into())
}

/// Gives the number of one field of the settings file.
fn number(file: &Value, name: &str) -> Result<u64, Failure> {
    let value = file.get(name).and_then(Value::as_u64);
    Ok(value.ok_or(format!("the settings have no {name}"))?)
}

async fn run() -> Result<(), Failure> {
    let path = std::env::args_os().nth(1).ok_or("give a settings file")?;
    let file: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let port = u16::try_from(number(&file, "port")?)?;
    let options = SqliteConnectOptions::new()
        .filename(text(&file, "database")?)
        .create_if_missing(true)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new().connect_with(options).await?;
    let store = SqliteStore::new(pool);
    let now = i64::try_from(SystemClock.now().as_micros())?;
    let now = Timestamp::from_unix_micros(now)?;
    store.migrate(now).await?;

    let root = pqauth_crypto::generate_root_key(&pqauth_crypto::OsEntropy)?;
    let root = RootKey::from_base64url(1, root.expose_secret())?;
    let builder = Auth::builder()
        .base_url(&text(&file, "base_url")?)?
        .store(store.clone())
        .keyring(Keyring::new([root])?)
        .runtime(TokioRuntime::new())
        .counters_sql(store);
    let settings = Settings {
        callback: text(&file, "callback")?,
        email: text(&file, "email")?,
        password: text(&file, "password")?,
    };
    let provider = start(&settings, builder).await?;

    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = tokio::net::TcpListener::bind(address).await?;
    // The file shows the job that the application is ready. Only the owner can read it. The
    // rename is atomic, thus the job never reads a part of the file.
    let clients = text(&file, "clients")?;
    let temporary = format!("{clients}.part");
    let mut options = std::fs::OpenOptions::new();
    let target = options.write(true).create_new(true).mode(0o600);
    serde_json::to_writer(target.open(&temporary)?, &provider.clients)?;
    std::fs::rename(&temporary, &clients)?;
    let service = provider
        .router
        .into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service).await?;
    Ok(())
}
