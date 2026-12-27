//! Library that contains all agent functionality.
//!
//! The agent is split into three tasks that talk over channels:
//! - [`capture`]: starts/stops recordings, announces closed pcap files;
//! - [`index`]: indexes closed pcap files and answers index queries;
//! - [`control`]: the host connection, which drives the other two.
//!
//! [`storage`] defines the on-disk layout they share.

pub mod capture;
pub mod control;
pub mod index;
pub mod settings;
pub mod storage;

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tracing::info;

use crate::storage::Storage;

const CHANNEL_CAPACITY: usize = 64;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// Port of agent to run
    #[arg(short, long)]
    port: u16,

    /// Directory for captured pcaps and their indexes
    #[arg(short, long, default_value = "./pm_agent_data")]
    data_dir: PathBuf,
}

pub async fn start() -> anyhow::Result<()> {
    let args = Args::parse();

    let storage = Storage::new(&args.data_dir);
    storage.init().await?;
    info!(data_dir = %storage.root().display(), "storage ready");
    let listener = TcpListener::bind(("127.0.0.1", args.port)).await?;
    info!(port = args.port, "agent listening");

    // TODO: graceful shutdown (stop captures, flush files) instead of dropping the tasks.
    tokio::select! {
        r = run(storage, listener) => r,
        r = tokio::signal::ctrl_c() => {
            info!("shutdown requested");
            r.map_err(Into::into)
        }
    }
}

/// Runs a whole agent: capture, index and control, serving host connections on
/// `listener` and keeping its data in `storage` (which must be initialised). Returns
/// only if a task fails; dropping the future stops the agent.
pub async fn run(storage: Storage, listener: TcpListener) -> anyhow::Result<()> {
    let (capture_tx, capture_rx) = mpsc::channel(CHANNEL_CAPACITY);
    let (event_tx, event_rx) = mpsc::channel(CHANNEL_CAPACITY);
    let (index_tx, index_rx) = mpsc::channel(CHANNEL_CAPACITY);
    let loaded = {
        let storage = storage.clone();
        tokio::task::spawn_blocking(move || settings::load(&storage)).await?
    };
    let (settings_tx, settings_rx) = watch::channel(loaded);

    let mut capture_task = AbortOnDrop(tokio::spawn(capture::run(
        storage.clone(),
        capture_rx,
        event_tx,
        settings_rx.clone(),
    )));
    let mut index_task = AbortOnDrop(tokio::spawn(index::run(
        storage.clone(),
        event_rx,
        index_rx,
        settings_rx,
    )));
    let handles = control::Handles {
        capture: capture_tx,
        index: index_tx,
        settings: Arc::new(settings_tx),
        storage,
    };
    let mut control_task = AbortOnDrop(tokio::spawn(control::serve(listener, handles)));

    tokio::select! {
        r = &mut control_task.0 => task_result("control", r),
        r = &mut capture_task.0 => task_result("capture", r),
        r = &mut index_task.0 => task_result("index", r),
    }
}

/// Aborts the task when dropped, so stopping [`run`] stops everything it started.
struct AbortOnDrop(tokio::task::JoinHandle<anyhow::Result<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn task_result(
    name: &str,
    r: Result<anyhow::Result<()>, tokio::task::JoinError>,
) -> anyhow::Result<()> {
    match r {
        Ok(Ok(())) => anyhow::bail!("{name} task exited unexpectedly"),
        Ok(Err(e)) => Err(e.context(format!("{name} task failed"))),
        Err(e) => Err(anyhow::Error::new(e).context(format!("{name} task panicked"))),
    }
}
