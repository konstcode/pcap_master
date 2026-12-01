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
pub mod storage;

use std::path::PathBuf;

use clap::Parser;
use tokio::sync::mpsc;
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

    let (capture_tx, capture_rx) = mpsc::channel(CHANNEL_CAPACITY);
    let (event_tx, event_rx) = mpsc::channel(CHANNEL_CAPACITY);
    let (index_tx, index_rx) = mpsc::channel(CHANNEL_CAPACITY);

    let mut capture_task = tokio::spawn(capture::run(storage.clone(), capture_rx, event_tx));
    let mut index_task = tokio::spawn(index::run(storage.clone(), event_rx, index_rx));
    let handles = control::Handles {
        capture: capture_tx,
        index: index_tx,
        storage,
    };
    let mut control_task = tokio::spawn(control::run(args.port, handles));

    let result = tokio::select! {
        r = &mut control_task => task_result("control", r),
        r = &mut capture_task => task_result("capture", r),
        r = &mut index_task => task_result("index", r),
        r = tokio::signal::ctrl_c() => {
            info!("shutdown requested");
            r.map_err(Into::into)
        }
    };

    // TODO: graceful shutdown (stop captures, flush files) instead of aborting.
    for task in [&control_task, &capture_task, &index_task] {
        task.abort();
    }
    result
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
