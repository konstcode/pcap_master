//! Packet capture: starts/stops recordings and announces finished pcap files.
//!
//! Real capture (libpcap) is blocking, so each active recording will run on its own
//! thread via `spawn_blocking`; this task only manages them and routes commands/events.

use std::collections::HashMap;
use std::path::PathBuf;

use std::sync::Arc;

use protocol::CaptureSettings;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{error, info, warn};

use crate::storage::Storage;
use writer::{CaptureIds, RotatingWriter};

pub mod writer;

pub type CaptureId = u64;

#[derive(Debug, Clone)]
pub struct CaptureConfig {
    /// Network interface to capture on, e.g. "eth0".
    pub interface: String,
    /// Optional BPF filter expression.
    pub filter: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CaptureStatus {
    pub id: CaptureId,
    pub config: CaptureConfig,
    /// When it started, in nanoseconds since the Unix epoch.
    pub started_ns: u64,
}

/// Returned by [`CaptureCmd::Start`] when a recording is already running: the agent
/// records one interface at a time for now.
#[derive(Debug, thiserror::Error)]
#[error("already recording on {interface}")]
pub struct AlreadyRecording {
    pub interface: String,
}

/// Commands sent to the capture task (usually from `control`).
#[derive(Debug)]
pub enum CaptureCmd {
    Start {
        config: CaptureConfig,
        reply: oneshot::Sender<anyhow::Result<CaptureId>>,
    },
    Stop {
        id: CaptureId,
        reply: oneshot::Sender<anyhow::Result<()>>,
    },
    Status {
        reply: oneshot::Sender<Vec<CaptureStatus>>,
    },
}

/// Events emitted by the capture task (consumed by `index`).
#[derive(Debug, Clone)]
pub enum CaptureEvent {
    /// Recording into a new pcap file started; it is not complete until `FileClosed`.
    FileOpened { id: CaptureId },
    /// A pcap file was closed (capture stopped or file rotated) and is ready to index.
    FileClosed { id: CaptureId, path: PathBuf },
}

/// A running recording and the writer of its files.
struct Recording {
    status: CaptureStatus,
    writer: RotatingWriter,
}

/// Runs until the command channel is closed. `settings` gives the file size limit for
/// each new recording.
pub async fn run(
    storage: Storage,
    mut cmds: mpsc::Receiver<CaptureCmd>,
    events: mpsc::Sender<CaptureEvent>,
    settings: watch::Receiver<CaptureSettings>,
) -> anyhow::Result<()> {
    let ids = {
        let storage = storage.clone();
        Arc::new(tokio::task::spawn_blocking(move || CaptureIds::load(&storage)).await??)
    };
    let mut active: HashMap<CaptureId, Recording> = HashMap::new();

    while let Some(cmd) = cmds.recv().await {
        match cmd {
            CaptureCmd::Start { config, reply } => {
                if let Some(running) = active.values().next() {
                    let interface = running.status.config.interface.clone();
                    let _ = reply.send(Err(AlreadyRecording { interface }.into()));
                    continue;
                }
                let max_bytes = settings.borrow().max_file_bytes;
                let (storage, ids, events) = (storage.clone(), ids.clone(), events.clone());
                // Opening announces the file, before the reply below (see `index`).
                let opened = tokio::task::spawn_blocking(move || {
                    RotatingWriter::create(&storage, ids, max_bytes, events)
                })
                .await?;
                let writer = match opened {
                    Ok(writer) => writer,
                    Err(e) => {
                        let _ = reply.send(Err(e.context("cannot create the capture file")));
                        continue;
                    }
                };
                // TODO: a blocking capture thread (libpcap) that reads packets from
                // `config.interface` and passes them to `writer.write_packet`. Until then a
                // recording is an empty capture.
                let id = writer.current();
                info!(id, interface = %config.interface, ?max_bytes, "capture started");
                let status = CaptureStatus {
                    id,
                    config,
                    started_ns: now_ns(),
                };
                active.insert(id, Recording { status, writer });
                let _ = reply.send(Ok(id));
            }
            CaptureCmd::Stop { id, reply } => match active.remove(&id) {
                Some(recording) => {
                    // TODO: signal the capture thread to stop, then finish its writer.
                    let finished =
                        tokio::task::spawn_blocking(move || recording.writer.finish()).await?;
                    match finished {
                        Ok(last) => {
                            info!(id, last, "capture stopped");
                            let _ = reply.send(Ok(()));
                        }
                        Err(e) => {
                            error!(id, error = %e, "capture stopped, closing its file failed");
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                None => {
                    warn!(id, "stop requested for unknown capture");
                    let _ = reply.send(Err(anyhow::anyhow!("unknown capture id {id}")));
                }
            },
            CaptureCmd::Status { reply } => {
                let _ = reply.send(active.values().map(|r| r.status.clone()).collect());
            }
        }
    }

    info!("capture command channel closed, exiting");
    Ok(())
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}
