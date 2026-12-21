//! Packet capture: starts/stops recordings and announces finished pcap files.
//!
//! Real capture (libpcap) is blocking, so each active recording will run on its own
//! thread via `spawn_blocking`; this task only manages them and routes commands/events.

use std::collections::HashMap;
use std::path::PathBuf;

use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

use crate::storage::Storage;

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
    pub path: PathBuf,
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

/// Runs until the command channel is closed.
pub async fn run(
    storage: Storage,
    mut cmds: mpsc::Receiver<CaptureCmd>,
    events: mpsc::Sender<CaptureEvent>,
) -> anyhow::Result<()> {
    let mut active: HashMap<CaptureId, CaptureStatus> = HashMap::new();
    let mut next_id: CaptureId = 1;

    while let Some(cmd) = cmds.recv().await {
        match cmd {
            CaptureCmd::Start { config, reply } => {
                let id = next_id;
                next_id += 1;
                let path = storage.capture_path(&id.to_string());
                // TODO: spawn_blocking a libpcap capture writing to `path`.
                info!(id, interface = %config.interface, path = %path.display(), "capture started");
                events.send(CaptureEvent::FileOpened { id }).await?;
                active.insert(id, CaptureStatus { id, config, path });
                let _ = reply.send(Ok(id));
            }
            CaptureCmd::Stop { id, reply } => match active.remove(&id) {
                Some(status) => {
                    // TODO: signal the capture thread to stop and wait for it to flush.
                    info!(id, "capture stopped");
                    events
                        .send(CaptureEvent::FileClosed {
                            id,
                            path: status.path,
                        })
                        .await?;
                    let _ = reply.send(Ok(()));
                }
                None => {
                    warn!(id, "stop requested for unknown capture");
                    let _ = reply.send(Err(anyhow::anyhow!("unknown capture id {id}")));
                }
            },
            CaptureCmd::Status { reply } => {
                let _ = reply.send(active.values().cloned().collect());
            }
        }
    }

    info!("capture command channel closed, exiting");
    Ok(())
}
