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

/// Runs until the command channel is closed.
pub async fn run(
    storage: Storage,
    mut cmds: mpsc::Receiver<CaptureCmd>,
    events: mpsc::Sender<CaptureEvent>,
) -> anyhow::Result<()> {
    let mut active: HashMap<CaptureId, CaptureStatus> = HashMap::new();
    // Continue after the captures already on disk, so a new recording never reuses (and
    // overwrites) an old capture's id after a restart.
    let mut next_id: CaptureId = {
        let storage = storage.clone();
        tokio::task::spawn_blocking(move || storage.capture_ids())
            .await??
            .last()
            .map_or(1, |last| last + 1)
    };

    while let Some(cmd) = cmds.recv().await {
        match cmd {
            CaptureCmd::Start { config, reply } => {
                if let Some(running) = active.values().next() {
                    let interface = running.config.interface.clone();
                    let _ = reply.send(Err(AlreadyRecording { interface }.into()));
                    continue;
                }
                let id = next_id;
                let path = storage.capture_path(&id.to_string());
                // TODO: spawn_blocking a libpcap capture writing to `path`. Until then the
                // file only gets a pcap header, so the recording is an empty capture.
                if let Err(e) = tokio::fs::write(&path, EMPTY_PCAP).await {
                    let e = anyhow::Error::new(e).context(format!("creating {}", path.display()));
                    let _ = reply.send(Err(e));
                    continue;
                }
                next_id += 1;
                info!(id, interface = %config.interface, path = %path.display(), "capture started");
                events.send(CaptureEvent::FileOpened { id }).await?;
                let started_ns = now_ns();
                active.insert(
                    id,
                    CaptureStatus {
                        id,
                        config,
                        path,
                        started_ns,
                    },
                );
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

/// Pcap global header: little-endian magic, version 2.4, no time zone or accuracy,
/// snaplen 262144, link type Ethernet.
const EMPTY_PCAP: [u8; 24] = [
    0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1, 0, 0, 0,
];

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}
