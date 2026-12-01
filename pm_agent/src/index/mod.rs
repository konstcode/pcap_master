//! Indexing: turns closed pcap files into indexes stored on disk, and answers queries.
//!
//! Protocol parsing itself belongs to the `parsers` crate; this module drives it and
//! owns where/when indexes are built and stored.

use std::path::PathBuf;

use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info};

use crate::capture::CaptureEvent;
use crate::storage::Storage;

/// Placeholder index hit until the index format is defined.
#[derive(Debug, Clone)]
pub struct IndexEntry {
    pub capture: PathBuf,
}

/// Commands sent to the index task (usually from `control`).
#[derive(Debug)]
pub enum IndexCmd {
    /// (Re)build the index for a given pcap file.
    Reindex {
        path: PathBuf,
        reply: oneshot::Sender<anyhow::Result<()>>,
    },
    Query {
        filter: String,
        reply: oneshot::Sender<anyhow::Result<Vec<IndexEntry>>>,
    },
}

/// Runs until both input channels are closed.
pub async fn run(
    storage: Storage,
    mut events: mpsc::Receiver<CaptureEvent>,
    mut cmds: mpsc::Receiver<IndexCmd>,
) -> anyhow::Result<()> {
    let mut events_open = true;
    let mut cmds_open = true;

    while events_open || cmds_open {
        tokio::select! {
            ev = events.recv(), if events_open => match ev {
                Some(CaptureEvent::FileClosed { id, path }) => {
                    debug!(id, "capture file closed");
                    index_file(&storage, &path).await?;
                }
                None => events_open = false,
            },
            cmd = cmds.recv(), if cmds_open => match cmd {
                Some(IndexCmd::Reindex { path, reply }) => {
                    let _ = reply.send(index_file(&storage, &path).await);
                }
                Some(IndexCmd::Query { filter, reply }) => {
                    // TODO: look up stored indexes.
                    debug!(%filter, "index query");
                    let _ = reply.send(Ok(Vec::new()));
                }
                None => cmds_open = false,
            },
        }
    }

    info!("index channels closed, exiting");
    Ok(())
}

async fn index_file(storage: &Storage, path: &std::path::Path) -> anyhow::Result<()> {
    let id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("bad capture path {}", path.display()))?;
    let out = storage.index_path(id);
    // TODO: parse the pcap with `parsers` (on a blocking thread) and write the index to `out`.
    info!(pcap = %path.display(), index = %out.display(), "indexing (stub)");
    Ok(())
}
