//! Control: the connection to the host. Decodes host requests, forwards them to the
//! capture/index tasks and sends replies (or pcap/index data) back.
//!
//! TODO: per the design the agent should dial out to the host; for now it still listens.
//! Request/response types will come from the `protocol` crate.

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{Instrument, debug, error, info, info_span};

use crate::capture::CaptureCmd;
use crate::index::IndexCmd;
use crate::storage::Storage;

/// Everything a connection handler needs to talk to the rest of the agent.
#[derive(Clone)]
pub struct Handles {
    pub capture: mpsc::Sender<CaptureCmd>,
    pub index: mpsc::Sender<IndexCmd>,
    pub storage: Storage,
}

pub async fn run(port: u16, handles: Handles) -> anyhow::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    info!(port, "agent listening");

    loop {
        let (socket, addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                error!(error = %e, "failed to accept client");
                continue;
            }
        };

        let handles = handles.clone();
        tokio::spawn(
            async move {
                info!("connection accepted");
                if let Err(e) = process(socket, handles).await {
                    error!(error = %e, "connection handler failed");
                }
            }
            .instrument(info_span!("conn", peer = %addr)),
        );
    }
}

async fn process(mut stream: TcpStream, _handles: Handles) -> anyhow::Result<()> {
    let mut buf = vec![0; 128];

    loop {
        let n = stream.read(&mut buf).await?;

        if n == 0 {
            info!("connection closed");
            break;
        }
        // TODO: decode a `protocol` request and dispatch via `_handles`.
        let string = String::from_utf8_lossy(&buf[..n]);
        debug!(msg = %string, "received data");
    }

    Ok(())
}
