//! Control: the connection to the host. Decodes host requests, forwards them to the
//! capture/index tasks and sends replies (or pcap/index data) back.
//!
//! TODO: per the design the agent should dial out to the host; for now it still listens.

use protocol::{Command, ErrorReply, Message, Reply, Response};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{Instrument, debug, error, info, info_span, warn};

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
    serve(listener, handles).await
}

/// Accepts host connections on an already-bound listener and handles each in its own task.
pub(crate) async fn serve(listener: TcpListener, handles: Handles) -> anyhow::Result<()> {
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

async fn process(mut stream: TcpStream, handles: Handles) -> anyhow::Result<()> {
    protocol::handshake(&mut stream).await?;
    debug!("handshake complete");

    while let Some(msg) = protocol::read_message(&mut stream).await? {
        let Message::Request(req) = msg else {
            warn!(?msg, "expected a request, closing connection");
            break;
        };
        debug!(id = req.id, command = ?req.command, "request");
        let result = handle(req.command, &handles).await;
        let resp = Message::Response(Response { id: req.id, result });
        protocol::write_message(&mut stream, &resp).await?;
    }

    info!("connection closed");
    Ok(())
}

/// Executes one host command. Add a match arm here for every new [`Command`];
/// commands that touch capture or indexing go through `handles.capture` / `handles.index`.
async fn handle(command: Command, _handles: &Handles) -> Result<Reply, ErrorReply> {
    match command {
        Command::Ping => Ok(Reply::Pong),
        Command::Echo { text } => Ok(Reply::Echo { text }),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use protocol::{Hello, Request};

    use super::*;

    /// Starts the control server on a free local port. The capture/index receivers are
    /// returned so the channels stay open for the duration of the test.
    async fn start_agent() -> (
        SocketAddr,
        mpsc::Receiver<CaptureCmd>,
        mpsc::Receiver<IndexCmd>,
    ) {
        let (capture, capture_rx) = mpsc::channel(8);
        let (index, index_rx) = mpsc::channel(8);
        let handles = Handles {
            capture,
            index,
            // Not touched by the commands tested here, so nothing is created on disk.
            storage: Storage::new(std::env::temp_dir().join("pm_agent_control_test")),
        };
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, handles));
        (addr, capture_rx, index_rx)
    }

    /// Connects like the host does: TCP connect + protocol handshake.
    async fn connect(addr: SocketAddr) -> TcpStream {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        protocol::handshake(&mut stream).await.unwrap();
        stream
    }

    async fn request(stream: &mut TcpStream, id: u64, command: Command) -> Response {
        let req = Message::Request(Request { id, command });
        protocol::write_message(stream, &req).await.unwrap();
        match protocol::read_message(stream).await.unwrap() {
            Some(Message::Response(resp)) => resp,
            other => panic!("expected a response, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ping_and_echo() {
        let (addr, _capture_rx, _index_rx) = start_agent().await;
        let mut stream = connect(addr).await;

        let resp = request(&mut stream, 1, Command::Ping).await;
        assert_eq!(
            resp,
            Response {
                id: 1,
                result: Ok(Reply::Pong)
            }
        );

        let resp = request(&mut stream, 2, Command::Echo { text: "hi".into() }).await;
        assert_eq!(
            resp,
            Response {
                id: 2,
                result: Ok(Reply::Echo { text: "hi".into() })
            }
        );
    }

    #[tokio::test]
    async fn closes_on_non_request() {
        let (addr, _capture_rx, _index_rx) = start_agent().await;
        let mut stream = connect(addr).await;

        let hello = Message::Hello(Hello {
            version: protocol::PROTOCOL_VERSION,
        });
        protocol::write_message(&mut stream, &hello).await.unwrap();
        assert_eq!(protocol::read_message(&mut stream).await.unwrap(), None);
    }
}
