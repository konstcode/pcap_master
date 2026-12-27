//! Control: the connection to the host. Decodes host requests, forwards them to the
//! capture/index tasks and sends replies (or pcap/index data) back.
//!
//! TODO: per the design the agent should dial out to the host; for now it still listens.

use std::sync::Arc;

use protocol::{
    CaptureSettings, Command, ErrorKind, ErrorReply, MAX_FETCH_MESSAGES, MAX_QUERY_LIMIT, Message,
    RecordingInfo, Reply, Response, StatusReport,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{Instrument, debug, error, info, info_span, warn};

use crate::capture::{AlreadyRecording, CaptureCmd, CaptureConfig, CaptureStatus};
use crate::index::IndexCmd;
use crate::storage::Storage;

/// Everything a connection handler needs to talk to the rest of the agent.
#[derive(Clone)]
pub struct Handles {
    pub capture: mpsc::Sender<CaptureCmd>,
    pub index: mpsc::Sender<IndexCmd>,
    /// Capture settings: the capture and index tasks follow changes sent here.
    pub settings: Arc<watch::Sender<CaptureSettings>>,
    pub storage: Storage,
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
async fn handle(command: Command, handles: &Handles) -> Result<Reply, ErrorReply> {
    match command {
        Command::Ping => Ok(Reply::Pong),
        Command::Echo { text } => Ok(Reply::Echo { text }),
        Command::Status => {
            let index_config = ask_index(handles, |reply| IndexCmd::Status { reply }).await?;
            let recording = active_recording(handles).await?.map(|r| RecordingInfo {
                interface: r.config.interface,
                filter: r.config.filter,
                started_ns: r.started_ns,
            });
            Ok(Reply::Status(StatusReport {
                index_config,
                recording,
                capture: handles.settings.borrow().clone(),
            }))
        }
        Command::Configure { config } => {
            // Checked here too, so a bad configuration is reported as the host's mistake.
            config
                .validate()
                .map_err(|e| ErrorReply::new(ErrorKind::BadRequest, e.to_string()))?;
            ask_index(handles, |reply| IndexCmd::Configure { config, reply })
                .await?
                .map_err(|e| ErrorReply::new(ErrorKind::Internal, format!("{e:#}")))?;
            Ok(Reply::Configured)
        }
        Command::QueryIndex { mut query } => {
            query.limit = Some(
                query
                    .limit
                    .map_or(MAX_QUERY_LIMIT, |l| l.min(MAX_QUERY_LIMIT)),
            );
            require_config(handles).await?;
            let page = ask_index(handles, |reply| IndexCmd::Query { query, reply })
                .await?
                .map_err(internal)?;
            Ok(Reply::Index(page))
        }
        Command::FetchMessages { messages } => {
            if messages.len() > MAX_FETCH_MESSAGES {
                return Err(ErrorReply::new(
                    ErrorKind::BadRequest,
                    format!("at most {MAX_FETCH_MESSAGES} messages per request"),
                ));
            }
            let found = ask_index(handles, |reply| IndexCmd::Fetch { messages, reply })
                .await?
                .map_err(|e| ErrorReply::new(ErrorKind::BadRequest, format!("{e:#}")))?;
            Ok(Reply::Messages(found))
        }
        Command::StartRecording { interface, filter } => {
            let config = CaptureConfig { interface, filter };
            ask_capture(handles, |reply| CaptureCmd::Start { config, reply })
                .await?
                .map_err(|e| match e.downcast_ref::<AlreadyRecording>() {
                    Some(_) => ErrorReply::new(ErrorKind::BadRequest, e.to_string()),
                    None => internal(e),
                })?;
            Ok(Reply::RecordingStarted)
        }
        Command::StopRecording => {
            let Some(active) = active_recording(handles).await? else {
                return Err(ErrorReply::new(ErrorKind::BadRequest, "not recording"));
            };
            let id = active.id;
            ask_capture(handles, |reply| CaptureCmd::Stop { id, reply })
                .await?
                .map_err(internal)?;
            Ok(Reply::RecordingStopped)
        }
        Command::ConfigureCapture { settings } => {
            settings
                .validate()
                .map_err(|e| ErrorReply::new(ErrorKind::BadRequest, e))?;
            // Saved first, so the settings in use are always the ones on disk.
            let storage = handles.storage.clone();
            let saved = settings.clone();
            tokio::task::spawn_blocking(move || crate::settings::save(&storage, &saved))
                .await
                .map_err(|e| internal(e.into()))?
                .map_err(internal)?;
            info!(?settings, "capture settings set");
            handles.settings.send_replace(settings);
            Ok(Reply::CaptureConfigured)
        }
    }
}

fn internal(e: anyhow::Error) -> ErrorReply {
    ErrorReply::new(ErrorKind::Internal, format!("{e:#}"))
}

/// Fails with [`ErrorKind::NotConfigured`] if the agent has no index configuration.
async fn require_config(handles: &Handles) -> Result<(), ErrorReply> {
    match ask_index(handles, |reply| IndexCmd::Status { reply }).await? {
        Some(_) => Ok(()),
        None => Err(ErrorReply::new(
            ErrorKind::NotConfigured,
            "no index configuration",
        )),
    }
}

/// The running recording, if any (the agent runs at most one).
async fn active_recording(handles: &Handles) -> Result<Option<CaptureStatus>, ErrorReply> {
    let all = ask_capture(handles, |reply| CaptureCmd::Status { reply }).await?;
    Ok(all.into_iter().next())
}

/// Send a command to the capture task and wait for its answer.
async fn ask_capture<T>(
    handles: &Handles,
    cmd: impl FnOnce(oneshot::Sender<T>) -> CaptureCmd,
) -> Result<T, ErrorReply> {
    let stopped = || ErrorReply::new(ErrorKind::Internal, "capture task is not running");
    let (reply, answer) = oneshot::channel();
    handles
        .capture
        .send(cmd(reply))
        .await
        .map_err(|_| stopped())?;
    answer.await.map_err(|_| stopped())
}

/// Send a command to the index task and wait for its answer.
async fn ask_index<T>(
    handles: &Handles,
    cmd: impl FnOnce(oneshot::Sender<T>) -> IndexCmd,
) -> Result<T, ErrorReply> {
    let stopped = || ErrorReply::new(ErrorKind::Internal, "index task is not running");
    let (reply, answer) = oneshot::channel();
    handles
        .index
        .send(cmd(reply))
        .await
        .map_err(|_| stopped())?;
    answer.await.map_err(|_| stopped())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use protocol::{Hello, Request};

    use super::*;

    const DEMO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/demo_feed");

    /// Starts a whole agent on a free local port over a fresh data directory, holding
    /// `captures` finished captures (copies of the demo `session.pcap`, 90 trades each).
    async fn start_agent(name: &str, captures: u64) -> (SocketAddr, TempDir) {
        let dir = TempDir(
            std::env::temp_dir().join(format!("pm_agent_control_{name}_{}", std::process::id())),
        );
        let storage = Storage::new(&dir.0);
        storage.init().await.unwrap();
        for id in 1..=captures {
            let to = storage.capture_path(&id.to_string());
            std::fs::copy(format!("{DEMO}/pcaps/session.pcap"), to).unwrap();
        }
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(crate::run(storage, listener));
        (addr, dir)
    }

    fn demo_config(message: &str, fields: &[&str]) -> Box<model::IndexConfig> {
        let text = std::fs::read_to_string(format!("{DEMO}/demo_md.toml")).unwrap();
        Box::new(model::IndexConfig {
            definition: model::ProtocolDef::from_toml(&text).unwrap(),
            template: model::IndexTemplate {
                protocol: "DEMO-MD".into(),
                version: 1,
                destination: None,
                messages: vec![model::MessageSelection {
                    message: message.into(),
                    fields: fields.iter().map(|f| f.to_string()).collect(),
                }],
            },
        })
    }

    async fn status(stream: &mut TcpStream, id: u64) -> StatusReport {
        match request(stream, id, Command::Status).await.result {
            Ok(Reply::Status(status)) => status,
            other => panic!("expected a status, got {other:?}"),
        }
    }

    async fn recording(stream: &mut TcpStream, id: u64) -> Option<RecordingInfo> {
        status(stream, id).await.recording
    }

    fn error_kind(resp: &Response) -> Option<ErrorKind> {
        resp.result.as_ref().err().map(|e| e.kind)
    }

    /// Removed when dropped.
    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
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
        let (addr, _dir) = start_agent("ping", 0).await;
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
        let (addr, _dir) = start_agent("hello", 0).await;
        let mut stream = connect(addr).await;

        let hello = Message::Hello(Hello {
            version: protocol::PROTOCOL_VERSION,
        });
        protocol::write_message(&mut stream, &hello).await.unwrap();
        assert_eq!(protocol::read_message(&mut stream).await.unwrap(), None);
    }

    #[tokio::test]
    async fn status_then_configure() {
        let (addr, _dir) = start_agent("configure", 0).await;
        let mut stream = connect(addr).await;
        let status = |index_config| {
            Ok(Reply::Status(StatusReport {
                index_config,
                recording: None,
                capture: CaptureSettings::default(),
            }))
        };

        assert_eq!(
            request(&mut stream, 1, Command::Status).await.result,
            status(None)
        );

        let mut config = demo_config("Nope", &[]);
        let configure = |config| Command::Configure { config };
        let resp = request(&mut stream, 2, configure(config.clone())).await;
        assert!(matches!(
            resp.result,
            Err(ErrorReply {
                kind: ErrorKind::BadRequest,
                ..
            })
        ));

        config.template.messages[0].message = "Trade".into();
        let summary = config.summary();
        let resp = request(&mut stream, 3, configure(config)).await;
        assert_eq!(resp.result, Ok(Reply::Configured));
        assert_eq!(
            request(&mut stream, 4, Command::Status).await.result,
            status(Some(summary))
        );
    }

    #[tokio::test]
    async fn query_and_fetch() {
        let (addr, _dir) = start_agent("query", 2).await;
        let mut stream = connect(addr).await;
        let query = |after, limit| Command::QueryIndex {
            query: model::IndexQuery {
                after,
                limit,
                ..Default::default()
            },
        };

        let resp = request(&mut stream, 1, query(None, None)).await;
        assert_eq!(error_kind(&resp), Some(ErrorKind::NotConfigured));

        let config = demo_config("Trade", &["instrument_id", "price"]);
        let resp = request(&mut stream, 2, Command::Configure { config }).await;
        assert_eq!(resp.result, Ok(Reply::Configured));

        // Page through both captures, 50 entries at a time.
        let mut entries = Vec::new();
        let mut after = None;
        for id in 3.. {
            let resp = request(&mut stream, id, query(after, Some(50))).await;
            let Ok(Reply::Index(page)) = resp.result else {
                panic!("expected an index page, got {resp:?}");
            };
            assert!(page.entries.len() <= 50);
            entries.extend(page.entries);
            match page.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        assert_eq!(entries.len(), 180);

        let messages = entries[..3].iter().map(|e| e.message.clone()).collect();
        let resp = request(&mut stream, 10, Command::FetchMessages { messages }).await;
        let Ok(Reply::Messages(found)) = resp.result else {
            panic!("expected messages, got {resp:?}");
        };
        assert_eq!(found.len(), 3);
        // Message header: u16 length, then the type character; 'E' is Trade.
        for bytes in &found {
            assert_eq!(
                usize::from(u16::from_be_bytes([bytes[0], bytes[1]])),
                bytes.len()
            );
            assert_eq!(bytes[2], b'E');
        }

        let too_many = vec![entries[0].message.clone(); protocol::MAX_FETCH_MESSAGES + 1];
        let resp = request(
            &mut stream,
            11,
            Command::FetchMessages { messages: too_many },
        )
        .await;
        assert_eq!(error_kind(&resp), Some(ErrorKind::BadRequest));
    }

    #[tokio::test]
    async fn start_and_stop_recording() {
        let (addr, dir) = start_agent("recording", 2).await;
        let mut stream = connect(addr).await;
        let start = |interface: &str| Command::StartRecording {
            interface: interface.into(),
            filter: Some("udp".into()),
        };

        assert_eq!(recording(&mut stream, 1).await, None);
        let resp = request(&mut stream, 2, Command::StopRecording).await;
        assert_eq!(error_kind(&resp), Some(ErrorKind::BadRequest));

        let resp = request(&mut stream, 3, start("eth0")).await;
        assert_eq!(resp.result, Ok(Reply::RecordingStarted));
        let resp = request(&mut stream, 4, start("eth1")).await;
        assert_eq!(error_kind(&resp), Some(ErrorKind::BadRequest));

        let active = recording(&mut stream, 5).await.expect("recording");
        assert_eq!(active.interface, "eth0");
        assert_eq!(active.filter.as_deref(), Some("udp"));
        assert!(active.started_ns > 0);

        // The new capture continues after the two already on disk.
        assert!(dir.0.join("captures/3.pcap").exists());

        let resp = request(&mut stream, 6, Command::StopRecording).await;
        assert_eq!(resp.result, Ok(Reply::RecordingStopped));
        assert_eq!(recording(&mut stream, 7).await, None);
    }

    #[tokio::test]
    async fn configure_capture() {
        let (addr, dir) = start_agent("capture_settings", 1).await;
        // The capture was last written two days ago.
        let pcap = dir.0.join("captures/1.pcap");
        let two_days = std::time::Duration::from_secs(2 * 86_400);
        let old = std::time::SystemTime::now() - two_days;
        std::fs::File::options()
            .write(true)
            .open(&pcap)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let mut stream = connect(addr).await;
        assert_eq!(
            status(&mut stream, 1).await.capture,
            CaptureSettings::default()
        );

        let bad = CaptureSettings {
            keep_for_secs: Some(0),
            max_file_bytes: None,
        };
        let resp = request(&mut stream, 2, Command::ConfigureCapture { settings: bad }).await;
        assert_eq!(error_kind(&resp), Some(ErrorKind::BadRequest));

        let settings = CaptureSettings {
            keep_for_secs: Some(7 * 86_400),
            max_file_bytes: Some(100_000_000),
        };
        let command = Command::ConfigureCapture {
            settings: settings.clone(),
        };
        let resp = request(&mut stream, 3, command).await;
        assert_eq!(resp.result, Ok(Reply::CaptureConfigured));
        assert_eq!(status(&mut stream, 4).await.capture, settings);
        let saved = Storage::new(&dir.0);
        assert_eq!(crate::settings::load(&saved), settings);
        assert!(pcap.exists(), "kept for 7 days");

        // Keeping captures for one day deletes it right away.
        let settings = CaptureSettings {
            keep_for_secs: Some(86_400),
            max_file_bytes: None,
        };
        let resp = request(&mut stream, 5, Command::ConfigureCapture { settings }).await;
        assert_eq!(resp.result, Ok(Reply::CaptureConfigured));
        for _ in 0..100 {
            if !pcap.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(!pcap.exists(), "deleted after the settings changed");
    }
}
