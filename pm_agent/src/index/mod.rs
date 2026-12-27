//! Indexing: turns closed pcap files into indexes stored on disk, answers queries and
//! fetches indexed messages.
//!
//! Capture files are internal to the agent: queries cover all closed captures, and the
//! host only sees opaque [`Cursor`]s and [`MessageRef`]s. The index format and the parsing
//! belong to the `index` crate; this module decides when indexes are built and where they
//! are stored. Commands and events are handled one at a time, so a long build delays the
//! queries behind it.

use std::collections::HashSet;
use std::fs::File;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ::index::{BuildSummary, FileQuery, IndexError, IndexFile};
use anyhow::Context;
use model::{ConfigSummary, Cursor, IndexConfig, IndexEntry, IndexPage, IndexQuery, MessageRef};
use protocol::CaptureSettings;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, error, info, warn};

use crate::capture::{CaptureEvent, CaptureId};
use crate::storage::Storage;

/// Longest message [`IndexCmd::Fetch`] reads; a larger length comes from a forged reference.
const MAX_MESSAGE_LEN: u32 = 65_536;

/// Commands sent to the index task (usually from `control`).
#[derive(Debug)]
pub enum IndexCmd {
    /// Set the active configuration and save it, so it is loaded again when the agent
    /// starts. Existing indexes are rebuilt when they are next queried.
    Configure {
        config: Box<IndexConfig>,
        reply: oneshot::Sender<anyhow::Result<()>>,
    },
    /// Which configuration is active, if any.
    Status {
        reply: oneshot::Sender<Option<ConfigSummary>>,
    },
    /// Query all closed captures, oldest first. Indexes that are missing or were built with
    /// another configuration are built first.
    Query {
        query: IndexQuery,
        reply: oneshot::Sender<anyhow::Result<IndexPage>>,
    },
    /// Read the bytes of indexed messages, in the order asked.
    Fetch {
        messages: Vec<MessageRef>,
        reply: oneshot::Sender<anyhow::Result<Vec<Vec<u8>>>>,
    },
}

/// What a [`Cursor`] holds.
#[derive(Serialize, Deserialize)]
struct CursorData {
    capture: CaptureId,
    entry: u64,
}

/// What a [`MessageRef`] holds.
#[derive(Serialize, Deserialize)]
struct MessageData {
    capture: CaptureId,
    position: u64,
    length: u32,
}

/// How often finished captures are checked against [`CaptureSettings::keep_for_secs`].
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// Runs until both input channels are closed. Also deletes captures older than `settings`
/// allow: at start, every [`SWEEP_EVERY`] and whenever the settings change.
pub async fn run(
    storage: Storage,
    mut events: mpsc::Receiver<CaptureEvent>,
    mut cmds: mpsc::Receiver<IndexCmd>,
    mut settings: watch::Receiver<CaptureSettings>,
) -> anyhow::Result<()> {
    let config = load_config(&storage).await;
    let mut indexer = Indexer {
        storage,
        config,
        recording: HashSet::new(),
    };
    let mut events_open = true;
    let mut cmds_open = true;
    let mut settings_open = true;
    let mut sweep_timer = tokio::time::interval(SWEEP_EVERY);
    sweep_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    while events_open || cmds_open {
        tokio::select! {
            // Events first: capture announces a file before it answers the command that
            // opened it, so a later query never sees a file that is still being recorded.
            biased;
            ev = events.recv(), if events_open => match ev {
                Some(CaptureEvent::FileOpened { id }) => {
                    indexer.recording.insert(id);
                }
                Some(CaptureEvent::FileClosed { id, .. }) => {
                    debug!(id, "capture file closed");
                    indexer.recording.remove(&id);
                    if indexer.config.is_none() {
                        info!(id, "no index template set, capture not indexed yet");
                    } else if let Err(e) = indexer.reindex(id).await {
                        // One bad file must not stop the agent.
                        error!(id, error = %e, "indexing failed");
                    }
                }
                None => events_open = false,
            },
            cmd = cmds.recv(), if cmds_open => match cmd {
                Some(IndexCmd::Configure { config, reply }) => {
                    let _ = reply.send(indexer.configure(*config).await);
                }
                Some(IndexCmd::Status { reply }) => {
                    let _ = reply.send(indexer.config.as_ref().map(|c| c.summary()));
                }
                Some(IndexCmd::Query { query, reply }) => {
                    let _ = reply.send(indexer.query(query).await);
                }
                Some(IndexCmd::Fetch { messages, reply }) => {
                    let _ = reply.send(indexer.fetch(messages).await);
                }
                None => cmds_open = false,
            },
            changed = settings.changed(), if settings_open => match changed {
                Ok(()) => {
                    let keep_for = settings.borrow_and_update().keep_for_secs;
                    indexer.sweep(keep_for).await;
                }
                Err(_) => settings_open = false,
            },
            _ = sweep_timer.tick() => {
                let keep_for = settings.borrow().keep_for_secs;
                indexer.sweep(keep_for).await;
            }
        }
    }

    info!("index channels closed, exiting");
    Ok(())
}

struct Indexer {
    storage: Storage,
    config: Option<Arc<IndexConfig>>,
    /// Captures still being written; left out of queries.
    recording: HashSet<CaptureId>,
}

impl Indexer {
    /// Saved first, so the active configuration is always the one on disk.
    async fn configure(&mut self, config: IndexConfig) -> anyhow::Result<()> {
        config.validate()?;
        save_config(&self.storage, &config).await?;
        info!(protocol = %config.definition.name, fingerprint = config.fingerprint(), "index configuration set");
        self.config = Some(Arc::new(config));
        Ok(())
    }

    async fn reindex(&self, capture: CaptureId) -> anyhow::Result<BuildSummary> {
        let (storage, config) = (self.storage.clone(), self.active_config()?);
        tokio::task::spawn_blocking(move || Ok(build(&storage, &config, capture)?)).await?
    }

    async fn query(&self, query: IndexQuery) -> anyhow::Result<IndexPage> {
        let (storage, config) = (self.storage.clone(), self.active_config()?);
        let recording = self.recording.clone();
        tokio::task::spawn_blocking(move || query_all(&storage, &config, &recording, &query))
            .await?
    }

    async fn fetch(&self, messages: Vec<MessageRef>) -> anyhow::Result<Vec<Vec<u8>>> {
        let storage = self.storage.clone();
        tokio::task::spawn_blocking(move || {
            messages
                .iter()
                .map(|message| fetch_one(&storage, message))
                .collect()
        })
        .await?
    }

    /// Delete finished captures last written more than `keep_for_secs` ago, with their
    /// indexes. Captures being recorded are kept.
    async fn sweep(&self, keep_for_secs: Option<u64>) {
        let Some(keep_for) = keep_for_secs.map(Duration::from_secs) else {
            return;
        };
        let (storage, recording) = (self.storage.clone(), self.recording.clone());
        let swept = tokio::task::spawn_blocking(move || {
            delete_older(&storage, keep_for, &recording, SystemTime::now())
        })
        .await;
        match swept {
            Ok(Ok(deleted)) if deleted.is_empty() => {}
            Ok(Ok(deleted)) => info!(?deleted, "old captures deleted"),
            Ok(Err(e)) => error!(error = %e, "deleting old captures failed"),
            Err(e) => error!(error = %e, "deleting old captures panicked"),
        }
    }

    fn active_config(&self) -> anyhow::Result<Arc<IndexConfig>> {
        self.config
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no index template set"))
    }
}

/// The saved configuration. A missing file means none was set; an unreadable or invalid one
/// is logged and ignored, so the host is asked to send it again instead of the agent failing.
async fn load_config(storage: &Storage) -> Option<Arc<IndexConfig>> {
    let path = storage.index_config_path();
    let text = match tokio::fs::read_to_string(&path).await {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            info!("no saved index configuration");
            return None;
        }
        Err(e) => {
            error!(path = %path.display(), error = %e, "cannot read saved index configuration");
            return None;
        }
    };
    match IndexConfig::from_toml(&text) {
        Ok(config) => {
            info!(protocol = %config.definition.name, fingerprint = config.fingerprint(), "saved index configuration loaded");
            Some(Arc::new(config))
        }
        Err(e) => {
            error!(path = %path.display(), error = %e, "saved index configuration is invalid, ignored");
            None
        }
    }
}

/// Written with [`write_atomic`](crate::storage::write_atomic).
async fn save_config(storage: &Storage, config: &IndexConfig) -> anyhow::Result<()> {
    let path = storage.index_config_path();
    let text = config.to_toml()?;
    tokio::task::spawn_blocking(move || crate::storage::write_atomic(&path, text.as_bytes()))
        .await?
        .context("cannot save the index configuration")
}

/// Runs on a blocking thread. The index goes first: if the agent stops in between, the
/// capture is still there and is indexed again.
fn delete_older(
    storage: &Storage,
    keep_for: Duration,
    recording: &HashSet<CaptureId>,
    now: SystemTime,
) -> std::io::Result<Vec<CaptureId>> {
    let mut deleted = Vec::new();
    for capture in storage.capture_ids()? {
        if recording.contains(&capture) {
            continue;
        }
        let id = capture.to_string();
        let pcap = storage.capture_path(&id);
        let written = std::fs::metadata(&pcap)?.modified()?;
        if now.duration_since(written).unwrap_or_default() <= keep_for {
            continue;
        }
        match std::fs::remove_file(storage.index_path(&id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        std::fs::remove_file(&pcap)?;
        deleted.push(capture);
    }
    Ok(deleted)
}

/// Runs on a blocking thread.
fn query_all(
    storage: &Storage,
    config: &IndexConfig,
    recording: &HashSet<CaptureId>,
    query: &IndexQuery,
) -> anyhow::Result<IndexPage> {
    let start = match &query.after {
        Some(cursor) => postcard::from_bytes(cursor.as_bytes()).context("invalid cursor")?,
        None => CursorData {
            capture: 0,
            entry: 0,
        },
    };
    let captures = storage.capture_ids()?;
    let closed = captures
        .into_iter()
        .filter(|id| *id >= start.capture && !recording.contains(id));

    let mut page = IndexPage::default();
    let mut remaining = query.limit;
    for capture in closed {
        let file_query = FileQuery {
            from_ns: query.from_ns,
            to_ns: query.to_ns,
            start: if capture == start.capture {
                start.entry
            } else {
                0
            },
            // When it reaches 0, the next capture is still searched to find out whether
            // anything more matches.
            limit: remaining,
        };
        let found = current_index(storage, config, capture).and_then(|f| f.query(&file_query));
        let found = match found {
            Ok(found) => found,
            Err(e) => {
                // Skipping keeps one damaged capture from blocking every query.
                warn!(capture, error = %e, "capture skipped, its index cannot be built or read");
                continue;
            }
        };
        if let Some(remaining) = &mut remaining {
            *remaining -= found.entries.len() as u64;
        }
        for entry in found.entries {
            let message = MessageData {
                capture,
                position: entry.position,
                length: entry.length,
            };
            page.entries.push(IndexEntry {
                timestamp_ns: entry.timestamp_ns,
                selection: entry.selection,
                sequence: entry.sequence,
                values: entry.values,
                message: MessageRef::from_bytes(postcard::to_stdvec(&message)?),
            });
        }
        if let Some(entry) = found.next {
            let next = CursorData { capture, entry };
            page.next = Some(Cursor::from_bytes(postcard::to_stdvec(&next)?));
            break;
        }
    }
    Ok(page)
}

/// The capture's index, built first if it is missing, damaged or outdated.
fn current_index(
    storage: &Storage,
    config: &IndexConfig,
    capture: CaptureId,
) -> Result<IndexFile, IndexError> {
    let id = capture.to_string();
    let path = storage.index_path(&id);
    // An index older than its pcap is outdated, e.g. a pcap that was replaced by hand.
    let modified = |path| std::fs::metadata(path).and_then(|m| m.modified());
    let fresh = match (modified(&storage.capture_path(&id)), modified(&path)) {
        (Ok(pcap), Ok(index)) => pcap <= index,
        _ => false,
    };
    match IndexFile::open(&path) {
        Ok(file) if fresh && file.is_built_with(&config.definition, &config.template) => {
            return Ok(file);
        }
        Err(IndexError::Io(e)) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e.into());
        }
        // Missing, damaged, outdated or written by another version of the agent.
        _ => {}
    }
    build(storage, config, capture)?;
    IndexFile::open(&path)
}

/// Runs on a blocking thread.
fn fetch_one(storage: &Storage, message: &MessageRef) -> anyhow::Result<Vec<u8>> {
    let data: MessageData =
        postcard::from_bytes(message.as_bytes()).context("invalid message reference")?;
    anyhow::ensure!(data.length <= MAX_MESSAGE_LEN, "invalid message reference");
    let entry = ::index::Entry {
        position: data.position,
        length: data.length,
        // Not used by `fetch`.
        timestamp_ns: 0,
        selection: 0,
        sequence: None,
        values: Vec::new(),
    };
    let pcap = File::open(storage.capture_path(&data.capture.to_string()))
        .context("the message's capture is gone")?;
    Ok(::index::fetch(pcap, &entry)?)
}

fn build(
    storage: &Storage,
    config: &IndexConfig,
    capture: CaptureId,
) -> Result<BuildSummary, IndexError> {
    let id = capture.to_string();
    let summary = ::index::build_file(
        &storage.capture_path(&id),
        &storage.index_path(&id),
        &config.definition,
        &config.template,
    )?;
    info!(capture, ?summary, "capture indexed");
    if summary.bad_packets > 0 || summary.damaged.is_some() {
        warn!(capture, "some packets could not be indexed");
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use model::{IndexTemplate, MessageSelection, ProtocolDef};
    use parsers::Parser;

    use super::*;

    const DEMO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/demo_feed");

    fn definition() -> ProtocolDef {
        let text = std::fs::read_to_string(format!("{DEMO}/demo_md.toml")).unwrap();
        ProtocolDef::from_toml(&text).unwrap()
    }

    fn config(message: &str) -> Box<IndexConfig> {
        Box::new(IndexConfig {
            definition: definition(),
            template: IndexTemplate {
                protocol: "DEMO-MD".into(),
                version: 1,
                destination: None,
                messages: vec![MessageSelection {
                    message: message.into(),
                    fields: vec!["instrument_id".into()],
                }],
            },
        })
    }

    async fn status(cmds: &mpsc::Sender<IndexCmd>) -> Option<ConfigSummary> {
        let (reply, answer) = oneshot::channel();
        cmds.send(IndexCmd::Status { reply }).await.unwrap();
        answer.await.unwrap()
    }

    /// Starts an index task over `storage`; it stops when the returned sender is dropped.
    fn spawn(storage: &Storage) -> (mpsc::Sender<IndexCmd>, tokio::task::JoinHandle<()>) {
        let (_events, events_rx) = mpsc::channel(1);
        let (cmds, cmds_rx) = mpsc::channel(8);
        let storage = storage.clone();
        let settings = watch::channel(CaptureSettings::default()).1;
        let task =
            tokio::spawn(async move { run(storage, events_rx, cmds_rx, settings).await.unwrap() });
        (cmds, task)
    }

    #[tokio::test]
    async fn configuration_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("pm_agent_index_cfg_{}", std::process::id()));
        let storage = Storage::new(&dir);
        storage.init().await.unwrap();

        let (cmds, task) = spawn(&storage);
        assert_eq!(status(&cmds).await, None);
        let config = config("Trade");
        let expected = config.summary();
        let (reply, answer) = oneshot::channel();
        cmds.send(IndexCmd::Configure { config, reply })
            .await
            .unwrap();
        answer.await.unwrap().unwrap();
        assert_eq!(status(&cmds).await, Some(expected.clone()));
        drop(cmds);
        task.await.unwrap();

        // Loaded from the file by a new task.
        assert!(storage.index_config_path().exists());
        let (cmds, task) = spawn(&storage);
        assert_eq!(status(&cmds).await, Some(expected));
        drop(cmds);
        task.await.unwrap();

        // An invalid file is ignored, so the host is asked for a new configuration.
        std::fs::write(storage.index_config_path(), "garbage").unwrap();
        let (cmds, task) = spawn(&storage);
        assert_eq!(status(&cmds).await, None);
        drop(cmds);
        task.await.unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
    }

    struct Agent {
        dir: PathBuf,
        storage: Storage,
        events: mpsc::Sender<CaptureEvent>,
        cmds: mpsc::Sender<IndexCmd>,
    }

    impl Agent {
        /// An index task over captures 1 to 3, each a copy of `session.pcap`.
        async fn start(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("pm_agent_{name}_{}", std::process::id()));
            let storage = Storage::new(&dir);
            storage.init().await.unwrap();
            for id in ["1", "2", "3"] {
                std::fs::copy(
                    format!("{DEMO}/pcaps/session.pcap"),
                    storage.capture_path(id),
                )
                .unwrap();
            }
            let (events, events_rx) = mpsc::channel(8);
            let (cmds, cmds_rx) = mpsc::channel(8);
            let settings = watch::channel(CaptureSettings::default()).1;
            tokio::spawn(run(storage.clone(), events_rx, cmds_rx, settings));
            Self {
                dir,
                storage,
                events,
                cmds,
            }
        }

        async fn send<T>(
            &self,
            cmd: impl FnOnce(oneshot::Sender<anyhow::Result<T>>) -> IndexCmd,
        ) -> anyhow::Result<T> {
            let (reply, answer) = oneshot::channel();
            self.cmds.send(cmd(reply)).await.unwrap();
            answer.await.unwrap()
        }

        async fn configure(&self, message: &str) -> anyhow::Result<()> {
            let config = config(message);
            self.send(|reply| IndexCmd::Configure { config, reply })
                .await
        }

        async fn query(&self, query: IndexQuery) -> anyhow::Result<IndexPage> {
            self.send(|reply| IndexCmd::Query { query, reply }).await
        }

        async fn count(&self) -> anyhow::Result<usize> {
            Ok(self.query(IndexQuery::default()).await?.entries.len())
        }
    }

    impl Drop for Agent {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn queries_cover_all_closed_captures() {
        let agent = Agent::start("index_all").await;
        assert!(agent.count().await.is_err(), "no template yet");
        assert!(agent.configure("Nope").await.is_err());
        agent.configure("Trade").await.unwrap();

        // Built on demand, then rebuilt because the template changed.
        assert_eq!(agent.count().await.unwrap(), 3 * 90);
        agent.configure("AddOrder").await.unwrap();
        assert_eq!(agent.count().await.unwrap(), 3 * 189);

        // A damaged index and a replaced capture are rebuilt; a damaged capture is skipped.
        // Waits so the replaced capture is newer even with coarse file times.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        std::fs::copy(
            format!("{DEMO}/pcaps/05_add_order.pcap"),
            agent.storage.capture_path("3"),
        )
        .unwrap();
        std::fs::write(agent.storage.index_path("1"), b"garbage").unwrap();
        std::fs::write(agent.storage.capture_path("2"), b"garbage").unwrap();
        assert_eq!(agent.count().await.unwrap(), 189 + 3);

        // A capture being recorded is left out until it is closed.
        let opened = CaptureEvent::FileOpened { id: 3 };
        agent.events.send(opened).await.unwrap();
        assert_eq!(agent.count().await.unwrap(), 189);
        let closed = CaptureEvent::FileClosed {
            id: 3,
            path: PathBuf::new(),
        };
        agent.events.send(closed).await.unwrap();
        assert_eq!(agent.count().await.unwrap(), 189 + 3);
    }

    #[tokio::test]
    async fn pages_continue_across_captures() {
        let agent = Agent::start("index_pages").await;
        agent.configure("Trade").await.unwrap();
        let all = agent.query(IndexQuery::default()).await.unwrap().entries;
        assert_eq!(all.len(), 270);

        // 90 is exactly one capture per page; 7 and 100 end pages inside a capture.
        for limit in [7, 90, 100, 270] {
            let mut paged = Vec::new();
            let mut after = None;
            loop {
                let query = IndexQuery {
                    after,
                    limit: Some(limit),
                    ..Default::default()
                };
                let page = agent.query(query).await.unwrap();
                assert!(!page.entries.is_empty() && page.entries.len() as u64 <= limit);
                paged.extend(page.entries);
                match page.next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            assert_eq!(paged, all, "limit {limit}");
        }

        let bad = IndexQuery {
            after: Some(Cursor::from_bytes(vec![0xff; 20])),
            ..Default::default()
        };
        assert!(agent.query(bad).await.is_err());
    }

    #[tokio::test]
    async fn fetches_indexed_messages() {
        let agent = Agent::start("index_fetch").await;
        agent.configure("Trade").await.unwrap();
        let entries = agent.query(IndexQuery::default()).await.unwrap().entries;
        let messages = entries.iter().map(|e| e.message.clone()).collect();
        let fetched = agent
            .send(|reply| IndexCmd::Fetch { messages, reply })
            .await
            .unwrap();

        let definition = definition();
        let parser = Parser::new(&definition).unwrap();
        for (entry, bytes) in entries.iter().zip(&fetched) {
            let record = parser.parse_message(bytes, entry.sequence).unwrap();
            assert_eq!(record.name, Some("Trade"));
            let instrument = record.fields.get("instrument_id").unwrap();
            assert_eq!(instrument.to_string(), entry.values[0].to_string());
        }

        // Forged references are refused.
        let forged = MessageData {
            capture: 1,
            position: 0,
            length: u32::MAX,
        };
        let messages = vec![MessageRef::from_bytes(
            postcard::to_stdvec(&forged).unwrap(),
        )];
        let answer = agent.send(|reply| IndexCmd::Fetch { messages, reply });
        assert!(answer.await.is_err());
        let messages = vec![MessageRef::from_bytes(Vec::new())];
        let answer = agent.send(|reply| IndexCmd::Fetch { messages, reply });
        assert!(answer.await.is_err());
    }

    #[test]
    fn deletes_only_old_finished_captures() {
        let dir = std::env::temp_dir().join(format!("pm_agent_sweep_{}", std::process::id()));
        let storage = Storage::new(&dir);
        std::fs::create_dir_all(storage.captures_dir()).unwrap();
        std::fs::create_dir_all(storage.index_dir()).unwrap();
        let now = SystemTime::now();
        let hour = Duration::from_secs(3600);
        // 1 and 2 were last written two hours ago, 3 just now; 2 is still recording.
        for (id, written) in [("1", now - 2 * hour), ("2", now - 2 * hour), ("3", now)] {
            let pcap = File::create(storage.capture_path(id)).unwrap();
            pcap.set_modified(written).unwrap();
            File::create(storage.index_path(id)).unwrap();
        }

        let recording = HashSet::from([2]);
        let deleted = delete_older(&storage, hour, &recording, now).unwrap();
        assert_eq!(deleted, [1]);
        assert!(!storage.capture_path("1").exists() && !storage.index_path("1").exists());
        assert_eq!(storage.capture_ids().unwrap(), [2, 3]);

        // A longer limit keeps everything.
        let deleted = delete_older(&storage, 3 * hour, &HashSet::new(), now).unwrap();
        assert!(deleted.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
