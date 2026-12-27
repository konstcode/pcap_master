//! The host's side of an agent's index: configures the agent when needed, asks it for
//! index entries and messages, and turns the answers into plain, view-ready data.
//!
//! Pages only see strings and numbers from here. Cursors and message references are
//! hex strings, so they can go into links and forms as they are.

// The pages that show this data come next; until then only tests use most of it.
#![allow(dead_code)]

use model::{Cursor, IndexEntry, IndexQuery, MessageRef};
use parsers::{Fields, Parser, Value};
use protocol::{
    CaptureSettings, Command, ErrorKind, ErrorReply, RecordingInfo, Reply, StatusReport,
};
use sqlx::sqlite::SqlitePool;

use super::agents::Agent;
use super::index_configs::{self, StoredConfig};

/// What to show of an agent's index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexRequest {
    /// Earliest capture time, inclusive, nanoseconds since the Unix epoch.
    pub from_ns: Option<u64>,
    /// Latest capture time, exclusive.
    pub to_ns: Option<u64>,
    /// [`IndexRows::next`] of the page before.
    pub after: Option<String>,
    /// Most rows; the agent caps it at [`protocol::MAX_QUERY_LIMIT`].
    pub limit: Option<u64>,
}

/// One page of an agent's index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexRows {
    /// Names of the indexed fields, per message name, in the order of [`IndexRow::values`].
    pub columns: Vec<(String, Vec<String>)>,
    pub rows: Vec<IndexRow>,
    /// Pass as [`IndexRequest::after`] for the next page; `None` on the last page.
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexRow {
    pub time_ns: u64,
    /// UTC, e.g. `2026-12-22 14:39:46.123456789`.
    pub time: String,
    pub message: String,
    pub sequence: Option<u64>,
    /// Field name and value, in the order of the template.
    pub values: Vec<(String, String)>,
    /// Pass to [`fetch_messages`] to get the whole message.
    pub message_ref: String,
}

/// A fetched message, decoded with the host's protocol definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedMessage {
    /// `None` if the definition does not know the message type.
    pub name: Option<String>,
    pub header: Vec<FieldView>,
    pub fields: Vec<FieldView>,
    /// Size in bytes, header included.
    pub length: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldView {
    Value {
        name: String,
        value: String,
    },
    /// A repeated group: one list of fields per entry.
    Group {
        name: String,
        entries: Vec<Vec<FieldView>>,
    },
}

/// What an agent reports about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentState {
    /// The agent has the configuration assigned to it on the host.
    pub configured: bool,
    /// Protocol name and version of the configuration the agent has, if any.
    pub protocol: Option<(String, u32)>,
    pub recording: Option<RecordingView>,
    /// How the agent keeps its captures. The agent saves these, so they are set only when
    /// they should change.
    pub capture: CaptureSettings,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingView {
    pub interface: String,
    pub filter: Option<String>,
    pub started: String,
}

/// The configuration assigned to `agent`, read from the database.
async fn assigned_config(db: &SqlitePool, agent: &Agent) -> anyhow::Result<StoredConfig> {
    let id = agent
        .index_config
        .ok_or_else(|| anyhow::anyhow!("agent {} has no index configuration", agent.name))?;
    index_configs::get(db, id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("index configuration {} does not exist", id.0))
}

async fn status_report(agent: &Agent) -> anyhow::Result<StatusReport> {
    match agent.request(Command::Status).await? {
        Reply::Status(status) => Ok(status),
        other => anyhow::bail!("unexpected reply to Status: {other:?}"),
    }
}

/// Make sure the agent has `stored`: ask for its status and send the configuration only
/// if it has none or a different one.
pub async fn ensure_configured(agent: &Agent, stored: &StoredConfig) -> anyhow::Result<()> {
    let wanted = stored.config.fingerprint();
    let status = status_report(agent).await?;
    if status.index_config.map(|c| c.fingerprint) == Some(wanted) {
        return Ok(());
    }
    configure(agent, stored).await
}

async fn configure(agent: &Agent, stored: &StoredConfig) -> anyhow::Result<()> {
    let config = Box::new(stored.config.clone());
    match agent.request(Command::Configure { config }).await? {
        Reply::Configured => Ok(()),
        other => anyhow::bail!("unexpected reply to Configure: {other:?}"),
    }
}

/// The agent's state, compared with what the host assigned to it.
pub async fn agent_state(db: &SqlitePool, agent: &Agent) -> anyhow::Result<AgentState> {
    let status = status_report(agent).await?;
    let wanted = match agent.index_config {
        Some(_) => Some(assigned_config(db, agent).await?.config.fingerprint()),
        None => None,
    };
    Ok(AgentState {
        configured: wanted.is_some()
            && status.index_config.as_ref().map(|c| c.fingerprint) == wanted,
        protocol: status.index_config.map(|c| (c.protocol, c.version)),
        recording: status.recording.map(recording_view),
        capture: status.capture,
    })
}

/// One page of the agent's index, configuring the agent first if needed.
pub async fn query_index(
    db: &SqlitePool,
    agent: &Agent,
    request: IndexRequest,
) -> anyhow::Result<IndexRows> {
    let stored = assigned_config(db, agent).await?;
    let after = request
        .after
        .as_deref()
        .map(|hex| decode_hex(hex).map(Cursor::from_bytes))
        .transpose()?;
    let query = IndexQuery {
        from_ns: request.from_ns,
        to_ns: request.to_ns,
        after,
        limit: request.limit,
    };

    ensure_configured(agent, &stored).await?;
    let command = || Command::QueryIndex {
        query: query.clone(),
    };
    let reply = match agent.request(command()).await {
        // The agent lost its configuration in between, e.g. its file was removed.
        Err(e) if error_kind(&e) == Some(ErrorKind::NotConfigured) => {
            configure(agent, &stored).await?;
            agent.request(command()).await?
        }
        other => other?,
    };
    let Reply::Index(page) = reply else {
        anyhow::bail!("unexpected reply to QueryIndex: {reply:?}");
    };

    let template = &stored.config.template;
    let columns: Vec<(String, Vec<String>)> = template
        .messages
        .iter()
        .map(|m| (m.message.clone(), m.fields.clone()))
        .collect();
    let rows = page
        .entries
        .into_iter()
        .map(|entry| index_row(&columns, entry))
        .collect::<anyhow::Result<_>>()?;
    Ok(IndexRows {
        columns,
        rows,
        next: page.next.map(|c| encode_hex(c.as_bytes())),
    })
}

fn index_row(columns: &[(String, Vec<String>)], entry: IndexEntry) -> anyhow::Result<IndexRow> {
    let (message, fields) = usize::try_from(entry.selection)
        .ok()
        .and_then(|i| columns.get(i))
        .ok_or_else(|| anyhow::anyhow!("agent sent an entry for an unknown selection"))?;
    anyhow::ensure!(
        fields.len() == entry.values.len(),
        "agent sent {} values for {message}, expected {}",
        entry.values.len(),
        fields.len()
    );
    Ok(IndexRow {
        time_ns: entry.timestamp_ns,
        time: format_utc(entry.timestamp_ns),
        message: message.clone(),
        sequence: entry.sequence,
        values: fields
            .iter()
            .cloned()
            .zip(entry.values.iter().map(ToString::to_string))
            .collect(),
        message_ref: encode_hex(entry.message.as_bytes()),
    })
}

/// Fetch messages by the [`IndexRow::message_ref`]s of earlier pages, in the same order,
/// and decode them with the configuration assigned to the agent. At most
/// [`protocol::MAX_FETCH_MESSAGES`] at once.
pub async fn fetch_messages(
    db: &SqlitePool,
    agent: &Agent,
    refs: &[String],
) -> anyhow::Result<Vec<DecodedMessage>> {
    let stored = assigned_config(db, agent).await?;
    let messages = refs
        .iter()
        .map(|hex| decode_hex(hex).map(MessageRef::from_bytes))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let found = match agent.request(Command::FetchMessages { messages }).await? {
        Reply::Messages(found) => found,
        other => anyhow::bail!("unexpected reply to FetchMessages: {other:?}"),
    };
    anyhow::ensure!(
        found.len() == refs.len(),
        "agent returned {} messages for {} references",
        found.len(),
        refs.len()
    );

    let parser = Parser::new(&stored.config.definition)?;
    found
        .iter()
        .map(|bytes| {
            let record = parser.parse_message(bytes, None)?;
            Ok(DecodedMessage {
                name: record.name.map(str::to_string),
                header: field_views(&record.header),
                fields: field_views(&record.fields),
                length: record.length,
            })
        })
        .collect()
}

fn field_views(fields: &Fields<'_>) -> Vec<FieldView> {
    fields
        .iter()
        .map(|(name, value)| match value {
            Value::Scalar(v) => FieldView::Value {
                name: name.to_string(),
                value: v.to_string(),
            },
            Value::Group(entries) => FieldView::Group {
                name: name.to_string(),
                entries: entries.iter().map(field_views).collect(),
            },
        })
        .collect()
}

pub async fn start_recording(
    agent: &Agent,
    interface: &str,
    filter: Option<&str>,
) -> anyhow::Result<()> {
    let command = Command::StartRecording {
        interface: interface.to_string(),
        filter: filter.map(str::to_string),
    };
    match agent.request(command).await? {
        Reply::RecordingStarted => Ok(()),
        other => anyhow::bail!("unexpected reply to StartRecording: {other:?}"),
    }
}

/// Set how long the agent keeps captures and how large one file may grow while recording.
/// The agent checks the values (a [`ErrorKind::BadRequest`] if they are invalid) and keeps
/// them across restarts.
pub async fn configure_capture(agent: &Agent, settings: CaptureSettings) -> anyhow::Result<()> {
    match agent
        .request(Command::ConfigureCapture { settings })
        .await?
    {
        Reply::CaptureConfigured => Ok(()),
        other => anyhow::bail!("unexpected reply to ConfigureCapture: {other:?}"),
    }
}

pub async fn stop_recording(agent: &Agent) -> anyhow::Result<()> {
    match agent.request(Command::StopRecording).await? {
        Reply::RecordingStopped => Ok(()),
        other => anyhow::bail!("unexpected reply to StopRecording: {other:?}"),
    }
}

/// The kind of error the agent replied with, if `e` is one.
pub fn error_kind(e: &anyhow::Error) -> Option<ErrorKind> {
    e.downcast_ref::<ErrorReply>().map(|r| r.kind)
}

fn recording_view(r: RecordingInfo) -> RecordingView {
    RecordingView {
        interface: r.interface,
        filter: r.filter,
        started: format_utc(r.started_ns),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(hex: &str) -> anyhow::Result<Vec<u8>> {
    let bad = || anyhow::anyhow!("invalid reference {hex:?}");
    if !hex.len().is_multiple_of(2) {
        return Err(bad());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(bad)
        })
        .collect()
}

/// `YYYY-MM-DD HH:MM:SS.nnnnnnnnn`, UTC.
fn format_utc(ns: u64) -> String {
    let secs = ns / 1_000_000_000;
    let nanos = ns % 1_000_000_000;
    let (days, day_secs) = (secs / 86_400, secs % 86_400);
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{nanos:09}",
        day_secs / 3600,
        day_secs / 60 % 60,
        day_secs % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::super::agents::AgentNew;
    use super::super::index_configs::IndexConfigId;
    use super::*;

    const DEMO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/demo_feed");

    /// Removed when dropped.
    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A real agent in this process, holding two captures of the demo `session.pcap`
    /// (90 trades each), registered in `db`.
    async fn start_agent(db: &SqlitePool, name: &str) -> (Agent, TempDir) {
        let dir = TempDir(
            std::env::temp_dir().join(format!("pm_host_bridge_{name}_{}", std::process::id())),
        );
        let storage = pm_agent::storage::Storage::new(&dir.0);
        storage.init().await.unwrap();
        for id in ["1", "2"] {
            let to = storage.capture_path(id);
            std::fs::copy(format!("{DEMO}/pcaps/session.pcap"), to).unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(pm_agent::run(storage, listener));
        let agent = Agent::new(db, AgentNew::new(name, "127.0.0.1", port.into()).unwrap())
            .await
            .unwrap();
        (agent, dir)
    }

    async fn add_config(db: &SqlitePool, name: &str, fields: &[&str]) -> IndexConfigId {
        let definition = std::fs::read_to_string(format!("{DEMO}/demo_md.toml")).unwrap();
        let config = model::IndexConfig {
            definition: model::ProtocolDef::from_toml(&definition).unwrap(),
            template: model::IndexTemplate {
                protocol: "DEMO-MD".into(),
                version: 1,
                destination: None,
                messages: vec![model::MessageSelection {
                    message: "Trade".into(),
                    fields: fields.iter().map(|f| f.to_string()).collect(),
                }],
            },
        };
        let toml = config.to_toml().unwrap();
        index_configs::add(db, name, &toml).await.unwrap().id
    }

    fn value<'a>(fields: &'a [FieldView], wanted: &str) -> &'a str {
        fields
            .iter()
            .find_map(|f| match f {
                FieldView::Value { name, value } if name == wanted => Some(value.as_str()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no field {wanted}"))
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn configures_queries_and_fetches(db: SqlitePool) -> anyhow::Result<()> {
        let (mut agent, _dir) = start_agent(&db, "e2e").await;

        // Nothing assigned yet: no query, and the agent has no configuration.
        assert!(
            query_index(&db, &agent, IndexRequest::default())
                .await
                .is_err()
        );
        let state = agent_state(&db, &agent).await?;
        assert_eq!((state.configured, state.protocol), (false, None));

        let trades = add_config(&db, "trades", &["instrument_id", "price"]).await;
        agent.set_index_config(&db, Some(trades)).await?;
        assert!(!agent_state(&db, &agent).await?.configured);

        // The first query sends the configuration; pages continue with `next`.
        let request = |after| IndexRequest {
            after,
            limit: Some(100),
            ..Default::default()
        };
        let first = query_index(&db, &agent, request(None)).await?;
        assert_eq!(first.rows.len(), 100);
        let second = query_index(&db, &agent, request(first.next.clone())).await?;
        assert_eq!((second.rows.len(), second.next.as_ref()), (80, None));

        let state = agent_state(&db, &agent).await?;
        assert!(state.configured);
        assert_eq!(state.protocol, Some(("DEMO-MD".to_string(), 1)));

        let columns = vec![(
            "Trade".to_string(),
            vec!["instrument_id".to_string(), "price".to_string()],
        )];
        assert_eq!(first.columns, columns);
        let row = &first.rows[0];
        assert_eq!(row.message, "Trade");
        assert_eq!(row.values[0].0, "instrument_id");
        assert!(row.time.starts_with("20"), "{}", row.time);

        // Time ranges are inclusive at the start and exclusive at the end.
        let range = IndexRequest {
            from_ns: Some(first.rows[10].time_ns),
            to_ns: Some(first.rows[20].time_ns),
            ..Default::default()
        };
        let ranged = query_index(&db, &agent, range).await?;
        assert!(
            ranged
                .rows
                .iter()
                .all(|r| r.time_ns >= first.rows[10].time_ns && r.time_ns < first.rows[20].time_ns)
        );
        assert!(!ranged.rows.is_empty());

        // Whole messages, decoded with the host's copy of the definition.
        let refs: Vec<_> = first.rows[..3]
            .iter()
            .map(|r| r.message_ref.clone())
            .collect();
        let decoded = fetch_messages(&db, &agent, &refs).await?;
        assert_eq!(decoded.len(), 3);
        for (row, message) in first.rows.iter().zip(&decoded) {
            assert_eq!(message.name.as_deref(), Some("Trade"));
            assert_eq!(value(&message.fields, "instrument_id"), row.values[0].1);
            assert_eq!(value(&message.fields, "price"), row.values[1].1);
        }
        assert!(fetch_messages(&db, &agent, &["zz".into()]).await.is_err());

        // Assigning another configuration reconfigures the agent on the next query.
        let quantities = add_config(&db, "quantities", &["quantity"]).await;
        agent.set_index_config(&db, Some(quantities)).await?;
        assert!(!agent_state(&db, &agent).await?.configured);
        let page = query_index(&db, &agent, request(None)).await?;
        assert_eq!(page.rows[0].values[0].0, "quantity");
        assert!(agent_state(&db, &agent).await?.configured);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn records_and_sets_capture_settings(db: SqlitePool) -> anyhow::Result<()> {
        let (agent, _dir) = start_agent(&db, "recording").await;
        assert_eq!(agent_state(&db, &agent).await?.recording, None);

        start_recording(&agent, "eth0", Some("udp")).await?;
        let err = start_recording(&agent, "eth1", None).await.unwrap_err();
        assert_eq!(error_kind(&err), Some(ErrorKind::BadRequest));

        let recording = agent_state(&db, &agent)
            .await?
            .recording
            .expect("recording");
        assert_eq!(recording.interface, "eth0");
        assert_eq!(recording.filter.as_deref(), Some("udp"));

        stop_recording(&agent).await?;
        assert_eq!(agent_state(&db, &agent).await?.recording, None);

        assert_eq!(
            agent_state(&db, &agent).await?.capture,
            CaptureSettings::default()
        );
        let settings = CaptureSettings {
            keep_for_secs: Some(86_400),
            max_file_bytes: Some(protocol::MIN_FILE_BYTES),
        };
        configure_capture(&agent, settings.clone()).await?;
        assert_eq!(agent_state(&db, &agent).await?.capture, settings);
        let too_small = CaptureSettings {
            keep_for_secs: None,
            max_file_bytes: Some(1),
        };
        let err = configure_capture(&agent, too_small).await.unwrap_err();
        assert_eq!(error_kind(&err), Some(ErrorKind::BadRequest));
        let err = stop_recording(&agent).await.unwrap_err();
        assert_eq!(error_kind(&err), Some(ErrorKind::BadRequest));
        Ok(())
    }

    #[test]
    fn formats_utc_times() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00.000000000");
        assert_eq!(
            format_utc(951_782_400_000_000_001),
            "2000-02-29 00:00:00.000000001"
        );
        assert_eq!(
            format_utc(1_798_000_000_123_456_789),
            "2026-12-23 04:26:40.123456789"
        );
    }

    #[test]
    fn hex_round_trips() {
        let bytes = vec![0, 1, 0xab, 0xff];
        assert_eq!(encode_hex(&bytes), "0001abff");
        assert_eq!(decode_hex("0001abff").unwrap(), bytes);
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
        assert!(decode_hex("é0").is_err());
    }
}
