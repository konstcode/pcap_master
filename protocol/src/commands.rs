//! Commands the host can ask an agent to perform. Append new variants at the end
//! (see the crate docs).

use model::{IndexConfig, IndexQuery, MessageRef};

use crate::CaptureSettings;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Command {
    /// Liveness check; answered with [`Reply::Pong`](crate::Reply::Pong).
    Ping,
    /// Sends the text back unchanged; useful for testing the connection.
    Echo { text: String },
    /// What the agent has; answered with [`Reply::Status`](crate::Reply::Status).
    Status,
    /// Replace the agent's index configuration. The agent keeps it across restarts, so send
    /// it only when [`Status`](Command::Status) shows a different or missing one.
    Configure { config: Box<IndexConfig> },
    /// Index entries from all of the agent's finished recordings, oldest first; answered
    /// with [`Reply::Index`](crate::Reply::Index). The agent returns at most
    /// [`MAX_QUERY_LIMIT`](crate::MAX_QUERY_LIMIT) entries per page.
    QueryIndex { query: IndexQuery },
    /// The raw bytes of indexed messages, in the order asked; answered with
    /// [`Reply::Messages`](crate::Reply::Messages). At most
    /// [`MAX_FETCH_MESSAGES`](crate::MAX_FETCH_MESSAGES) per request.
    FetchMessages { messages: Vec<MessageRef> },
    /// Start recording on a network interface. An agent records one interface at a time.
    StartRecording {
        interface: String,
        /// Optional BPF filter expression.
        filter: Option<String>,
    },
    /// Stop the active recording; its capture becomes available to [`QueryIndex`](Command::QueryIndex).
    StopRecording,
    /// Replace how the agent keeps its captures. The agent saves the settings, reports
    /// them in [`Status`](Command::Status) and uses them from then on; a new file size
    /// limit applies from the next recording.
    ConfigureCapture { settings: CaptureSettings },
}
