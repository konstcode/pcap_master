//! Replies an agent sends back. Append new variants at the end (see the crate docs).

use model::{ConfigSummary, IndexPage};

use crate::CaptureSettings;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Pong,
    Echo {
        text: String,
    },
    Status(StatusReport),
    /// The configuration was saved and is now used.
    Configured,
    /// One page of index entries; ask again with `next` as the cursor for more.
    Index(IndexPage),
    /// Message bytes, one per requested reference, in the same order.
    Messages(Vec<Vec<u8>>),
    RecordingStarted,
    RecordingStopped,
    CaptureConfigured,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusReport {
    /// `None` if the agent has no index configuration yet.
    pub index_config: Option<ConfigSummary>,
    /// `None` if the agent is not recording.
    pub recording: Option<RecordingInfo>,
    pub capture: CaptureSettings,
}

/// The agent's active recording.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingInfo {
    pub interface: String,
    pub filter: Option<String>,
    /// When it started, in nanoseconds since the Unix epoch.
    pub started_ns: u64,
}

/// Returned instead of a [`Reply`] when a command fails.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, thiserror::Error)]
#[error("{kind:?}: {message}")]
pub struct ErrorReply {
    pub kind: ErrorKind,
    pub message: String,
}

impl ErrorReply {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorKind {
    /// The command's arguments were invalid.
    BadRequest,
    /// The agent understood the command but can't do it (not implemented, not supported here).
    Unsupported,
    /// Something went wrong on the agent while handling the command.
    Internal,
    /// The agent has no index configuration; send one with `Configure` and retry.
    NotConfigured,
}
