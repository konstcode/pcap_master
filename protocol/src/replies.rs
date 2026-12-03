//! Replies an agent sends back. Append new variants at the end (see the crate docs).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Pong,
    Echo { text: String },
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
}
