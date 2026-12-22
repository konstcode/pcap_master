//! Commands the host can ask an agent to perform. Append new variants at the end
//! (see the crate docs).

use model::IndexConfig;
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
}
