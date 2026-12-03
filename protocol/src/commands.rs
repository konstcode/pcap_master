//! Commands the host can ask an agent to perform. Append new variants at the end
//! (see the crate docs).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Command {
    /// Liveness check; answered with [`Reply::Pong`](crate::Reply::Pong).
    Ping,
    /// Sends the text back unchanged; useful for testing the connection.
    Echo { text: String },
}
