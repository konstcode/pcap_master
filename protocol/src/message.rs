//! The envelope every frame on the wire is wrapped in. This part should rarely change;
//! new functionality goes into [`Command`] and [`Reply`].

use serde::{Deserialize, Serialize};

use crate::commands::Command;
use crate::replies::{ErrorReply, Reply};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Message {
    Hello(Hello),
    Request(Request),
    Response(Response),
}

/// First message each side sends on a new connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hello {
    pub version: u16,
}

/// Host → agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    /// Chosen by the sender; echoed back in the [`Response`] so replies can be matched
    /// to requests when several are in flight on one connection.
    pub id: u64,
    pub command: Command,
}

/// Agent → host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    pub result: Result<Reply, ErrorReply>,
}
