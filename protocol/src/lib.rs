//! Wire protocol between the host and its agents.
//!
//! Every connection starts with both sides exchanging [`Hello`] (see [`codec::handshake`]),
//! then the host sends [`Request`]s and the agent answers each with a [`Response`]
//! carrying the same `id`. Messages are encoded with postcard and framed with a
//! 4-byte big-endian length prefix (see [`codec`]).
//!
//! # How to add a command
//! 1. Add a variant to [`Command`] (in `commands.rs`).
//! 2. Add the matching variant to [`Reply`] (in `replies.rs`), unless an existing one fits.
//! 3. Handle it in the agent's `control::handle` and call it from the host.
//! 4. postcard encodes enum variants by position: append new variants at the end. If you
//!    reorder/remove variants or change existing fields, bump [`PROTOCOL_VERSION`].

pub mod codec;
pub mod commands;
pub mod message;
pub mod replies;
pub mod settings;

pub use codec::{CodecError, handshake, read_message, write_message};
pub use commands::Command;
pub use message::{Hello, Message, Request, Response};
pub use replies::{ErrorKind, ErrorReply, RecordingInfo, Reply, StatusReport};
pub use settings::{CaptureSettings, MIN_FILE_BYTES};

/// Bumped on any incompatible change to the messages; checked during the handshake.
/// Version 2: `StatusReport` gained `recording` and `capture`.
pub const PROTOCOL_VERSION: u16 = 2;

/// Most index entries an agent returns in one [`Reply::Index`] page.
pub const MAX_QUERY_LIMIT: u64 = 10_000;

/// Most messages one [`Command::FetchMessages`] may ask for. Each message is at most
/// 64 KiB, so a full reply stays below [`codec::MAX_FRAME_LEN`].
pub const MAX_FETCH_MESSAGES: usize = 200;
