//! Indexes pcap files by the fields an [`IndexTemplate`] selects, so messages can be found
//! without parsing the pcap again.
//!
//! [`build_file`] writes an index, [`IndexFile`] answers queries from it and [`fetch`] reads
//! the bytes of an indexed message from the pcap. Everything here blocks; async callers
//! should use a blocking thread.

mod build;
mod file;

use std::io::{self, Read, Seek, SeekFrom};

use model::{DefError, TemplateError};
use parsers::PcapError;
use thiserror::Error;

pub use build::{BuildSummary, build, build_file};
pub use file::{Entry, FilePage, FileQuery, IndexFile};

#[cfg(doc)]
use model::IndexTemplate;

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("cannot read pcap: {0}")]
    Pcap(#[from] PcapError),
    #[error("invalid protocol definition: {0}")]
    Definition(#[from] DefError),
    #[error("invalid index template: {0}")]
    Template(#[from] TemplateError),
    #[error("serialization error: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("not an index file, or written by another version")]
    BadFormat,
    #[error("index file is cut short")]
    Truncated,
}

/// Read the bytes of an indexed message from the pcap the index was built from. Decode them
/// with [`parsers::Parser::parse_message`].
pub fn fetch(mut pcap: impl Read + Seek, entry: &Entry) -> io::Result<Vec<u8>> {
    pcap.seek(SeekFrom::Start(entry.position))?;
    let mut message = Vec::new();
    // Not pre-allocated: the entry may come from a damaged index.
    let read = pcap.take(entry.length.into()).read_to_end(&mut message)?;
    if read != entry.length as usize {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(message)
}
