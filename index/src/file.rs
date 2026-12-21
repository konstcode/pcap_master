//! The index file.
//!
//! ```text
//! "PMIX" [u16 format version]
//! [block: Header]
//! [block: IndexEntry]...        in pcap order
//! ```
//!
//! A block is a u32 length followed by that many bytes of postcard. Integers outside
//! postcard are little-endian.

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;

use model::{IndexTemplate, ProtocolDef, ScalarValue};
use serde::{Deserialize, Serialize};

use crate::IndexError;

const MAGIC: &[u8; 4] = b"PMIX";
/// Bump when the layout or any serialized type changes; old files are then rebuilt.
const FORMAT_VERSION: u16 = 1;

/// One indexed message in an index file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Capture time, nanoseconds since the Unix epoch.
    pub timestamp_ns: u64,
    /// Position in [`IndexTemplate::messages`].
    pub selection: u32,
    pub sequence: Option<u64>,
    /// In the order of the template's selected fields.
    pub values: Vec<ScalarValue>,
    /// Where the message starts in the pcap file.
    pub position: u64,
    /// Message length in bytes.
    pub length: u32,
}

/// Selects entries of one index file. The default selects everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileQuery {
    /// Earliest capture time, inclusive.
    pub from_ns: Option<u64>,
    /// Latest capture time, exclusive.
    pub to_ns: Option<u64>,
    /// Number of the first entry to look at; continue with [`FilePage::next`].
    pub start: u64,
    /// Most entries to return. With 0, only `next` is filled in.
    pub limit: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilePage {
    pub entries: Vec<Entry>,
    /// Number of the next matching entry, `None` if nothing more matches.
    pub next: Option<u64>,
}

/// What the index was built with.
#[derive(Serialize, Deserialize)]
struct Header {
    definition: ProtocolDef,
    template: IndexTemplate,
}

pub(crate) fn write_header(
    out: &mut impl Write,
    definition: &ProtocolDef,
    template: &IndexTemplate,
) -> Result<(), IndexError> {
    out.write_all(MAGIC)?;
    out.write_all(&FORMAT_VERSION.to_le_bytes())?;
    let header = Header {
        definition: definition.clone(),
        template: template.clone(),
    };
    write_block(out, &header)
}

pub(crate) fn write_block(out: &mut impl Write, value: &impl Serialize) -> Result<(), IndexError> {
    let body = postcard::to_stdvec(value)?;
    let len = u32::try_from(body.len())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::FileTooLarge))?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(&body)?;
    Ok(())
}

/// Returns `None` at the end of the file.
fn read_block(input: &mut impl Read) -> Result<Option<Vec<u8>>, IndexError> {
    let mut len = Vec::with_capacity(4);
    input.by_ref().take(4).read_to_end(&mut len)?;
    let len = match len[..] {
        [] => return Ok(None),
        [a, b, c, d] => u32::from_le_bytes([a, b, c, d]),
        _ => return Err(IndexError::Truncated),
    };
    // Not pre-allocated, so a damaged length cannot use up the memory.
    let mut body = Vec::new();
    let read = input.by_ref().take(len.into()).read_to_end(&mut body)?;
    if read != len as usize {
        return Err(IndexError::Truncated);
    }
    Ok(Some(body))
}

/// An open index file.
pub struct IndexFile<R = BufReader<File>> {
    input: R,
    header: Header,
}

impl IndexFile {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, IndexError> {
        Self::new(BufReader::new(File::open(path)?))
    }
}

impl<R: Read> IndexFile<R> {
    /// Reads the header.
    pub fn new(mut input: R) -> Result<Self, IndexError> {
        let mut start = Vec::with_capacity(6);
        input.by_ref().take(6).read_to_end(&mut start)?;
        if start.strip_prefix(MAGIC) != Some(&FORMAT_VERSION.to_le_bytes()) {
            return Err(IndexError::BadFormat);
        }
        let header = read_block(&mut input)?.ok_or(IndexError::Truncated)?;
        Ok(Self {
            input,
            header: postcard::from_bytes(&header)?,
        })
    }

    pub fn definition(&self) -> &ProtocolDef {
        &self.header.definition
    }

    pub fn template(&self) -> &IndexTemplate {
        &self.header.template
    }

    /// Whether the index was built with exactly this definition and template.
    pub fn is_built_with(&self, definition: &ProtocolDef, template: &IndexTemplate) -> bool {
        self.definition() == definition && self.template() == template
    }

    /// Return the matching entries. Reads through the file, so it consumes it.
    pub fn query(mut self, query: &FileQuery) -> Result<FilePage, IndexError> {
        let mut page = FilePage::default();
        let mut number = 0;
        while let Some(block) = read_block(&mut self.input)? {
            let current = number;
            number += 1;
            if current < query.start {
                continue;
            }
            let entry: Entry = postcard::from_bytes(&block)?;
            // Capture times are not always in order, so later entries may still match.
            if query.from_ns.is_some_and(|from| entry.timestamp_ns < from)
                || query.to_ns.is_some_and(|to| entry.timestamp_ns >= to)
            {
                continue;
            }
            if query
                .limit
                .is_some_and(|limit| page.entries.len() as u64 >= limit)
            {
                page.next = Some(current);
                break;
            }
            page.entries.push(entry);
        }
        Ok(page)
    }
}
