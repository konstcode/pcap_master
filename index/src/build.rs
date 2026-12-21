//! Builds an index from a pcap.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use model::{IndexTemplate, ProtocolDef};
use parsers::{CapturedPacket, Parser, PcapError, PcapReader, Record, Value, udp_datagram};

use crate::IndexError;
use crate::file::{Entry, write_block, write_header};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildSummary {
    /// Packets read from the pcap.
    pub packets: u64,
    /// Packets that are not UDP, or were sent to another destination.
    pub other_packets: u64,
    /// Packets of the feed that could not be parsed. None of their messages are indexed.
    pub bad_packets: u64,
    /// Why the first bad packet was rejected.
    pub first_bad_packet: Option<String>,
    /// Messages indexed.
    pub entries: u64,
    /// Set if the pcap is damaged; everything before the damage is indexed.
    pub damaged: Option<String>,
}

/// Index `pcap` and replace the file `index` in one step, so a failure never leaves a
/// partial index there.
pub fn build_file(
    pcap: &Path,
    index: &Path,
    definition: &ProtocolDef,
    template: &IndexTemplate,
) -> Result<BuildSummary, IndexError> {
    let input = BufReader::new(File::open(pcap)?);
    let temporary = index.with_extension("tmp");
    let result = (|| {
        let mut out = BufWriter::new(File::create(&temporary)?);
        let summary = build(input, &mut out, definition, template)?;
        out.flush()?;
        out.get_ref().sync_all()?;
        fs::rename(&temporary, index)?;
        Ok(summary)
    })();
    if result.is_err() {
        // Best effort: the original error matters more.
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Index a pcap, read from its beginning, into `out`.
pub fn build(
    pcap: impl Read,
    mut out: impl Write,
    definition: &ProtocolDef,
    template: &IndexTemplate,
) -> Result<BuildSummary, IndexError> {
    let parser = Parser::new(definition)?;
    template.validate(definition)?;
    let builder = Builder {
        parser,
        template,
        selections: (0..)
            .zip(&template.messages)
            .map(|(i, m)| (m.message.as_str(), (i, m.fields.as_slice())))
            .collect(),
    };
    let packets = PcapReader::new(pcap)?;
    write_header(&mut out, definition, template)?;

    let mut summary = BuildSummary::default();
    for packet in packets {
        let packet = match packet {
            Ok(packet) => packet,
            Err(PcapError::Io(e)) => return Err(e.into()),
            Err(e) => {
                summary.damaged = Some(e.to_string());
                break;
            }
        };
        summary.packets += 1;
        match builder.entries(&packet) {
            Ok(Some(entries)) => {
                for entry in entries {
                    write_block(&mut out, &entry)?;
                    summary.entries += 1;
                }
            }
            Ok(None) => summary.other_packets += 1,
            Err(reason) => {
                summary.bad_packets += 1;
                summary.first_bad_packet.get_or_insert(reason);
            }
        }
    }
    Ok(summary)
}

struct Builder<'a> {
    parser: Parser<'a>,
    template: &'a IndexTemplate,
    /// Message name → position in the template and selected fields.
    selections: HashMap<&'a str, (u32, &'a [String])>,
}

impl Builder<'_> {
    /// `None` if the packet does not belong to the feed, the reason if it is bad.
    fn entries(&self, packet: &CapturedPacket) -> Result<Option<Vec<Entry>>, String> {
        let Some(udp) = udp_datagram(&packet.data).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        if self
            .template
            .destination
            .is_some_and(|wanted| wanted != udp.destination)
        {
            return Ok(None);
        }
        let payload_position = packet.position + udp.payload_offset as u64;
        let parsed = self.parser.parse(udp.payload).map_err(|e| e.to_string())?;
        let entries = parsed
            .records
            .iter()
            .filter_map(|record| self.entry(record, packet.timestamp_ns, payload_position))
            .collect();
        Ok(Some(entries))
    }

    /// `None` if the template does not select this message.
    fn entry(
        &self,
        record: &Record<'_>,
        timestamp_ns: u64,
        payload_position: u64,
    ) -> Option<Entry> {
        let (selection, fields) = *self.selections.get(record.name?)?;
        let values = fields
            .iter()
            .filter_map(|name| match record.fields.get(name) {
                Some(Value::Scalar(value)) => Some(value.clone()),
                // Ruled out by validating the template.
                Some(Value::Group(_)) | None => None,
            })
            .collect();
        Some(Entry {
            timestamp_ns,
            selection,
            sequence: record.sequence,
            values,
            position: payload_position + record.offset as u64,
            // A message is never longer than a datagram.
            length: record.length as u32,
        })
    }
}
