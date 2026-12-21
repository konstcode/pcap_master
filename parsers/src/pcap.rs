//! Reader for classic pcap files (not pcapng).

use std::io::{self, Read};

use thiserror::Error;

/// Largest packet accepted, the same limit libpcap uses. Guards against corrupt lengths.
const MAX_PACKET_LEN: u32 = 262_144;
const LINKTYPE_ETHERNET: u32 = 1;

#[derive(Debug, Error)]
pub enum PcapError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("not a classic pcap file (magic {0:02x?})")]
    BadMagic([u8; 4]),
    #[error("unsupported link type {0}, only Ethernet is supported")]
    UnsupportedLinkType(u32),
    #[error("packet length {0} exceeds the limit of {MAX_PACKET_LEN}")]
    PacketTooLarge(u32),
    #[error("file ends in the middle of a packet")]
    Truncated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedPacket {
    /// Capture time, nanoseconds since the Unix epoch.
    pub timestamp_ns: u64,
    /// Length on the wire; larger than `data` if the capture cut the packet short.
    pub original_len: u32,
    /// Where `data` starts in the pcap file.
    pub position: u64,
    /// The Ethernet frame.
    pub data: Vec<u8>,
}

/// Iterates over the packets of a pcap file. Stops after the first error. Wrap files in a
/// `BufReader`.
pub struct PcapReader<R> {
    input: R,
    /// Bytes read so far.
    position: u64,
    big_endian: bool,
    nanoseconds: bool,
    done: bool,
}

impl<R: Read> PcapReader<R> {
    /// Reads the file header.
    pub fn new(mut input: R) -> Result<Self, PcapError> {
        let mut header = [0; 24];
        input.read_exact(&mut header)?;
        let magic = [header[0], header[1], header[2], header[3]];
        let (big_endian, nanoseconds) = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
            [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
            [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
            _ => return Err(PcapError::BadMagic(magic)),
        };
        // The upper bits hold flags about the frame check sequence.
        let link_type = read_u32(&header[20..], big_endian) & 0xffff;
        if link_type != LINKTYPE_ETHERNET {
            return Err(PcapError::UnsupportedLinkType(link_type));
        }
        Ok(Self {
            input,
            position: header.len() as u64,
            big_endian,
            nanoseconds,
            done: false,
        })
    }

    fn read_packet(&mut self) -> Result<Option<CapturedPacket>, PcapError> {
        let mut header = Vec::with_capacity(16);
        self.input.by_ref().take(16).read_to_end(&mut header)?;
        match header.len() {
            0 => return Ok(None),
            16 => {}
            _ => return Err(PcapError::Truncated),
        }
        let word = |i: usize| read_u32(&header[i * 4..], self.big_endian);
        let captured_len = word(2);
        if captured_len > MAX_PACKET_LEN {
            return Err(PcapError::PacketTooLarge(captured_len));
        }
        let fraction = u64::from(word(1)) * if self.nanoseconds { 1 } else { 1000 };
        let timestamp_ns = u64::from(word(0)) * 1_000_000_000 + fraction;

        let mut data = vec![0; captured_len as usize];
        self.input
            .read_exact(&mut data)
            .map_err(|e| match e.kind() {
                io::ErrorKind::UnexpectedEof => PcapError::Truncated,
                _ => PcapError::Io(e),
            })?;
        let position = self.position + header.len() as u64;
        self.position = position + u64::from(captured_len);
        Ok(Some(CapturedPacket {
            timestamp_ns,
            original_len: word(3),
            position,
            data,
        }))
    }
}

impl<R: Read> Iterator for PcapReader<R> {
    type Item = Result<CapturedPacket, PcapError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let item = self.read_packet().transpose();
        self.done = !matches!(item, Some(Ok(_)));
        item
    }
}

/// Callers pass at least 4 bytes.
fn read_u32(bytes: &[u8], big_endian: bool) -> u32 {
    let word = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if big_endian {
        u32::from_be_bytes(word)
    } else {
        u32::from_le_bytes(word)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file with one 3-byte packet at 1 s + 2 fraction units.
    fn file(magic: u32, word: fn(u32) -> [u8; 4]) -> Vec<u8> {
        let words = [magic, 0, 0, 0, 65535, 1, 1, 2, 3, 60];
        let mut out: Vec<u8> = words.into_iter().flat_map(word).collect();
        out.extend([7, 8, 9]);
        out
    }

    #[test]
    fn byte_orders_and_resolutions() {
        for (bytes, ns) in [
            (file(0xa1b2c3d4, u32::to_le_bytes), 1_000_002_000),
            (file(0xa1b2c3d4, u32::to_be_bytes), 1_000_002_000),
            (file(0xa1b23c4d, u32::to_le_bytes), 1_000_000_002),
            (file(0xa1b23c4d, u32::to_be_bytes), 1_000_000_002),
        ] {
            let packets: Result<Vec<_>, _> = PcapReader::new(&bytes[..]).unwrap().collect();
            let expected = CapturedPacket {
                timestamp_ns: ns,
                original_len: 60,
                position: 40,
                data: vec![7, 8, 9],
            };
            assert_eq!(packets.unwrap(), [expected]);
        }
    }

    #[test]
    fn bad_files() {
        let good = file(0xa1b2c3d4, u32::to_le_bytes);
        for cut in [good.len() - 1, 30] {
            let mut reader = PcapReader::new(&good[..cut]).unwrap();
            assert!(matches!(reader.next(), Some(Err(PcapError::Truncated))));
            assert!(reader.next().is_none());
        }

        let mut huge = good.clone();
        huge[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut reader = PcapReader::new(&huge[..]).unwrap();
        assert!(matches!(
            reader.next(),
            Some(Err(PcapError::PacketTooLarge(_)))
        ));

        let mut link = good.clone();
        link[20] = 113;
        assert!(matches!(
            PcapReader::new(&link[..]),
            Err(PcapError::UnsupportedLinkType(113))
        ));
        assert!(matches!(
            PcapReader::new(&[0; 24][..]),
            Err(PcapError::BadMagic(_))
        ));
        assert!(matches!(
            PcapReader::new(&good[..10]),
            Err(PcapError::Io(_))
        ));
    }
}
