//! Application-layer parsing: pcap file → UDP payloads → records described by a
//! [`model::ProtocolDef`].

pub mod net;
pub mod parse;
pub mod pcap;

pub use net::{NetError, UdpDatagram, udp_datagram};
pub use parse::{Fields, Packet, ParseError, Parser, Record, Value};
pub use pcap::{CapturedPacket, PcapError, PcapReader};
