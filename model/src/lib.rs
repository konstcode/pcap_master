//! Core types shared by the host, the agents and the parsers.

pub mod definition;

pub use definition::{
    ByteOrder, DefError, Field, FieldKind, IntType, MessageDef, MessageHeader, PacketHeader,
    ProtocolDef, ScalarType,
};
