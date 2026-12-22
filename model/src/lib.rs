//! Core types shared by the host, the agents and the parsers.

pub mod definition;
pub mod index;
pub mod value;

pub use definition::{
    ByteOrder, DefError, Field, FieldKind, IntType, MessageDef, MessageHeader, PacketHeader,
    ProtocolDef, ScalarType,
};
pub use index::{
    ConfigError, ConfigSummary, Cursor, IndexConfig, IndexEntry, IndexPage, IndexQuery,
    IndexTemplate, MessageRef, MessageSelection, TemplateError,
};
pub use value::ScalarValue;
