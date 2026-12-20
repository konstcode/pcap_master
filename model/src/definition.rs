//! Protocol definitions: how the bytes of an application-layer protocol are laid out.
//!
//! A payload is an optional packet header followed by messages. Every message starts with
//! the same message header, which holds at least its length and its type. Definitions are
//! usually written in TOML:
//!
//! ```toml
//! name = "EXAMPLE"
//! version = 1
//! byte_order = "big"
//!
//! [packet_header]
//! sequence = "seq"          # these three name fields of the header; all are optional
//! message_count = "count"
//! fields = [{ name = "seq", type = "u64" }, { name = "count", type = "u16" }]
//!
//! [message_header]
//! length = "len"            # whole message in bytes, header included
//! type = "kind"
//! fields = [{ name = "len", type = "u16" }, { name = "kind", type = "char" }]
//!
//! [[messages]]
//! type = "Q"                # for an integer type field, the number as text: "81"
//! name = "Quote"
//! fields = [
//!     { name = "price", type = "decimal(i64,4)" },
//!     { name = "n", type = "u8" },
//!     { name = "levels", type = "group", count = "n", fields = [{ name = "qty", type = "u32" }] },
//! ]
//! ```
//!
//! Field types: `u8`..`u64`, `i8`..`i64`, `char`, `char[N]`, `decimal(<int>,<scale>)`,
//! `timestamp_ns` (u64 nanoseconds since the Unix epoch) and `group`.
//!
//! The types also serialize with postcard, so a definition can be sent over the wire. Avoid
//! serde features that need a self-describing format (`untagged`, `skip_serializing_if`).

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DefError {
    #[error("invalid TOML: {0}")]
    Toml(String),
    #[error("unknown field type `{0}`")]
    UnknownType(String),
    #[error(
        "field `{0}`: `count` and `fields` are required for type `group` and only allowed there"
    )]
    BadGroup(String),
    #[error("{scope}: duplicate field `{field}`")]
    DuplicateField { scope: String, field: String },
    #[error("{scope}: `{field}` must name an unsigned integer field that comes before its use")]
    BadReference { scope: String, field: String },
    #[error("message header: type field `{0}` must be an integer, char or char[N] field")]
    BadTypeField(String),
    #[error("message header: group `{0}` is not allowed, the header must have a fixed layout")]
    GroupInHeader(String),
    #[error("message `{message}`: type `{value}` does not fit the type field")]
    BadTypeValue { message: String, value: String },
    #[error("duplicate message type `{0}`")]
    DuplicateType(String),
    #[error("duplicate message name `{0}`")]
    DuplicateName(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolDef {
    pub name: String,
    pub version: u32,
    pub byte_order: ByteOrder,
    /// Leave out if messages start right at the beginning of the payload.
    #[serde(default)]
    pub packet_header: PacketHeader,
    pub message_header: MessageHeader,
    pub messages: Vec<MessageDef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ByteOrder {
    Big,
    Little,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketHeader {
    /// Field with the sequence number of the first message; the following messages count up.
    #[serde(default)]
    pub sequence: Option<String>,
    /// Field with the number of messages. Without it, messages run to the end of the payload.
    #[serde(default)]
    pub message_count: Option<String>,
    /// Field with the payload length in bytes, packet header included.
    #[serde(default)]
    pub packet_length: Option<String>,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageHeader {
    /// Field with the message length in bytes, message header included.
    pub length: String,
    /// Field that selects the [`MessageDef`].
    #[serde(rename = "type")]
    pub type_field: String,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageDef {
    /// Value of the type field as text: `"A"` for a char field, `"65"` for an integer one.
    #[serde(rename = "type")]
    pub type_value: String,
    pub name: String,
    /// Fields after the message header.
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawField", into = "RawField")]
pub struct Field {
    pub name: String,
    pub kind: FieldKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldKind {
    Scalar(ScalarType),
    /// `fields` repeated as many times as the earlier field `count` of the same list says.
    Group {
        count: String,
        fields: Vec<Field>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarType {
    Int(IntType),
    /// One character.
    Char,
    /// Fixed-length text, padded with spaces on the right.
    Text(usize),
    /// Integer with `scale` implied decimals.
    Decimal {
        repr: IntType,
        scale: u8,
    },
    /// u64 nanoseconds since the Unix epoch.
    TimestampNs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntType {
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
}

/// The serialized shape of a [`Field`].
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawField {
    name: String,
    #[serde(rename = "type")]
    ty: String,
    #[serde(default)]
    count: Option<String>,
    #[serde(default)]
    fields: Vec<Field>,
}

impl TryFrom<RawField> for Field {
    type Error = DefError;

    fn try_from(raw: RawField) -> Result<Self, DefError> {
        let kind = match (raw.ty.as_str(), raw.count) {
            ("group", Some(count)) if !raw.fields.is_empty() => FieldKind::Group {
                count,
                fields: raw.fields,
            },
            ("group", _) | (_, Some(_)) => return Err(DefError::BadGroup(raw.name)),
            (_, None) if !raw.fields.is_empty() => return Err(DefError::BadGroup(raw.name)),
            (ty, None) => FieldKind::Scalar(ty.parse()?),
        };
        Ok(Field {
            name: raw.name,
            kind,
        })
    }
}

impl From<Field> for RawField {
    fn from(field: Field) -> Self {
        let (ty, count, fields) = match field.kind {
            FieldKind::Scalar(ty) => (ty.to_string(), None, Vec::new()),
            FieldKind::Group { count, fields } => ("group".to_string(), Some(count), fields),
        };
        RawField {
            name: field.name,
            ty,
            count,
            fields,
        }
    }
}

impl IntType {
    const ALL: [(IntType, &'static str); 8] = [
        (IntType::U8, "u8"),
        (IntType::U16, "u16"),
        (IntType::U32, "u32"),
        (IntType::U64, "u64"),
        (IntType::I8, "i8"),
        (IntType::I16, "i16"),
        (IntType::I32, "i32"),
        (IntType::I64, "i64"),
    ];

    /// Size in bytes.
    pub fn size(self) -> usize {
        match self {
            IntType::U8 | IntType::I8 => 1,
            IntType::U16 | IntType::I16 => 2,
            IntType::U32 | IntType::I32 => 4,
            IntType::U64 | IntType::I64 => 8,
        }
    }

    pub fn is_signed(self) -> bool {
        matches!(
            self,
            IntType::I8 | IntType::I16 | IntType::I32 | IntType::I64
        )
    }

    fn parse(s: &str) -> Option<IntType> {
        Self::ALL.iter().find(|(_, n)| *n == s).map(|(t, _)| *t)
    }

    /// Bytes of `value`, or `None` if it is out of range.
    fn encode(self, value: i128, order: ByteOrder) -> Option<Vec<u8>> {
        let bits = self.size() as u32 * 8;
        let (min, max) = if self.is_signed() {
            (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
        } else {
            (0, (1i128 << bits) - 1)
        };
        if value < min || value > max {
            return None;
        }
        let mut bytes = value.to_le_bytes()[..self.size()].to_vec();
        if order == ByteOrder::Big {
            bytes.reverse();
        }
        Some(bytes)
    }
}

impl fmt::Display for IntType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = Self::ALL.iter().find(|(t, _)| t == self).map(|(_, n)| *n);
        f.write_str(name.unwrap_or_default())
    }
}

impl ScalarType {
    /// Size in bytes.
    pub fn size(self) -> usize {
        match self {
            ScalarType::Int(int) | ScalarType::Decimal { repr: int, .. } => int.size(),
            ScalarType::Char => 1,
            ScalarType::Text(len) => len,
            ScalarType::TimestampNs => 8,
        }
    }
}

impl FromStr for ScalarType {
    type Err = DefError;

    fn from_str(s: &str) -> Result<Self, DefError> {
        let args = |prefix: &str, suffix: &str| s.strip_prefix(prefix)?.strip_suffix(suffix);
        let parsed = match s {
            "char" => Some(ScalarType::Char),
            "timestamp_ns" => Some(ScalarType::TimestampNs),
            _ => IntType::parse(s)
                .map(ScalarType::Int)
                .or_else(|| {
                    // u16 keeps sizes sane: no field is larger than a datagram.
                    let len: u16 = args("char[", "]")?.parse().ok()?;
                    (len > 0).then_some(ScalarType::Text(len.into()))
                })
                .or_else(|| {
                    let (repr, scale) = args("decimal(", ")")?.split_once(',')?;
                    Some(ScalarType::Decimal {
                        repr: IntType::parse(repr.trim())?,
                        scale: scale.trim().parse().ok()?,
                    })
                }),
        };
        parsed.ok_or_else(|| DefError::UnknownType(s.to_string()))
    }
}

impl fmt::Display for ScalarType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScalarType::Int(int) => int.fmt(f),
            ScalarType::Char => f.write_str("char"),
            ScalarType::Text(len) => write!(f, "char[{len}]"),
            ScalarType::Decimal { repr, scale } => write!(f, "decimal({repr},{scale})"),
            ScalarType::TimestampNs => f.write_str("timestamp_ns"),
        }
    }
}

/// Size in bytes of the fields, not counting groups.
pub fn fixed_size(fields: &[Field]) -> usize {
    fields
        .iter()
        .map(|f| match &f.kind {
            FieldKind::Scalar(ty) => ty.size(),
            FieldKind::Group { .. } => 0,
        })
        .sum()
}

impl ProtocolDef {
    /// Parse and validate a TOML definition.
    pub fn from_toml(text: &str) -> Result<Self, DefError> {
        let def: ProtocolDef = toml::from_str(text).map_err(|e| DefError::Toml(e.to_string()))?;
        def.validate()?;
        Ok(def)
    }

    /// Check everything the types alone cannot guarantee.
    pub fn validate(&self) -> Result<(), DefError> {
        let packet = &self.packet_header;
        validate_fields("packet header", &packet.fields)?;
        for name in [
            &packet.sequence,
            &packet.message_count,
            &packet.packet_length,
        ]
        .into_iter()
        .flatten()
        {
            require_unsigned("packet header", &packet.fields, name)?;
        }

        let header = &self.message_header;
        validate_fields("message header", &header.fields)?;
        // Parsers find the type field at a fixed position.
        if let Some(group) = header
            .fields
            .iter()
            .find(|f| matches!(f.kind, FieldKind::Group { .. }))
        {
            return Err(DefError::GroupInHeader(group.name.clone()));
        }
        require_unsigned("message header", &header.fields, &header.length)?;

        let mut types = HashSet::new();
        let mut names = HashSet::new();
        for message in &self.messages {
            validate_fields(&format!("message `{}`", message.name), &message.fields)?;
            if !types.insert(self.type_bytes(message)?) {
                return Err(DefError::DuplicateType(message.type_value.clone()));
            }
            if !names.insert(&message.name) {
                return Err(DefError::DuplicateName(message.name.clone()));
            }
        }
        Ok(())
    }

    /// The message's type value as it appears in the type field on the wire.
    pub fn type_bytes(&self, message: &MessageDef) -> Result<Vec<u8>, DefError> {
        let name = &self.message_header.type_field;
        let ty = find_scalar(&self.message_header.fields, name);
        let value = &message.type_value;
        let bytes = match ty {
            Some(ScalarType::Int(int)) => value
                .parse()
                .ok()
                .and_then(|v| int.encode(v, self.byte_order)),
            Some(ScalarType::Char) => (value.len() == 1).then(|| value.as_bytes().to_vec()),
            Some(ScalarType::Text(len)) => (value.len() <= len).then(|| {
                let mut bytes = value.as_bytes().to_vec();
                bytes.resize(len, b' ');
                bytes
            }),
            _ => return Err(DefError::BadTypeField(name.clone())),
        };
        bytes.ok_or_else(|| DefError::BadTypeValue {
            message: message.name.clone(),
            value: value.clone(),
        })
    }
}

fn find_scalar(fields: &[Field], name: &str) -> Option<ScalarType> {
    fields.iter().find_map(|f| match f.kind {
        FieldKind::Scalar(ty) if f.name == name => Some(ty),
        _ => None,
    })
}

fn require_unsigned(scope: &str, fields: &[Field], name: &str) -> Result<(), DefError> {
    match find_scalar(fields, name) {
        Some(ScalarType::Int(int)) if !int.is_signed() => Ok(()),
        _ => Err(DefError::BadReference {
            scope: scope.to_string(),
            field: name.to_string(),
        }),
    }
}

fn validate_fields(scope: &str, fields: &[Field]) -> Result<(), DefError> {
    let mut names = HashSet::new();
    for (i, field) in fields.iter().enumerate() {
        if !names.insert(&field.name) {
            return Err(DefError::DuplicateField {
                scope: scope.to_string(),
                field: field.name.clone(),
            });
        }
        if let FieldKind::Group { count, fields: sub } = &field.kind {
            require_unsigned(scope, &fields[..i], count)?;
            validate_fields(&format!("{scope}, group `{}`", field.name), sub)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEMO: &str = include_str!("../../testdata/demo_feed/demo_md.toml");

    fn demo() -> ProtocolDef {
        ProtocolDef::from_toml(DEMO).unwrap()
    }

    #[test]
    fn demo_sizes_match_the_spec() {
        let def = demo();
        assert_eq!(fixed_size(&def.packet_header.fields), 16);
        let header = fixed_size(&def.message_header.fields);
        assert_eq!(header, 4);
        let sizes: Vec<_> = def
            .messages
            .iter()
            .map(|m| (m.type_value.as_str(), header + fixed_size(&m.fields)))
            .collect();
        assert_eq!(
            sizes,
            [
                ("H", 12),
                ("S", 13),
                ("T", 21),
                ("X", 28),
                ("A", 37),
                ("Q", 40),
                ("U", 44),
                ("E", 53),
                ("R", 96),
                ("D", 17),
            ]
        );
    }

    #[test]
    fn roundtrips_through_toml_and_postcard() {
        let def = demo();
        let text = toml::to_string(&def).unwrap();
        assert_eq!(ProtocolDef::from_toml(&text).unwrap(), def);
        let bytes = postcard::to_stdvec(&def).unwrap();
        assert_eq!(postcard::from_bytes::<ProtocolDef>(&bytes).unwrap(), def);
    }

    #[test]
    fn field_types() {
        for s in [
            "u8",
            "i64",
            "char",
            "char[12]",
            "decimal(i64,4)",
            "timestamp_ns",
        ] {
            assert_eq!(s.parse::<ScalarType>().unwrap().to_string(), s);
        }
        for s in [
            "",
            "u7",
            "char[0]",
            "char[-1]",
            "char[99999]",
            "decimal(i64)",
            "group",
        ] {
            assert!(s.parse::<ScalarType>().is_err(), "{s}");
        }
    }

    /// Apply `edit` to the demo definition and return the validation error.
    fn invalid(edit: impl FnOnce(&mut ProtocolDef)) -> DefError {
        let mut def = demo();
        edit(&mut def);
        def.validate().unwrap_err()
    }

    #[test]
    fn rejects_invalid_definitions() {
        use DefError::*;
        assert!(matches!(
            invalid(|d| d.messages[1].type_value = "H".into()),
            DuplicateType(_)
        ));
        assert!(matches!(
            invalid(|d| d.messages[1].name = "Heartbeat".into()),
            DuplicateName(_)
        ));
        assert!(matches!(
            invalid(|d| d.messages[0].type_value = "HH".into()),
            BadTypeValue { .. }
        ));
        assert!(matches!(
            invalid(|d| d.message_header.length = "nope".into()),
            BadReference { .. }
        ));
        assert!(matches!(
            invalid(|d| d.message_header.type_field = "nope".into()),
            BadTypeField(_)
        ));
        assert!(matches!(
            invalid(|d| d.packet_header.message_count = Some("nope".into())),
            BadReference { .. }
        ));
        assert!(matches!(
            invalid(|d| {
                let field = d.messages[0].fields[0].clone();
                d.messages[0].fields.push(field);
            }),
            DuplicateField { .. }
        ));
        assert!(matches!(
            invalid(|d| {
                let group = Field {
                    name: "opts".into(),
                    kind: FieldKind::Group {
                        count: "msg_len".into(),
                        fields: d.messages[0].fields.clone(),
                    },
                };
                d.message_header.fields.insert(1, group);
            }),
            GroupInHeader(_)
        ));
        // The count field must come before the group.
        assert!(matches!(
            invalid(|d| d.messages[9].fields.reverse()),
            BadReference { .. }
        ));
    }

    #[test]
    fn rejects_bad_toml() {
        for (from, to) in [
            ("count = \"level_count\", ", ""),
            ("\"char[12]\"", "\"string\""),
            ("byte_order", "byteorder"),
        ] {
            let text = DEMO.replacen(from, to, 1);
            assert_ne!(text, DEMO);
            assert!(matches!(
                ProtocolDef::from_toml(&text),
                Err(DefError::Toml(_))
            ));
        }
    }

    #[test]
    fn integer_type_values() {
        let mut def = demo();
        def.byte_order = ByteOrder::Little;
        def.message_header.fields[1].kind = FieldKind::Scalar(ScalarType::Int(IntType::U16));
        let mut msg = def.messages[0].clone();
        msg.type_value = "258".into();
        assert_eq!(def.type_bytes(&msg).unwrap(), [2, 1]);
        msg.type_value = "65536".into();
        assert!(def.type_bytes(&msg).is_err());
    }
}
