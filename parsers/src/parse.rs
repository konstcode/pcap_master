//! Applies a [`ProtocolDef`] to a payload.

use std::collections::HashMap;
use std::fmt;

use model::{ByteOrder, DefError, Field, FieldKind, IntType, MessageDef, ProtocolDef, ScalarType};
use thiserror::Error;

/// Offsets are from the start of the payload.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseError {
    #[error("field `{field}` at offset {offset} runs past the end of the data")]
    Truncated { field: String, offset: usize },
    #[error("packet length field says {expected} bytes, payload has {actual}")]
    PacketLength { expected: u64, actual: usize },
    #[error("message at offset {offset} has an invalid length of {length} bytes")]
    MessageLength { offset: usize, length: u64 },
    #[error("{name} at offset {offset}: message has {length} bytes, its fields take {used}")]
    MessageSize {
        name: String,
        offset: usize,
        length: usize,
        used: usize,
    },
    #[error("{0} bytes left after the last message")]
    TrailingBytes(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value<'d> {
    UInt(u64),
    Int(i64),
    Char(char),
    /// Trailing spaces removed.
    Text(String),
    /// `mantissa / 10^scale`.
    Decimal {
        mantissa: i128,
        scale: u8,
    },
    /// Nanoseconds since the Unix epoch.
    TimestampNs(u64),
    Group(Vec<Fields<'d>>),
}

/// Field values in the order of the definition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fields<'d>(Vec<(&'d str, Value<'d>)>);

/// One message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record<'d> {
    /// `None` if the definition does not know the message type; `fields` is empty then.
    pub name: Option<&'d str>,
    /// `None` if the protocol has no sequence numbers.
    pub sequence: Option<u64>,
    pub header: Fields<'d>,
    pub fields: Fields<'d>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'d> {
    pub header: Fields<'d>,
    pub records: Vec<Record<'d>>,
}

/// A definition prepared for parsing.
#[derive(Debug, Clone)]
pub struct Parser<'d> {
    def: &'d ProtocolDef,
    /// Messages by the bytes of their type field.
    messages: HashMap<Vec<u8>, &'d MessageDef>,
    /// Position of the type field in the message header.
    type_range: std::ops::Range<usize>,
}

impl<'d> Parser<'d> {
    pub fn new(def: &'d ProtocolDef) -> Result<Self, DefError> {
        def.validate()?;
        let messages = def
            .messages
            .iter()
            .map(|m| Ok((def.type_bytes(m)?, m)))
            .collect::<Result<_, DefError>>()?;
        let header = &def.message_header;
        let index = header
            .fields
            .iter()
            .position(|f| f.name == header.type_field)
            .ok_or_else(|| DefError::BadTypeField(header.type_field.clone()))?;
        Ok(Self {
            def,
            messages,
            type_range: model::definition::fixed_size(&header.fields[..index])
                ..model::definition::fixed_size(&header.fields[..=index]),
        })
    }

    /// Parse one payload, e.g. of a UDP datagram.
    pub fn parse(&self, payload: &[u8]) -> Result<Packet<'d>, ParseError> {
        let mut cursor = Cursor {
            data: payload,
            pos: 0,
            order: self.def.byte_order,
        };
        let def = &self.def.packet_header;
        let header = cursor.fields(&def.fields)?;
        let special = |name: &Option<String>| header.uint(name.as_deref()?);

        if let Some(expected) = special(&def.packet_length)
            && expected != payload.len() as u64
        {
            return Err(ParseError::PacketLength {
                expected,
                actual: payload.len(),
            });
        }
        let sequence = special(&def.sequence);
        let count = special(&def.message_count);

        let mut records = Vec::new();
        loop {
            let index = records.len() as u64;
            let finished = match count {
                Some(count) => index == count,
                None => cursor.pos == payload.len(),
            };
            if finished {
                break;
            }
            let sequence = sequence.map(|first| first.wrapping_add(index));
            records.push(self.record(&mut cursor, sequence)?);
        }
        match payload.len() - cursor.pos {
            0 => Ok(Packet { header, records }),
            left => Err(ParseError::TrailingBytes(left)),
        }
    }

    /// Parse the message at the cursor and move past it.
    fn record(
        &self,
        cursor: &mut Cursor<'_>,
        sequence: Option<u64>,
    ) -> Result<Record<'d>, ParseError> {
        let def = &self.def.message_header;
        let start = cursor.pos;
        let header = cursor.fields(&def.fields)?;

        let length = header.uint(&def.length).unwrap_or_default();
        let end = usize::try_from(length)
            .ok()
            .and_then(|length| start.checked_add(length))
            .filter(|end| (cursor.pos..=cursor.data.len()).contains(end))
            .ok_or(ParseError::MessageLength {
                offset: start,
                length,
            })?;

        let type_bytes = &cursor.data[start..][self.type_range.clone()];
        let message = self.messages.get(type_bytes).copied();
        let mut fields = Fields::default();
        if let Some(message) = message {
            // Limit the body to this message, so it cannot read into the next one.
            let mut body = Cursor {
                data: &cursor.data[..end],
                ..*cursor
            };
            fields = body.fields(&message.fields)?;
            if body.pos != end {
                return Err(ParseError::MessageSize {
                    name: message.name.clone(),
                    offset: start,
                    length: end - start,
                    used: body.pos - start,
                });
            }
        }
        cursor.pos = end;
        Ok(Record {
            name: message.map(|m| m.name.as_str()),
            sequence,
            header,
            fields,
        })
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
    order: ByteOrder,
}

impl Cursor<'_> {
    fn fields<'d>(&mut self, defs: &'d [Field]) -> Result<Fields<'d>, ParseError> {
        let mut out = Fields(Vec::with_capacity(defs.len()));
        for def in defs {
            let value = match &def.kind {
                FieldKind::Scalar(ty) => self.scalar(&def.name, *ty)?,
                FieldKind::Group { count, fields } => {
                    // Not pre-allocated: the count comes from untrusted data.
                    let mut items = Vec::new();
                    for _ in 0..out.uint(count).unwrap_or_default() {
                        items.push(self.fields(fields)?);
                    }
                    Value::Group(items)
                }
            };
            out.0.push((&def.name, value));
        }
        Ok(out)
    }

    fn scalar(&mut self, name: &str, ty: ScalarType) -> Result<Value<'static>, ParseError> {
        let bytes = self
            .data
            .get(self.pos..self.pos + ty.size())
            .ok_or_else(|| ParseError::Truncated {
                field: name.to_string(),
                offset: self.pos,
            })?;
        self.pos += ty.size();

        Ok(match ty {
            ScalarType::Int(int) if int.is_signed() => Value::Int(signed(bytes, self.order)),
            ScalarType::Int(_) => Value::UInt(unsigned(bytes, self.order)),
            // Bytes above 0x7f are shown as Latin-1.
            ScalarType::Char => Value::Char(char::from(bytes[0])),
            ScalarType::Text(_) => {
                Value::Text(String::from_utf8_lossy(bytes).trim_end_matches(' ').into())
            }
            ScalarType::Decimal { repr, scale } => Value::Decimal {
                mantissa: decimal_mantissa(repr, bytes, self.order),
                scale,
            },
            ScalarType::TimestampNs => Value::TimestampNs(unsigned(bytes, self.order)),
        })
    }
}

fn decimal_mantissa(repr: IntType, bytes: &[u8], order: ByteOrder) -> i128 {
    if repr.is_signed() {
        signed(bytes, order).into()
    } else {
        unsigned(bytes, order).into()
    }
}

/// `bytes` is at most 8 long.
fn unsigned(bytes: &[u8], order: ByteOrder) -> u64 {
    let push = |acc: u64, b: &u8| acc << 8 | u64::from(*b);
    match order {
        ByteOrder::Big => bytes.iter().fold(0, push),
        ByteOrder::Little => bytes.iter().rev().fold(0, push),
    }
}

/// `bytes` is 1 to 8 long.
fn signed(bytes: &[u8], order: ByteOrder) -> i64 {
    let unused = 64 - 8 * bytes.len() as u32;
    // Move the sign bit to the top, then shift back with sign extension.
    (unsigned(bytes, order) << unused) as i64 >> unused
}

impl<'d> Fields<'d> {
    pub fn get(&self, name: &str) -> Option<&Value<'d>> {
        self.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&'d str, &Value<'d>)> {
        self.0.iter().map(|(n, v)| (*n, v))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    fn uint(&self, name: &str) -> Option<u64> {
        match self.get(name) {
            Some(Value::UInt(v)) => Some(*v),
            _ => None,
        }
    }
}

impl fmt::Display for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::UInt(v) | Value::TimestampNs(v) => write!(f, "{v}"),
            Value::Int(v) => write!(f, "{v}"),
            Value::Char(c) => write!(f, "{c}"),
            Value::Text(s) => f.write_str(s),
            Value::Decimal { mantissa, scale: 0 } => write!(f, "{mantissa}"),
            Value::Decimal { mantissa, scale } => {
                let scale = usize::from(*scale);
                // At least one digit before the point.
                let digits = format!("{:0>1$}", mantissa.unsigned_abs(), scale + 1);
                let (whole, fraction) = digits.split_at(digits.len() - scale);
                let sign = if *mantissa < 0 { "-" } else { "" };
                write!(f, "{sign}{whole}.{fraction}")
            }
            Value::Group(items) => {
                f.write_str("[")?;
                for (i, item) in items.iter().enumerate() {
                    let sep = if i == 0 { "" } else { ", " };
                    write!(f, "{sep}{{{item}}}")?;
                }
                f.write_str("]")
            }
        }
    }
}

/// `name=value name=value`
impl fmt::Display for Fields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (name, value)) in self.iter().enumerate() {
            let sep = if i == 0 { "" } else { " " };
            write!(f, "{sep}{name}={value}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Little-endian, no packet header, integer message types.
    const TINY: &str = r#"
        name = "TINY"
        version = 1
        byte_order = "little"
        [message_header]
        length = "len"
        type = "kind"
        fields = [{ name = "kind", type = "u16" }, { name = "len", type = "u8" }]
        [[messages]]
        type = "258"
        name = "Signed"
        fields = [{ name = "a", type = "i16" }, { name = "b", type = "decimal(i8,2)" }]
    "#;

    #[test]
    fn little_endian_without_packet_header() {
        let def = ProtocolDef::from_toml(TINY).unwrap();
        let parser = Parser::new(&def).unwrap();
        let packet = parser
            .parse(&[2, 1, 6, 0xfe, 0xff, 0xfb, 9, 0, 4, 77])
            .unwrap();
        assert!(packet.header.is_empty());
        let [signed, unknown] = &packet.records[..] else {
            panic!("{packet:?}")
        };
        assert_eq!(signed.name, Some("Signed"));
        assert_eq!(signed.sequence, None);
        assert_eq!(signed.fields.to_string(), "a=-2 b=-0.05");
        assert_eq!(unknown.name, None);
        assert_eq!(unknown.header.to_string(), "kind=9 len=4");
        assert!(unknown.fields.is_empty());
    }

    #[test]
    fn decimals() {
        let show = |mantissa, scale| Value::Decimal { mantissa, scale }.to_string();
        assert_eq!(show(715_000_000, 4), "71500.0000");
        assert_eq!(show(-5, 4), "-0.0005");
        assert_eq!(show(0, 2), "0.00");
        assert_eq!(show(42, 0), "42");
    }
}
