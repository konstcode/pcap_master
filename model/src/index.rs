//! What to index, what an index contains and how to ask for it.

use std::collections::HashSet;
use std::net::SocketAddrV4;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::definition::{FieldKind, ProtocolDef};
use crate::value::ScalarValue;

/// The fields to follow. Messages that are not listed are not indexed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexTemplate {
    /// Name and version of the [`ProtocolDef`] this template was made for.
    pub protocol: String,
    pub version: u32,
    /// Only index datagrams sent to this address; all UDP traffic if `None`.
    pub destination: Option<SocketAddrV4>,
    pub messages: Vec<MessageSelection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageSelection {
    pub message: String,
    /// May be empty to record only where the messages are. Repeated groups are not allowed.
    pub fields: Vec<String>,
}

/// One indexed message, as an agent reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    /// Capture time, nanoseconds since the Unix epoch.
    pub timestamp_ns: u64,
    /// Position in [`IndexTemplate::messages`]; gives the message name and field names.
    pub selection: u32,
    pub sequence: Option<u64>,
    /// In the order of [`MessageSelection::fields`].
    pub values: Vec<ScalarValue>,
    /// Give this back to the agent to fetch the whole message.
    pub message: MessageRef,
}

/// Identifies a message on one agent. Only that agent can interpret it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageRef(Vec<u8>);

/// Where a query continues. Only the agent that returned it can interpret it, and only for
/// the same query.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Cursor(Vec<u8>);

macro_rules! opaque {
    ($name:ident) => {
        impl $name {
            /// For the agent that makes it.
            pub fn from_bytes(bytes: Vec<u8>) -> Self {
                Self(bytes)
            }

            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }
        }
    };
}
opaque!(MessageRef);
opaque!(Cursor);

/// Selects indexed messages. The default selects everything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexQuery {
    /// Earliest capture time, inclusive.
    pub from_ns: Option<u64>,
    /// Latest capture time, exclusive.
    pub to_ns: Option<u64>,
    /// Continue after an earlier page: its [`IndexPage::next`].
    pub after: Option<Cursor>,
    /// Most entries to return.
    pub limit: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexPage {
    pub entries: Vec<IndexEntry>,
    /// Pass as [`IndexQuery::after`] for the next page; `None` if nothing more matches.
    pub next: Option<Cursor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TemplateError {
    #[error("template is for {wanted}, the protocol definition is {actual}")]
    ProtocolMismatch { wanted: String, actual: String },
    #[error("unknown message `{0}`")]
    UnknownMessage(String),
    #[error("message `{0}` is selected twice")]
    DuplicateMessage(String),
    #[error("message `{message}` has no field `{field}`")]
    UnknownField { message: String, field: String },
    #[error("message `{message}`: field `{field}` is selected twice")]
    DuplicateField { message: String, field: String },
    #[error("message `{message}`: `{field}` is a repeated group and cannot be indexed")]
    GroupField { message: String, field: String },
}

impl IndexTemplate {
    /// Check that everything the template names exists in `def` and can be indexed.
    pub fn validate(&self, def: &ProtocolDef) -> Result<(), TemplateError> {
        if (&self.protocol, self.version) != (&def.name, def.version) {
            return Err(TemplateError::ProtocolMismatch {
                wanted: format!("{} v{}", self.protocol, self.version),
                actual: format!("{} v{}", def.name, def.version),
            });
        }
        let mut names = HashSet::new();
        for selection in &self.messages {
            let name = &selection.message;
            if !names.insert(name) {
                return Err(TemplateError::DuplicateMessage(name.clone()));
            }
            let message = def
                .messages
                .iter()
                .find(|m| m.name == *name)
                .ok_or_else(|| TemplateError::UnknownMessage(name.clone()))?;

            let mut fields = HashSet::new();
            for field in &selection.fields {
                let (message_name, field_name) = (name.clone(), field.clone());
                let found = message.fields.iter().find(|f| f.name == *field);
                match found.map(|f| &f.kind) {
                    None => {
                        return Err(TemplateError::UnknownField {
                            message: message_name,
                            field: field_name,
                        });
                    }
                    Some(FieldKind::Group { .. }) => {
                        return Err(TemplateError::GroupField {
                            message: message_name,
                            field: field_name,
                        });
                    }
                    Some(FieldKind::Scalar(_)) if !fields.insert(field) => {
                        return Err(TemplateError::DuplicateField {
                            message: message_name,
                            field: field_name,
                        });
                    }
                    Some(FieldKind::Scalar(_)) => {}
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo() -> ProtocolDef {
        ProtocolDef::from_toml(include_str!("../../testdata/demo_feed/demo_md.toml")).unwrap()
    }

    fn check(messages: &[(&str, &[&str])]) -> Result<(), TemplateError> {
        let template = IndexTemplate {
            protocol: "DEMO-MD".into(),
            version: 1,
            destination: None,
            messages: messages
                .iter()
                .map(|(message, fields)| MessageSelection {
                    message: message.to_string(),
                    fields: fields.iter().map(|f| f.to_string()).collect(),
                })
                .collect(),
        };
        template.validate(&demo())
    }

    #[test]
    fn validates_against_the_definition() {
        use TemplateError::*;
        assert_eq!(
            check(&[("Trade", &["price", "quantity"]), ("Heartbeat", &[])]),
            Ok(())
        );
        assert!(matches!(check(&[("Nope", &[])]), Err(UnknownMessage(_))));
        assert!(matches!(
            check(&[("Trade", &[]), ("Trade", &[])]),
            Err(DuplicateMessage(_))
        ));
        assert!(matches!(
            check(&[("Trade", &["nope"])]),
            Err(UnknownField { .. })
        ));
        assert!(matches!(
            check(&[("Trade", &["price", "price"])]),
            Err(DuplicateField { .. })
        ));
        assert!(matches!(
            check(&[("DepthSnapshot", &["levels"])]),
            Err(GroupField { .. })
        ));
    }

    #[test]
    fn rejects_another_protocol_version() {
        let mut def = demo();
        def.version = 2;
        let template = IndexTemplate {
            protocol: def.name.clone(),
            version: 1,
            destination: None,
            messages: Vec::new(),
        };
        assert!(matches!(
            template.validate(&def),
            Err(TemplateError::ProtocolMismatch { .. })
        ));
    }
}
