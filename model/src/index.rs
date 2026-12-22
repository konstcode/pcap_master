//! What to index, what an index contains and how to ask for it.

use std::collections::HashSet;
use std::net::SocketAddrV4;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::definition::{DefError, FieldKind, ProtocolDef};
use crate::value::ScalarValue;

/// Everything an agent needs to index: how to parse the protocol and what to follow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexConfig {
    pub definition: ProtocolDef,
    pub template: IndexTemplate,
}

/// Identifies an [`IndexConfig`] without sending all of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSummary {
    pub protocol: String,
    pub version: u32,
    /// Equal for equal configurations; see [`IndexConfig::fingerprint`].
    pub fingerprint: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("invalid TOML: {0}")]
    Toml(String),
    #[error("invalid protocol definition: {0}")]
    Definition(#[from] DefError),
    #[error("invalid index template: {0}")]
    Template(#[from] TemplateError),
}

impl IndexConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.definition.validate()?;
        self.template.validate(&self.definition)?;
        Ok(())
    }

    /// Parse and validate. The definition is the `[definition]` table, in the format of
    /// [`ProtocolDef::from_toml`], and the template is the `[template]` table.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: IndexConfig =
            toml::from_str(text).map_err(|e| ConfigError::Toml(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string(self).map_err(|e| ConfigError::Toml(e.to_string()))
    }

    /// FNV-1a over the postcard encoding. The same in every build that has the same types,
    /// so the host can compare it with the agent's. Detects changes, not tampering.
    pub fn fingerprint(&self) -> u64 {
        let bytes = postcard::to_stdvec(self).expect("serializing to memory cannot fail");
        bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
        })
    }

    pub fn summary(&self) -> ConfigSummary {
        ConfigSummary {
            protocol: self.definition.name.clone(),
            version: self.definition.version,
            fingerprint: self.fingerprint(),
        }
    }
}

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

    fn demo_config() -> IndexConfig {
        IndexConfig {
            definition: demo(),
            template: IndexTemplate {
                protocol: "DEMO-MD".into(),
                version: 1,
                destination: Some("239.1.1.1:30001".parse().unwrap()),
                messages: vec![MessageSelection {
                    message: "Trade".into(),
                    fields: vec!["price".into()],
                }],
            },
        }
    }

    #[test]
    fn config_roundtrips_through_toml() {
        let config = demo_config();
        let text = config.to_toml().unwrap();
        assert_eq!(IndexConfig::from_toml(&text).unwrap(), config);

        let mut other = demo_config();
        other.template.destination = None;
        let text = other.to_toml().unwrap();
        assert_eq!(IndexConfig::from_toml(&text).unwrap(), other);

        let broken = text.replace("message = \"Trade\"", "message = \"Nope\"");
        assert_ne!(broken, text);
        assert!(matches!(
            IndexConfig::from_toml(&broken),
            Err(ConfigError::Template(_))
        ));
        assert!(matches!(
            IndexConfig::from_toml("x ="),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn fingerprint_follows_any_change() {
        let config = demo_config();
        assert_eq!(config.fingerprint(), demo_config().fingerprint());
        let mut field = demo_config();
        field.template.messages[0].fields.push("quantity".into());
        let mut definition = demo_config();
        definition.definition.messages[0].name = "Beat".into();
        assert_ne!(field.fingerprint(), config.fingerprint());
        assert_ne!(definition.fingerprint(), config.fingerprint());
        assert_eq!(config.summary().protocol, "DEMO-MD");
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
