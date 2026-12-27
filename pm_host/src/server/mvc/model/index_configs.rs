//! Index configurations the host keeps: a protocol definition plus an index template,
//! stored as the TOML text they were uploaded as.

use model::IndexConfig;
use sqlx::sqlite::SqlitePool;

#[derive(sqlx::Type, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[sqlx(transparent)]
pub struct IndexConfigId(pub i64);

/// A stored configuration, parsed.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredConfig {
    pub id: IndexConfigId,
    pub name: String,
    pub config: IndexConfig,
    /// The text as uploaded, comments and layout kept.
    pub toml: String,
    pub created: String,
}

/// One line of [`list`]: enough to show and pick a configuration without parsing it.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigListing {
    pub id: IndexConfigId,
    pub name: String,
    pub created: String,
}

/// Validate `toml` and store it under `name`, which must be unused.
pub async fn add(db: &SqlitePool, name: &str, toml: &str) -> anyhow::Result<StoredConfig> {
    let name = name.trim();
    anyhow::ensure!(!name.is_empty(), "the configuration needs a name");
    let config = IndexConfig::from_toml(toml)?;
    let row = sqlx::query!(
        r#"INSERT INTO index_configs (name, toml) VALUES (?, ?)
           RETURNING id AS "id!: IndexConfigId", created"#,
        name,
        toml,
    )
    .fetch_one(db)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            anyhow::anyhow!("a configuration named {name:?} already exists")
        }
        _ => e.into(),
    })?;
    Ok(StoredConfig {
        id: row.id,
        name: name.to_string(),
        config,
        toml: toml.to_string(),
        created: row.created,
    })
}

/// All stored configurations, oldest first.
pub async fn list(db: &SqlitePool) -> sqlx::Result<Vec<ConfigListing>> {
    sqlx::query_as!(
        ConfigListing,
        r#"SELECT id AS "id!: IndexConfigId", name, created FROM index_configs ORDER BY id"#
    )
    .fetch_all(db)
    .await
}

/// The configuration with this id, parsed; `None` if there is none.
pub async fn get(db: &SqlitePool, id: IndexConfigId) -> anyhow::Result<Option<StoredConfig>> {
    let Some(row) = sqlx::query!(
        r#"SELECT name, toml, created FROM index_configs WHERE id = ?"#,
        id
    )
    .fetch_optional(db)
    .await?
    else {
        return Ok(None);
    };
    // Validated when it was added; an error here means the stored text was changed by hand
    // or the format changed since.
    let config = IndexConfig::from_toml(&row.toml)
        .map_err(|e| anyhow::anyhow!("stored configuration {:?} is invalid: {e}", row.name))?;
    Ok(Some(StoredConfig {
        id,
        name: row.name,
        config,
        toml: row.toml,
        created: row.created,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn demo_toml() -> String {
        let definition = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/demo_feed/demo_md.toml"
        ))
        .unwrap();
        let config = IndexConfig {
            definition: model::ProtocolDef::from_toml(&definition).unwrap(),
            template: model::IndexTemplate {
                protocol: "DEMO-MD".into(),
                version: 1,
                destination: None,
                messages: vec![model::MessageSelection {
                    message: "Trade".into(),
                    fields: vec!["instrument_id".into(), "price".into()],
                }],
            },
        };
        config.to_toml().unwrap()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn add_list_get(db: SqlitePool) -> anyhow::Result<()> {
        let toml = demo_toml();
        let added = add(&db, " trades ", &toml).await?;
        assert_eq!(added.name, "trades");

        let listed = list(&db).await?;
        assert_eq!(listed.len(), 1);
        assert_eq!(
            (listed[0].id, listed[0].name.as_str()),
            (added.id, "trades")
        );

        assert_eq!(get(&db, added.id).await?, Some(added));
        assert_eq!(get(&db, IndexConfigId(999)).await?, None);

        let again = add(&db, "trades", &toml).await.unwrap_err();
        assert!(again.to_string().contains("already exists"), "{again}");
        assert!(add(&db, "broken", "[definition]").await.is_err());
        assert!(add(&db, " ", &toml).await.is_err());
        assert_eq!(list(&db).await?.len(), 1);
        Ok(())
    }
}
