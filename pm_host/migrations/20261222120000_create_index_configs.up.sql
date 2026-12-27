-- Index configurations (protocol definition + index template) kept as the TOML text
-- that was uploaded, so it can be shown and edited as written.
CREATE TABLE index_configs (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT    NOT NULL UNIQUE,
    toml     TEXT    NOT NULL,
    created  TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- The configuration each agent should use; NULL until one is assigned.
-- No REFERENCES clause: SQLite cannot drop a column that is part of a foreign key, and
-- the down migration has to. The host checks the id when it assigns one.
ALTER TABLE agents ADD COLUMN index_config_id INTEGER;
