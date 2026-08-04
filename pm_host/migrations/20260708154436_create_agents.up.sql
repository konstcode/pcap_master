CREATE TABLE agents (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT    NOT NULL,
    ip       TEXT    NOT NULL,
    port     INTEGER NOT NULL,
    status   TEXT    NOT NULL DEFAULT 'New'
        CHECK (status IN ('New', 'Online', 'Offline', 'Recording')),
    created  TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE (ip, port)
);
