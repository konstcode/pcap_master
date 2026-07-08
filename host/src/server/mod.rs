// !TODO: Server instance that hold most of runtime data.
// State special structure to save pools, db pool, agents, ets.
// Server::run to run server.
// I was trying to add Connection struct but seem to much.
// What we need:
// sqlx derive model, and status

mod mvc;
mod router;

use hyper::{Request, body, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use sqlx::{
    Row,
    sqlite::{SqlitePool, SqlitePoolOptions},
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use mvc::agents::Agent;
use router::route;

pub struct Server();

impl Server {
    pub async fn init(state: Arc<State>) -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:3000").await.unwrap();

        loop {
            let Ok((stream, socket_addr)) = listener.accept().await else {
                eprintln!("Failed to accept client");
                continue;
            };

            // !NOTE: This part can be moved to Connection
            let io = TokioIo::new(stream);
            println!("new client {}", &socket_addr);
            let connect_state = state.clone();
            tokio::spawn(async move {
                if let Err(err) = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|req: Request<body::Incoming>| {
                            let state = connect_state.clone();
                            async move {
                                let state = state.clone();
                                route(req, state).await
                            }
                        }),
                    )
                    .await
                {
                    println!("Error serving connection: {:?}", err);
                }
            });
        }
    }
}

pub struct State {
    db: RwLock<SqlitePool>,
    agents: HashMap<i64, Agent>,
}

impl State {
    pub async fn init() -> anyhow::Result<Self> {
        let db = SqlitePoolOptions::new()
            .max_connections(5)
            .connect("sqlite://pcap_master.db?mode=rwc") // mode=rwc creates pcap_master.db if absent
            .await?;

        sqlx::query(
            r#"
          CREATE TABLE IF NOT EXISTS agents (
              id       INTEGER PRIMARY KEY AUTOINCREMENT,
              name     TEXT    NOT NULL,
              ip       TEXT    NOT NULL, 
              port     INTEGER NOT NULL, 
              status   TEXT    NOT NULL DEFAULT 'New',
              created  TEXT    NOT NULL DEFAULT (datetime('now')),
              UNIQUE (ip, port)
          )
          "#,
        )
        .execute(&db)
        .await?;

        println!("{}", insert(&db, "test", "127.0.0.2", 3344).await?);

        let db = RwLock::new(db);

        Ok(Self {
            db,
            agents: HashMap::new(),
        })
    }
}

pub async fn insert(db: &SqlitePool, name: &str, ip: &str, port: i64) -> sqlx::Result<i64> {
    let row = sqlx::query("INSERT INTO agents (name, ip, port) VALUES (?, ?, ?) RETURNING id")
        .bind(name)
        .bind(ip)
        .bind(port)
        .fetch_one(db)
        .await?;

    row.try_get("id") // pull the column out by name, returns Result
}
