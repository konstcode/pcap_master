//! Entry point for pm_host crate. Run all server assets.

mod mvc;
mod router;

use hyper::{Request, body, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use sqlx::sqlite::{SqlitePool, SqlitePoolOptions};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use mvc::agents::{self, Agent, AgentId};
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

/// Main runtime store for fast access like db pool and agents
pub struct State {
    db: RwLock<SqlitePool>,
    agents: Vec<Agent>,
}

impl State {
    /// Migrate DB, load all agents and db pool to state
    pub async fn init() -> anyhow::Result<Self> {
        let db = SqlitePoolOptions::new()
            .max_connections(5)
            .connect("sqlite://pcap_master.db?mode=rwc") // mode=rwc creates pcap_master.db if absent
            .await?;

        sqlx::migrate!("./migrations").run(&db).await?;

        let agents = agents::load_all(&db).await?;

        let db = RwLock::new(db);

        Ok(Self { db, agents })
    }

    /// Get agent by AgentId from State store
    pub async fn get_agent(&self, agent_id: AgentId) -> Option<&Agent> {
        self.agents.iter().find(|&a| a.id() == agent_id)
    }
}
