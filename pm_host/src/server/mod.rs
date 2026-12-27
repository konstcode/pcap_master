//! Entry point for pm_host crate. Run all server assets.

mod mvc;
mod router;

use hyper::{Request, body, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use sqlx::sqlite::{SqlitePool, SqlitePoolOptions};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, RwLockReadGuard};

use mvc::agents::{self, Agent, AgentId};
use mvc::model::index_configs::{self, IndexConfigId};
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
            println!("new client {}", socket_addr);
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
    db: SqlitePool,
    agents: RwLock<Vec<Agent>>,
}

impl State {
    /// Migrate DB, load all agents and db pool to state
    pub async fn init() -> anyhow::Result<Self> {
        let db = SqlitePoolOptions::new()
            .max_connections(5)
            .connect("sqlite://pcap_master.db?mode=rwc") // mode=rwc creates pcap_master.db if absent
            .await?;

        sqlx::migrate!("./migrations").run(&db).await?;

        let agents = RwLock::new(agents::load_all(&db).await?);

        Ok(Self { db, agents })
    }

    /// All agents known to the host
    pub async fn agents(&self) -> RwLockReadGuard<'_, Vec<Agent>> {
        self.agents.read().await
    }

    /// Get agent by AgentId from State store
    /// Returns a copy, so the lock is not held while the caller talks to the agent.
    pub async fn get_agent(&self, agent_id: AgentId) -> Option<Agent> {
        let agents = self.agents.read().await;
        agents.iter().find(|a| a.id() == agent_id).cloned()
    }

    /// Choose the index configuration an agent should use, in the DB and in memory.
    pub async fn assign_config(
        &self,
        agent_id: AgentId,
        config: Option<IndexConfigId>,
    ) -> anyhow::Result<()> {
        if let Some(id) = config {
            anyhow::ensure!(
                index_configs::get(&self.db, id).await?.is_some(),
                "unknown configuration {}",
                id.0
            );
        }
        let mut agents = self.agents.write().await;
        let agent = agents
            .iter_mut()
            .find(|a| a.id() == agent_id)
            .ok_or_else(|| anyhow::anyhow!("unknown agent {}", agent_id.0))?;
        agent.set_index_config(&self.db, config).await
    }

    /// Add an agent to the in-memory store (it must already be in the DB)
    pub async fn add_agent(&self, agent: Agent) {
        self.agents.write().await.push(agent);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::mvc::agents::AgentNew;
    use super::*;

    /// A looked-up agent must not block adding another one.
    #[sqlx::test(migrations = "./migrations")]
    async fn get_agent_releases_the_lock(db: SqlitePool) -> anyhow::Result<()> {
        let first = Agent::new(&db, AgentNew::new("a", "127.0.0.1", 1)?).await?;
        let second = Agent::new(&db, AgentNew::new("b", "127.0.0.1", 2)?).await?;
        let id = first.id();
        let state = State {
            db,
            agents: RwLock::new(vec![first]),
        };

        let in_use = state.get_agent(id).await.expect("known agent");
        tokio::time::timeout(Duration::from_secs(5), state.add_agent(second)).await?;
        assert_eq!(in_use.name, "a");
        assert_eq!(state.agents().await.len(), 2);
        Ok(())
    }
}
