use protocol::{Command, Message, Reply, Request};

use super::index_configs::IndexConfigId;
use sqlx::{
    Database, Decode, Encode, Row, Sqlite, Type,
    encode::IsNull,
    error::BoxDynError,
    sqlite::{SqlitePool, SqliteRow, SqliteTypeInfo, SqliteValueRef},
};
use std::{fmt, net::IpAddr, net::SocketAddr, str::FromStr, time::Duration};
use tokio::net::TcpStream;

/// Longest wait for an agent to connect and reply to one command.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(sqlx::Type, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[sqlx(transparent)]
pub struct AgentId(pub i64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ip(IpAddr);

#[derive(sqlx::Type, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentStatus {
    Active,
    Disabled,
    New,
}

/// Store Agent info, same attributes as in DB table
#[derive(Clone, PartialEq, Debug)]
pub struct Agent {
    id: AgentId,
    pub name: String,
    pub ip: Ip,
    pub port: i64,
    pub status: AgentStatus,
    pub created: String,
    /// The index configuration this agent should use; `None` until one is assigned.
    pub index_config: Option<IndexConfigId>,
}

#[derive(Debug)]
pub struct AgentNew {
    pub name: String,
    pub ip: Ip,
    pub port: i64,
}

impl AgentNew {
    pub fn new(name: &str, ip: &str, port: i64) -> anyhow::Result<Self> {
        Ok(Self {
            name: name.to_string(),
            ip: Ip::from_str(ip)?,
            port,
        })
    }

    pub fn from_addr(name: &str, addr: &str) -> anyhow::Result<Self> {
        dbg!(name, addr);
        let addr: SocketAddr = addr.parse()?;
        Ok(Self {
            name: name.to_string(),
            ip: addr.ip().into(),     // uses your From<IpAddr> for Ip
            port: addr.port().into(), // u16 -> i64
        })
    }
}

#[derive(Debug)]
pub struct AgentUpdate {
    pub name: Option<String>,
    pub ip: Option<Ip>,
    pub port: Option<i64>,
}

impl Agent {
    /// Instert to db and if successful, create new Agent instance
    pub async fn new(db: &SqlitePool, agent: AgentNew) -> anyhow::Result<Agent> {
        let row: SqliteRow = db_insert(db, &agent).await?;
        Ok(Self {
            id: row.get("id"),
            name: agent.name,
            ip: agent.ip,
            port: agent.port,
            status: AgentStatus::New,
            created: row.get("created"),
            index_config: None,
        })
    }

    /// Update in db and if successful, update Agent instance
    pub async fn update(&mut self, db: &SqlitePool, changes: AgentUpdate) -> anyhow::Result<()> {
        sqlx::query!(
            r#"
            UPDATE agents
            SET name   = COALESCE(?, name),
                port   = COALESCE(?, port),
                ip     = COALESCE(?, ip)
            WHERE id = ?
            "#,
            changes.name, // Option<String>   -> None binds NULL -> keeps current name
            changes.port, // Option<i64>
            changes.ip,   // Option<AgentStatus>
            self.id,
        )
        .execute(db)
        .await?;

        if let Some(n) = changes.name {
            self.name = n;
        }
        if let Some(p) = changes.port {
            self.port = p;
        }
        if let Some(i) = changes.ip {
            self.ip = i;
        }

        Ok(())
    }

    /// Choose the index configuration this agent should use. The caller checks that it
    /// exists; the agent itself gets it the next time it is used.
    pub async fn set_index_config(
        &mut self,
        db: &SqlitePool,
        config: Option<IndexConfigId>,
    ) -> anyhow::Result<()> {
        sqlx::query!(
            "UPDATE agents SET index_config_id = ? WHERE id = ?",
            config,
            self.id
        )
        .execute(db)
        .await?;
        self.index_config = config;
        Ok(())
    }

    ///Remove agent from DB, don't forget remove from vector of agents
    pub async fn delete(&self, db: &SqlitePool) -> anyhow::Result<()> {
        sqlx::query!(
            r#"
            DELETE FROM agents
            WHERE id = ?
            "#,
            self.id
        )
        .execute(db)
        .await?;
        Ok(())
    }

    /// Connect to the agent, send one command and wait for its reply.
    /// One connection per request for now; a persistent connection comes with dial-out.
    /// Fails if the agent takes longer than [`REQUEST_TIMEOUT`].
    pub async fn request(&self, command: Command) -> anyhow::Result<Reply> {
        self.request_within(REQUEST_TIMEOUT, command).await
    }

    async fn request_within(&self, limit: Duration, command: Command) -> anyhow::Result<Reply> {
        tokio::time::timeout(limit, self.exchange(command))
            .await
            .map_err(|_| anyhow::anyhow!("agent did not reply within {limit:?}"))?
    }

    async fn exchange(&self, command: Command) -> anyhow::Result<Reply> {
        let port = u16::try_from(self.port)?;
        let mut stream = TcpStream::connect((self.ip.0, port)).await?;
        protocol::handshake(&mut stream).await?;

        let id = 1;
        protocol::write_message(&mut stream, &Message::Request(Request { id, command })).await?;
        match protocol::read_message(&mut stream).await? {
            Some(Message::Response(resp)) if resp.id == id => Ok(resp.result?),
            Some(other) => anyhow::bail!("unexpected message from agent: {other:?}"),
            None => anyhow::bail!("agent closed the connection without replying"),
        }
    }

    pub async fn enable() {}

    pub fn id(&self) -> AgentId {
        self.id
    }
}

pub async fn load_all(db: &SqlitePool) -> sqlx::Result<Vec<Agent>> {
    sqlx::query_as!(
        Agent,
        r#"
            SELECT id AS "id: AgentId",
            name,
            ip AS "ip: Ip",
            port,
            status AS "status: AgentStatus",
            created,
            index_config_id AS "index_config: IndexConfigId"
            FROM agents
        "#
    )
    .fetch_all(db)
    .await
}

//async fn db_insert(db: &SqlitePool, name: &str, ip: &str, port: i64) -> sqlx::Result<SqliteRow> {
async fn db_insert(db: &SqlitePool, agent: &AgentNew) -> sqlx::Result<SqliteRow> {
    sqlx::query("INSERT INTO agents (name, ip, port) VALUES (?, ?, ?) RETURNING id, created")
        .bind(&agent.name)
        .bind(agent.ip)
        .bind(agent.port)
        .fetch_one(db)
        .await
}

impl From<IpAddr> for Ip {
    fn from(addr: IpAddr) -> Self {
        Ip(addr)
    }
}

impl FromStr for Ip {
    type Err = std::net::AddrParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Ip(s.parse()?))
    }
}

impl fmt::Display for Ip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Type<Sqlite> for Ip {
    fn type_info() -> SqliteTypeInfo {
        <String as Type<Sqlite>>::type_info()
    }
    fn compatible(ty: &SqliteTypeInfo) -> bool {
        <String as Type<Sqlite>>::compatible(ty)
    }
}

impl<'r> Decode<'r, Sqlite> for Ip {
    fn decode(value: SqliteValueRef<'r>) -> Result<Self, BoxDynError> {
        let s = <&str as Decode<Sqlite>>::decode(value)?;
        Ok(s.parse()?) // AddrParseError: Error + Send + Sync -> BoxDynError
    }
}

impl<'q> Encode<'q, Sqlite> for Ip {
    fn encode_by_ref(
        &self,
        buf: &mut <Sqlite as Database>::ArgumentBuffer,
    ) -> Result<IsNull, BoxDynError> {
        <String as Encode<Sqlite>>::encode(self.0.to_string(), buf)
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Ok;

    use super::*;

    #[sqlx::test(migrations = "./migrations")]
    async fn new_then_load(pool: SqlitePool) -> anyhow::Result<()> {
        let agent1 = Agent::new(&pool, AgentNew::new("edge-1", "192.168.1.10", 9000)?).await?;
        let agent2 = Agent::new(&pool, AgentNew::new("edge-2", "192.168.1.10", 9001)?).await?;

        let all = load_all(&pool).await?;
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, agent1.id);
        assert_eq!(all[1].id, agent2.id);
        assert_eq!(all[0].name, "edge-1");
        assert_eq!(all[0].status, AgentStatus::New); // the DEFAULT 'New' took effect
        Ok(())
    }

    #[tokio::test]
    async fn silent_agent_times_out() -> anyhow::Result<()> {
        // Connections succeed, but nobody ever answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let agent = Agent {
            id: AgentId(1),
            name: "silent".into(),
            ip: addr.ip().into(),
            port: addr.port().into(),
            status: AgentStatus::New,
            created: String::new(),
            index_config: None,
        };
        let request = agent.request_within(Duration::from_millis(100), Command::Ping);
        let err = tokio::time::timeout(Duration::from_secs(5), request)
            .await?
            .unwrap_err();
        assert!(err.to_string().contains("did not reply"), "{err}");
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn duplicate_address_rejected(pool: SqlitePool) -> anyhow::Result<()> {
        let agent_new = &AgentNew::new("edge-1", "192.168.1.10", 9000)?;
        db_insert(&pool, agent_new).await?;
        // UNIQUE (ip, port) should reject the second one
        let err = db_insert(&pool, agent_new).await;
        assert!(err.is_err());
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn update_and_check(pool: SqlitePool) -> anyhow::Result<()> {
        let mut agent = Agent::new(&pool, AgentNew::new("edge-1", "192.168.1.10", 9000)?).await?;
        agent
            .update(
                &pool,
                AgentUpdate {
                    name: Some(String::from("edge-2")),
                    ip: None,
                    port: Some(9001),
                },
            )
            .await?;

        let all = load_all(&pool).await?;
        assert_eq!(all[0].id, agent.id);
        assert_eq!(all[0].name, agent.name);
        assert_eq!(all[0].ip, agent.ip);
        assert_eq!(all[0].port, agent.port);
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn create_and_delete(pool: SqlitePool) -> anyhow::Result<()> {
        let agent = Agent::new(&pool, AgentNew::new("edge-1", "192.168.1.10", 9000)?).await?;

        let all = load_all(&pool).await?;
        assert_eq!(all.first().unwrap().name, agent.name);

        agent.delete(&pool).await?;
        let all = load_all(&pool).await?;
        assert_eq!(all.first(), None::<&Agent>);
        Ok(())
    }
}
