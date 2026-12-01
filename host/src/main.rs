use pm_host::server::{Server, State};
use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let state = Arc::new(State::init().await?); // init DB pool, etc.
    Server::init(state).await?;
    Ok(())
}
