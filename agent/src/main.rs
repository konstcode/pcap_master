use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Log level is controlled by RUST_LOG (e.g. RUST_LOG=debug), defaulting to "info".
    // To log to a file later, swap the writer for a tracing_appender non-blocking writer.
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stdout)
        .init();

    pm_agent::start().await?;
    Ok(())
}
