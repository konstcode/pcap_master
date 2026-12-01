///Library that consist all agent functionality.
use clap::Parser;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tracing::{Instrument, debug, error, info, info_span};

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    ///Port of agent to run
    #[arg(short, long)]
    port: u32,
}

pub async fn start() -> anyhow::Result<()> {
    let args = Args::parse();
    let listener = TcpListener::bind(format!("127.0.0.1:{}", args.port)).await?;
    info!(port = args.port, "agent listening");

    loop {
        let (socket, addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                error!(error = %e, "failed to accept client");
                continue;
            }
        };

        tokio::spawn(
            async move {
                info!("connection accepted");
                if let Err(e) = process(socket).await {
                    error!(error = %e, "connection handler failed");
                }
            }
            .instrument(info_span!("conn", peer = %addr)),
        );
    }
}

async fn process(mut stream: TcpStream) -> anyhow::Result<()> {
    stream.readable().await?;

    let mut buf = vec![0; 128];

    loop {
        let n = stream.read(&mut buf).await?;

        if n == 0 {
            info!("connection closed");
            break;
        }
        let string = String::from_utf8_lossy(&buf[..n]);
        debug!(msg = %string, "received data");
    }

    Ok(())
}
