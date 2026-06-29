// !TODO: Server instance that hold most of runtime data.
// State special structure to save pools, db pool, agents, ets.
// Server::run to run server.
// I was trying to add Connection struct but seem to much.
// What we need:

mod mvc;
mod router;

use hyper::{Request, body, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::error::Error;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use router::route;

pub struct Server();

impl Server {
    pub async fn new(state: Arc<RwLock<State>>) -> Result<(), Box<dyn Error>> {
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

pub struct State();

impl State {
    pub async fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self {})
    }
}
