use tokio::io::BufWriter;
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() {
    // Bind the listener to the address
    let listener = TcpListener::bind("127.0.0.1:6379").await.unwrap();

    loop {
        // The second item contains the IP and port of the new connection.
        let (socket, addr) = listener.accept().await.unwrap();
        println!("new client: {:?}", addr);
        tokio::spawn(async move {
            process(socket).await;
        });
    }
}

async fn process(_socket: TcpStream) {}
