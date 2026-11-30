use std::error::Error;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() {
    let listener = TcpListener::bind("127.0.0.1:6379").await.unwrap();
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            eprintln!("Failed to accept client");
            continue;
        };

        tokio::spawn(async move {
            process(socket).await.expect("Failed to handle connection");
        });
    }
}

async fn process(mut stream: TcpStream) -> Result<(), Box<dyn Error>> {
    stream.readable().await?;

    let mut buf = vec![0; 128];

    loop {
        let n = stream.read(&mut buf).await?;

        if n == 0 {
            break;
        }
        let string = String::from_utf8(buf[..n].to_vec()).unwrap();
        println!("GOT {}", string);
    }

    Ok(())
}
