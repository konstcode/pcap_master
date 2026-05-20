use std::error::Error;
use std::io;
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() {
    let listener = TcpListener::bind("127.0.0.1:6378").await.unwrap();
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

async fn process(stream: TcpStream) -> Result<(), Box<dyn Error>> {
    loop {
        stream.readable().await?;

        let mut buf = [0; 4096];

        match stream.try_read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                println!("read {} bytes", n);
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                continue;
            }
            Err(e) => {
                return Err(e.into());
            }
        }
    }

    // let (status_line, filename) = match &request_line[..] {
    //     "GET / HTTP/1.1" => ("HTTP/1.1 200 OK", "hello.html"),
    //     "GET /sleep HTTP/1.1" => ("HTTP/1.1 200 OK", "hello.html"),
    //     _ => ("HTTP/1.1 404 NOT FOUND", "404.html"),
    // };
    //
    // let contents = fs::read_to_string(filename).unwrap();
    //
    // let length = contents.len();
    //
    // let response = format!("{status_line}\r\nContent-Length: {length}\r\n\r\n{contents}");
    //
    // stream.write_all(response.as_bytes()).unwrap();
}
