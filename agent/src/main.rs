use std::error::Error;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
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
