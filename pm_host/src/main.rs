use std::error::Error;
use std::io::{self, Cursor};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() {
    let listener = TcpListener::bind("127.0.0.1:5677").await.unwrap();
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            eprintln!("Failed to accept client");
            continue;
        };

        println!("new client");
        tokio::spawn(async move {
            process(socket).await.expect("Failed to handle connection");
        });
    }
}

async fn process(stream: TcpStream) -> Result<(), Box<dyn Error>> {
    stream.readable().await?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    println!("{line}");

    Ok(())

    // let mut buf = Cursor::new(&buf[..]);
    //
    // match get_line(&mut buf) {
    //     // Convert the line to a String
    //     Ok(line) => {let string = String::from_utf8(line)?;
    //
    //         println!("{string}");
    //         Ok(())
    //     }
    // }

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

/// Find a line
fn get_line<'a>(src: &mut Cursor<&'a [u8]>) -> Result<&'a [u8], Box<dyn Error>> {
    // Scan the bytes directly
    let start = src.position() as usize;
    // Scan to the second to last byte
    let end = src.get_ref().len() - 1;

    for i in start..end {
        if src.get_ref()[i] == b'\r' && src.get_ref()[i + 1] == b'\n' {
            // We found a line, update the position to be *after* the \n
            src.set_position((i + 2) as u64);

            // Return the line
            return Ok(&src.get_ref()[start..i]);
        }
    }

    Err(Box::new(std::fmt::Error))
}
