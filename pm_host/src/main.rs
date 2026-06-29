use host::server::{Server, State};
use std::error::Error;
use std::sync::Arc;
use tokio::sync::RwLock;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let state = Arc::new(RwLock::new(State::new().await?)); // init DB pool, etc.
    Server::new(state).await?;
    Ok(())
}

//async fn process(mut stream: TcpStream) -> Result<(), Box<dyn Error>> {
//    stream.readable().await?;
//
//    let mut reader = BufReader::new(&mut stream);
//    let mut request_line = String::new();
//
//    reader.read_line(&mut request_line).await?;
//
//    println!("{request_line}");
//
//    let (status_line, filename) = match request_line[..].trim() {
//        "GET / HTTP/1.1" => ("HTTP/1.1 200 OK", "hello.html"),
//        "GET /sleep HTTP/1.1" => ("HTTP/1.1 200 OK", "hello.html"),
//        _ => ("HTTP/1.1 404 NOT FOUND", "404.html"),
//    };
//
//    let contents = fs::read_to_string(filename).await?;
//
//    let length = contents.len();
//
//    let response = format!("{status_line}\r\nContent-Length: {length}\r\n\r\n{contents}");
//
//    stream.write_all(response.as_bytes()).await?;
//
//    let socket = TcpStream::connect("127.0.0.1:6378").await?;
//    let (_, mut wr) = io::split(socket);
//
//    // Write data in the background
//    tokio::spawn(async move {
//        wr.write_all(b"hello\r\n").await?;
//        wr.write_all(b"world\r\n").await?;
//
//        // Sometimes, the rust type inferencer needs
//        // a little help
//        Ok::<_, io::Error>(())
//    });
//
//    Ok(())
//
//    // let mut buf = Cursor::new(&buf[..]);
//    //
//    // match get_line(&mut buf) {
//    //     // Convert the line to a String
//    //     Ok(line) => {let string = String::from_utf8(line)?;
//    //
//    //         println!("{string}");
//    //         Ok(())
//    //     }
//    // }
//
//    // let (status_line, filename) = match &request_line[..] {
//    //     "GET / HTTP/1.1" => ("HTTP/1.1 200 OK", "hello.html"),
//    //     "GET /sleep HTTP/1.1" => ("HTTP/1.1 200 OK", "hello.html"),
//    //     _ => ("HTTP/1.1 404 NOT FOUND", "404.html"),
//    // };
//    //
//    // let contents = fs::read_to_string(filename).unwrap();
//    //
//    // let length = contents.len();
//    //
//    // let response = format!("{status_line}\r\nContent-Length: {length}\r\n\r\n{contents}");
//    //
//    // stream.write_all(response.as_bytes()).unwrap();
//}
//
///// Find a line
//fn get_line<'a>(src: &mut Cursor<&'a [u8]>) -> Result<&'a [u8], Box<dyn Error>> {
//    // Scan the bytes directly
//    let start = src.position() as usize;
//    // Scan to the second to last byte
//    let end = src.get_ref().len() - 1;
//
//    for i in start..end {
//        if src.get_ref()[i] == b'\r' && src.get_ref()[i + 1] == b'\n' {
//            // We found a line, update the position to be *after* the \n
//            src.set_position((i + 2) as u64);
//
//            // Return the line
//            return Ok(&src.get_ref()[start..i]);
//        }
//    }
//
//    Err(Box::new(std::fmt::Error))
//}
