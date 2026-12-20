//! Encoding and framing.
//!
//! [`encode`]/[`decode`] turn a [`Message`] into bytes and back, independent of transport
//! (e.g. for a WebSocket frame). On a byte stream (TCP) each message is sent as a frame:
//!
//! ```text
//! [u32 big-endian body length][postcard body]
//! ```

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::PROTOCOL_VERSION;
use crate::message::{Hello, Message};

/// Largest frame body accepted; protects against garbage or hostile length prefixes.
pub const MAX_FRAME_LEN: u32 = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("frame of {0} bytes exceeds the {MAX_FRAME_LEN} byte limit")]
    FrameTooLarge(usize),
    #[error("protocol version mismatch: ours {ours}, peer {peer}")]
    VersionMismatch { ours: u16, peer: u16 },
    #[error("unexpected message: {0}")]
    UnexpectedMessage(String),
}

pub fn encode(msg: &Message) -> Result<Vec<u8>, CodecError> {
    Ok(postcard::to_stdvec(msg)?)
}

pub fn decode(bytes: &[u8]) -> Result<Message, CodecError> {
    Ok(postcard::from_bytes(bytes)?)
}

pub async fn write_message<W>(w: &mut W, msg: &Message) -> Result<(), CodecError>
where
    W: AsyncWrite + Unpin,
{
    let body = encode(msg)?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|&n| n <= MAX_FRAME_LEN)
        .ok_or(CodecError::FrameTooLarge(body.len()))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(&body).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame. Returns `Ok(None)` if the peer closed the connection cleanly
/// between frames.
pub async fn read_message<R>(r: &mut R) -> Result<Option<Message>, CodecError>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    // Only an end before the first byte is a clean close.
    if r.read(&mut len_buf[..1]).await? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut len_buf[1..]).await?;
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_FRAME_LEN {
        return Err(CodecError::FrameTooLarge(len as usize));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body).await?;
    decode(&body).map(Some)
}

/// Exchanges [`Hello`] with the peer and checks protocol versions match.
/// Both sides call this right after connecting.
pub async fn handshake<S>(stream: &mut S) -> Result<(), CodecError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let hello = Message::Hello(Hello {
        version: PROTOCOL_VERSION,
    });
    write_message(stream, &hello).await?;
    match read_message(stream).await? {
        Some(Message::Hello(Hello { version })) if version == PROTOCOL_VERSION => Ok(()),
        Some(Message::Hello(Hello { version })) => Err(CodecError::VersionMismatch {
            ours: PROTOCOL_VERSION,
            peer: version,
        }),
        Some(other) => Err(CodecError::UnexpectedMessage(format!(
            "expected Hello, got {other:?}"
        ))),
        None => Err(CodecError::UnexpectedMessage(
            "connection closed during handshake".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Command, ErrorKind, ErrorReply, Reply, Request, Response};

    fn samples() -> Vec<Message> {
        vec![
            Message::Hello(Hello { version: 7 }),
            Message::Request(Request {
                id: 1,
                command: Command::Ping,
            }),
            Message::Request(Request {
                id: 2,
                command: Command::Echo {
                    text: "hello".into(),
                },
            }),
            Message::Response(Response {
                id: 2,
                result: Ok(Reply::Echo {
                    text: "hello".into(),
                }),
            }),
            Message::Response(Response {
                id: 3,
                result: Err(ErrorReply::new(ErrorKind::Unsupported, "nope")),
            }),
        ]
    }

    #[test]
    fn encode_decode_roundtrip() {
        for msg in samples() {
            assert_eq!(decode(&encode(&msg).unwrap()).unwrap(), msg);
        }
    }

    #[tokio::test]
    async fn stream_roundtrip_then_eof() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        for msg in samples() {
            write_message(&mut a, &msg).await.unwrap();
        }
        drop(a);
        for msg in samples() {
            assert_eq!(read_message(&mut b).await.unwrap(), Some(msg));
        }
        assert_eq!(read_message(&mut b).await.unwrap(), None);
    }

    #[tokio::test]
    async fn close_inside_a_frame_is_an_error() {
        let mut frame = Vec::new();
        write_message(&mut frame, &samples()[1]).await.unwrap();
        for len in 1..frame.len() {
            assert!(
                matches!(
                    read_message(&mut &frame[..len]).await,
                    Err(CodecError::Io(_))
                ),
                "{len}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_oversized_frame() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&(MAX_FRAME_LEN + 1).to_be_bytes())
            .await
            .unwrap();
        assert!(matches!(
            read_message(&mut b).await,
            Err(CodecError::FrameTooLarge(_))
        ));
    }

    #[tokio::test]
    async fn handshake_succeeds() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        let (ra, rb) = tokio::join!(handshake(&mut a), handshake(&mut b));
        ra.unwrap();
        rb.unwrap();
    }

    #[tokio::test]
    async fn handshake_detects_version_mismatch() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        let peer = async {
            let old = Message::Hello(Hello {
                version: PROTOCOL_VERSION + 1,
            });
            write_message(&mut b, &old).await.unwrap();
            read_message(&mut b).await.unwrap();
        };
        let (res, ()) = tokio::join!(handshake(&mut a), peer);
        assert!(matches!(res, Err(CodecError::VersionMismatch { .. })));
    }
}
