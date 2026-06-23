use bytes::Bytes;
use http_body_util::{Empty, Full};
use hyper::{Method, Request, Response, StatusCode, body};
use std::sync::Arc;
use tokio::sync::RwLock;

use super::State;

pub async fn route(
    req: Request<body::Incoming>,
    state: Arc<RwLock<State>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/") => Ok(Response::new(Full::new("Hello world!".into()))),
        _ => {
            let mut not_found = Response::new(Full::<Bytes>::new(Bytes::new()));
            *not_found.status_mut() = StatusCode::NOT_FOUND;
            Ok(not_found)
        }
    }
}
