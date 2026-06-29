use bytes::Bytes;
use http_body_util::Full;
use hyper::{Method, Request, Response, StatusCode, body};
use std::sync::Arc;
use tokio::sync::RwLock;

use super::State;
use super::mvc::controller;

pub async fn route(
    req: Request<body::Incoming>,
    state: Arc<RwLock<State>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/") => Ok(controller::index(state).await),
        (&Method::POST, "/clicked") => Ok(controller::index_clicked(state).await),
        _ => {
            let mut not_found = Response::new(Full::<Bytes>::new(Bytes::new()));
            *not_found.status_mut() = StatusCode::NOT_FOUND;
            Ok(not_found)
        }
    }
}
