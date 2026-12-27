use bytes::Bytes;
use http_body_util::Full;
use hyper::{Method, Request, Response, StatusCode, body};
use std::sync::Arc;

use super::State;
use super::mvc::controller;

pub async fn route(
    req: Request<body::Incoming>,
    state: Arc<State>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/") => Ok(controller::index(state).await),
        (&Method::POST, "/agents/send") => Ok(controller::agents::send(req, state).await),
        (&Method::POST, "/agents/add") => Ok(controller::agents::add(req, state).await),
        (&Method::POST, "/agents/assign-config") => {
            Ok(controller::agents::assign_config(req, state).await)
        }
        (&Method::GET, "/index-configs") => Ok(controller::index_configs::list(state).await),
        (&Method::POST, "/index-configs") => Ok(controller::index_configs::add(req, state).await),
        _ => {
            let mut not_found = Response::new(Full::<Bytes>::new(Bytes::new()));
            *not_found.status_mut() = StatusCode::NOT_FOUND;
            Ok(not_found)
        }
    }
}
