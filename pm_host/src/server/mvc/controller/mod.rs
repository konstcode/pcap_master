use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use std::sync::Arc;

use super::super::State;
use super::view;

pub mod agents;
pub mod index_configs;

pub async fn index(state: Arc<State>) -> Response<Full<Bytes>> {
    Response::new(Full::new(view::hello_world(&state.agents().await).0.into()))
}
