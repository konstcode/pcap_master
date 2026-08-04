use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use std::sync::Arc;

use super::super::model::agents::*;
use super::view;
use crate::server::State;

pub async fn index(state: Arc<State>) -> Response<Full<Bytes>> {
    Response::new(Full::new(view::hello_world().0.into()))
}
