use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use std::sync::Arc;
use tokio::sync::RwLock;

use super::super::State;
use super::view;

pub async fn index(state: Arc<RwLock<State>>) -> Response<Full<Bytes>> {
    Response::new(Full::new(view::hello_world().0.into()))
}

pub async fn index_clicked(state: Arc<RwLock<State>>) -> Response<Full<Bytes>> {
    Response::new(Full::new(view::clicked().0.into()))
}
