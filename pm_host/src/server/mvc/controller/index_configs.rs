//! Index configurations, until the protocol management pages exist:
//!
//! ```text
//! curl --data-binary @config.toml 'localhost:3000/index-configs?name=trades'
//! curl localhost:3000/index-configs
//! curl -d agent_id=1 -d config_id=1 localhost:3000/agents/assign-config
//! ```

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body};
use std::sync::Arc;

use super::super::model::index_configs;
use crate::server::State;

/// GET /index-configs — one line per configuration: id, name, when it was added.
pub async fn list(state: Arc<State>) -> Response<Full<Bytes>> {
    match index_configs::list(&state.db).await {
        Ok(all) => {
            let lines: String = all
                .iter()
                .map(|c| format!("{}\t{}\t{}\n", c.id.0, c.name, c.created))
                .collect();
            text(StatusCode::OK, lines)
        }
        Err(e) => text(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

/// POST /index-configs?name=NAME — body: the configuration as TOML.
pub async fn add(req: Request<body::Incoming>, state: Arc<State>) -> Response<Full<Bytes>> {
    match try_add(req, &state).await {
        Ok(msg) => text(StatusCode::CREATED, msg),
        Err(e) => text(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

async fn try_add(req: Request<body::Incoming>, state: &State) -> anyhow::Result<String> {
    let name = form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
        .find(|(key, _)| key == "name")
        .map(|(_, value)| value.into_owned())
        .ok_or_else(|| anyhow::anyhow!("missing ?name="))?;
    let body = req.into_body().collect().await?.to_bytes();
    let toml = std::str::from_utf8(&body)?;
    let stored = index_configs::add(&state.db, &name, toml).await?;
    let def = &stored.config.definition;
    Ok(format!(
        "added configuration {} ({:?}) for {} v{}\n",
        stored.id.0, stored.name, def.name, def.version
    ))
}

pub(super) fn text(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
}
