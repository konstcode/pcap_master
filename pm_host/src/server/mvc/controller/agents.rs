use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body};
use std::sync::Arc;

use super::super::model::agents::*;
use super::view;
use crate::server::State;

#[allow(dead_code)] // not routed yet
pub async fn index(state: Arc<State>) -> Response<Full<Bytes>> {
    Response::new(Full::new(view::hello_world(&state.agents().await).0.into()))
}

/// POST /agents/send — form fields: `agent_id`, `message`
pub async fn send(req: Request<body::Incoming>, state: Arc<State>) -> Response<Full<Bytes>> {
    let result = try_send(req, &state).await;
    Response::new(Full::new(view::send_result(result).0.into()))
}

async fn try_send(req: Request<body::Incoming>, state: &State) -> anyhow::Result<String> {
    let body = req.into_body().collect().await?.to_bytes();

    let mut agent_id = None;
    let mut message = None;
    for (key, value) in form_urlencoded::parse(&body) {
        match &*key {
            "agent_id" => agent_id = Some(AgentId(value.parse()?)),
            "message" => message = Some(value.into_owned()),
            _ => {}
        }
    }
    let agent_id = agent_id.ok_or_else(|| anyhow::anyhow!("missing agent_id"))?;
    let message = message.ok_or_else(|| anyhow::anyhow!("missing message"))?;

    let agent = state
        .get_agent(agent_id)
        .await
        .ok_or_else(|| anyhow::anyhow!("unknown agent {}", agent_id.0))?;

    let reply = agent
        .request(protocol::Command::Echo { text: message })
        .await?;
    Ok(format!(
        "{} ({}:{}) replied: {:?}",
        agent.name, agent.ip, agent.port, reply
    ))
}

/// POST /agents/add — form fields: `new_name`, `new_ip_port`
pub async fn add(req: Request<body::Incoming>, state: Arc<State>) -> Response<Full<Bytes>> {
    let result = try_add(req, &state).await;
    Response::new(Full::new(view::send_result(result).0.into()))
}

async fn try_add(req: Request<body::Incoming>, state: &State) -> anyhow::Result<String> {
    let body = req.into_body().collect().await?.to_bytes();

    let mut name = None;
    let mut ip_port = None;
    for (key, value) in form_urlencoded::parse(&body) {
        match &*key {
            "new_name" => name = Some(value.into_owned()),
            "new_ip_port" => ip_port = Some(value.into_owned()),
            _ => {}
        }
    }
    let (Some(name), Some(ip_port)) = (name, ip_port) else {
        anyhow::bail!("No name or ip:port entered.");
    };

    let agent = Agent::new(&state.db, AgentNew::from_addr(&name, &ip_port)?).await?;
    let msg = format!("Added {} ({}:{})", agent.name, agent.ip, agent.port);
    state.add_agent(agent).await;
    Ok(msg)
}
