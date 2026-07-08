use std::net::IpAddr;

pub struct Agent {
    id: usize,
    ip: IpAddr,
    port: usize,
    status: Status,
}

enum Status {
    Active,
    Disabled,
    New,
}

impl Agent {
    // Create new and write to db
    pub async fn new() {}

    // send command
    pub async fn send_command(&self, command: Command) {}

    pub async fn enable() {}
}

pub enum Command {
    Ping,
}

pub enum Reply {
    Pong,
}
