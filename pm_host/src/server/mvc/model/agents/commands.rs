use super::replies::Reply;

pub enum Command {
    Enable(),
}

impl Command {
    pub async fn send(&self, ip: String, port: i64) -> Reply {}
}
