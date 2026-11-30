use chrono::Utc;
use maud::{DOCTYPE, Markup, html}; // or chrono::Local

use super::model::agents::Agent;

pub fn hello_world(agents: &[Agent]) -> Markup {
    html! {
        (DOCTYPE)
            html {
                head {
                    title {"Test site."}
                    script src="https://cdn.jsdelivr.net/npm/htmx.org@2.0.10/dist/htmx.min.js" integrity="sha384-H5SrcfygHmAuTDZphMHqBJLc3FhssKjG7w/CeCpFReSfwBWDTKpkzPP8c+cLsK+V" crossorigin="anonymous"{}
                    link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@picocss/pico@2/css/pico.min.css";
                }
                body {
                    main class="container" {
                        form hx-post="/agents/send" hx-target="#send-result" hx-swap="innerHTML" {
                            select name="agent_id" {
                                @for agent in agents {
                                    option value=(agent.id().0) {
                                        (agent.name) " (" (agent.ip) ":" (agent.port) ")"
                                    }
                                }
                            }
                            input name="message" type="text" placeholder="Message to agent";
                            button type="submit" { "Send" }
                        }
                        #send-result {}
                        input #new_name name="new_name" type="text" placeholder="Name of new agent";
                        input #new_ip_port name="new_ip_port" type="text" placeholder="IP:port of new agent";
                        button hx-post="agents/add" hx-include="#new_name, #new_ip_port" hx-target="#notify" hx-swap="innerHTML" {
                            "Add"
                        }
                        #notify {}
                    }
                }
            }
    }
}

pub fn send_result(result: anyhow::Result<String>) -> Markup {
    html! {
        @match result {
            Ok(msg) => p { (msg) },
            Err(err) => p style="color: var(--pico-del-color)" { "Error: " (err) },
        }
    }
}
