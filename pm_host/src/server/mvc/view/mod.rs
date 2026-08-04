use chrono::Utc;
use maud::{DOCTYPE, Markup, html}; // or chrono::Local

pub fn hello_world() -> Markup {
    let name = "Lyra";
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
                        button hx-post="/clicked" hx-target="#parent-div" hx-swap="outerHTML" {
                            "Click Me"
                        }
                        #parent-div { "I am parent div" }
                        p { "Hi, " (name) "!" }
                        form hx-post="/store" {
                            input id="title" name="title" type="text" hx-post="/validate" hx-trigger="change";
                            button type="submit" {
                                "Submit"
                            }
                        }
                    }
                }
            }
    }
}

pub fn clicked() -> Markup {
    let now = Utc::now();
    html! {
        #parent-div {
            "This text was updated at " (now.format("%Y-%m-%d %H:%M:%S"))
        }
    }
}
