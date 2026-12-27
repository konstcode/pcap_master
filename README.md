# pcap_master

Web application for debugging/exporting application-layer protocol data of UDP/TCP,
across remote and local hosts.

A central **host** runs a web UI that manages a fleet of **agents**. Through the UI you
start/stop recording, trigger indexing, and pull data back from agents — either the index
or the actual pcap. Agents do the capture and indexing on the monitored machines; the host
also manages **application-layer protocol definitions** (message types and their fields)
so the system can extract exactly the data of interest. The host talks to **both the
browser and the agents over a single port**.

The goal is a **universal, domain-agnostic** tool — not tied to any company or protocol.

> A visual version of this architecture is in [`architecture.html`](./architecture.html).

## Architecture

### Crate / module structure (target)

```
pcap_master/                 Cargo workspace
├── pm_host    (bin)         thin entrypoint → host
├── pm_agent   (bin)         thin entrypoint → agent
│
├── host       (lib)         host-side application
│   ├── server                 single-port hyper server; routes browser HTTP + agent WS
│   ├── web                    maud + htmx UI (dashboard, agent views, protocol editor)
│   ├── agents                 agent registry & session manager (commands ⇄ results)
│   ├── protocols              protocol-definition management (CRUD, validation)
│   └── store                  persistence (definitions, agent metadata, cached results)
│
├── agent      (lib)         agent-side runtime
│   ├── client                 outbound connection to the host (speaks `protocol`)
│   ├── capture                packet capture engine (start/stop recording)
│   ├── indexer                drives indexing of captures via `parsers`
│   └── store                  on-disk pcaps + indexes; serves data on request
│
├── protocol   (lib)         host ⇆ agent wire protocol  (shared)
│   ├── message                commands + responses
│   └── codec                  serialization + framing
│
├── parsers    (lib)         application-layer parsing  (shared)
│   ├── pcap, net              pcap file → UDP payloads
│   └── parse                  apply a definition to bytes → structured records
│
├── index      (lib)         build / query index files, fetch indexed messages  (shared)
│
└── model      (lib)         shared core types  (shared)
    ├── definition             protocol definitions (message types, fields)
    └── index                  index templates, entries and queries
```

### Web layering (MVC)

The `host` library is organized along familiar **MVC** lines, which the module split above
already supports:

- **Models** — `host::agents` and `host::protocols` (backed by `host::store`): the
  fleet/session state and the protocol definitions the rest of the system acts on.
- **Controller + router** — `host::server`: routes incoming requests (browser HTTP + agent
  WS on the single port) and drives the controllers that combine model data and hand it to
  the views. A dedicated controller module can split out of `server` as it grows.
- **View** — `host::web`: renders the UI with maud + htmx from the data the controller
  passes in.

This is a host-side organizing principle, not a new crate: the agent side stays
event/IO-driven rather than MVC.

### Dependencies

`host` and `agent` are symmetric: each depends on the same shared crates, which in turn
share their core types through `model`. The graph is acyclic.

```
pm_host  ──►  host  ──┬──►  protocol ─────────────►  model
                      └──►  index ──►  parsers ──►  model

pm_agent ──►  agent ──┬──►  protocol ─────────────►  model
                      └──►  index ──►  parsers ──►  model
```

### Runtime connections (single port)

The host listens on one port for everything. The browser uses ordinary HTTP + htmx;
agents **dial out** to the host and hold a WebSocket on a dedicated path.

```
Browser ──HTTP + htmx──►  pm_host  ◄──WebSocket (agent dials out)──  pm_agent
                          (single port, e.g. :5677)
```

Typical flow:
1. Operator edits protocol definitions in the web UI → stored by `host::store`.
2. Operator commands an agent (start recording, set index config) → `host::agents` sends a
   command over `protocol` → `agent::client`.
3. `agent::capture` records; `agent::indexer` uses `parsers` + the definition to index.
4. Operator requests an index or pcap → host asks the agent → `agent::store` returns the
   data → host streams it to the browser.

## Design variations

Most variations list the recommended choice first, with alternatives noting their
trade-offs; a few are left as open forks with no default.

**1. Single-port transport.**
*Recommended:* one hyper server — browser over HTTP+htmx, agents over a WebSocket upgrade
on a dedicated path (e.g. `/agent/ws`). Plays well with TLS and proxies, reuses HTTP
tooling.
*Alternative:* sniff the first bytes on each accepted TCP connection and branch to a raw
binary agent protocol vs. HTTP. More compact on the wire and fully custom, but more
complex and loses standard HTTP/proxy/TLS handling.

**2. Connection direction.**
*Recommended:* agents dial out to the host. The host has a stable address; agents are
often behind NAT/firewalls, and outbound connections traverse them cleanly.
*Alternative:* the host dials agents. Simpler when agents are directly reachable and
static, but requires each agent to listen and breaks behind NAT.

**3. Agent as a library.**
*Recommended:* an `agent` lib with a thin `pm_agent` binary, mirroring `host`/`pm_host`.
Keeps the runtime testable and reusable (e.g. embedding it in a future CLI).
*Alternative:* keep the logic inline in `pm_agent` until it grows — fewer crates early on,
but harder to test and reuse later.

**4. Where protocol-definition types live.**
*Recommended:* a small shared `model` crate holding the definition types, depended on by
both `parsers` and `protocol`. Clean dependency cut and type-safety across the wire.
*Alternatives:* (a) put the types in `parsers` and have `protocol → parsers` — drags the
whole parsing engine into the wire crate; (b) carry definitions as opaque bytes/JSON in
`protocol` — fully decoupled but loses type-safety at the boundary. For very early stages
`model` can start folded into `parsers` and be extracted once `protocol` needs it.

**5. Serving agent data to the browser.** *(open fork — no default)*
Two modes, not mutually exclusive; a deployment can offer both:
- *Process-store-then-serve:* the host decodes frames via `parsers`, caches results in
  `host::store`, then serves them. Enables replay, querying, and fan-out to multiple
  operators — at the cost of host CPU and double storage.
- *Live pass-through relay:* the host forwards agent frames straight to a browser WebSocket
  (on the same single port) without parsing or storing them — `host::agents` becomes a
  conduit and `protocol::codec` tags such frames as opaque/pass-through. Low latency and a
  light host, good for live tailing — but the host still relays every byte over the network,
  and you forgo caching for replay/fan-out.

Note a genuinely *direct* browser ⇆ agent link is **not** on the table here: it would
require agents to be publicly reachable (their own address, open port, TLS), discarding the
single-port, NAT-friendly design of variations 1–2. The host always stays on the path; the
choice is only whether it *processes and stores* the stream or merely *relays* it.

## Status

Early / experimental. The module layout above is the **target**, not the current state.
What exists today:

- `pm_host` and `pm_agent` are libraries with thin `host` and `agent` binaries (the target
  has the names the other way round). Capture in the agent is a stub: a recording makes
  an empty pcap. The pcap writer it will use is done: capture ids are never reused, and a
  file that would grow past the size limit is closed and a new one started (like
  tcpdump's `-C`).
- `protocol` has the host ⇆ agent messages and codec: `Status`, `Configure`, `QueryIndex`,
  `FetchMessages`, `StartRecording`, `StopRecording` and `ConfigureCapture`.
- `ConfigureCapture` sets how long the agent keeps captures and the file size limit. The
  agent saves them in `<data dir>/config/capture.toml`, reports them in `Status`, and
  deletes finished captures older than the limit (with their indexes) every minute.
- `model` has the protocol definition types, loaded from TOML.
- `parsers` reads classic pcap files and applies a definition to UDP payloads.
- `index` indexes a pcap by the fields an index template selects, answers queries, and
  fetches indexed messages. The agent's index task uses it.
- The agent saves its protocol definition and index template in
  `<data dir>/config/index.toml` and loads them at startup. The `Status` command reports a
  fingerprint of them, and `Configure` replaces them.
- The host stores index configurations (definition + template in one TOML file) and which
  one each agent uses. Its `bridge` module sends an agent its configuration when the
  fingerprint differs, then queries the index and fetches and decodes messages into
  view-ready data. No pages show this yet. Until they do, configurations go in with curl:

  ```sh
  curl --data-binary @config.toml 'localhost:3000/index-configs?name=trades'
  curl localhost:3000/index-configs
  curl -d agent_id=1 -d config_id=1 localhost:3000/agents/assign-config
  ```

`testdata/demo_feed` has a made-up protocol with a definition (`demo_md.toml`) and captures
for tests.
