# Wazuh Investigation MCP

A read-only MCP server over a Wazuh deployment, giving an RCA agent the audit
trail an incident needs: which alerts fired in a window, which command produced
one, and what a host is running right now.

Forked from [gbrigandi/mcp-server-wazuh](https://github.com/gbrigandi/mcp-server-wazuh)
and reduced to the four tools an investigation uses. See
[Relationship to upstream](#relationship-to-upstream).

## Tools

Four, and no others. Every one is read-only; nothing here can change Wazuh,
acknowledge an alert, or run anything on an agent.

### `get_wazuh_alert_summary`

Alerts in a time window. Each carries timestamp, agent, rule level and
description, plus the executed command, working directory and user when the
alert holds them — the sudo decoder splits those into `data.command`,
`data.pwd` and `data.srcuser`.

- **Requires** `time_from`, `time_to` (ISO 8601 with an offset)
- **Optional** `agent_name`, `search_term`, `limit`

The reply says how many alerts the window held before filtering, how many
matched, and how many were returned. An empty result therefore reads as "the
window was searched and held nothing", which is a different fact from "the
search failed".

> Command executions are filed at rule level 3. A level filter chosen to skip
> routine noise removes exactly the evidence an actor question is asking for,
> which is why this tool does not offer one.

### `get_wazuh_agents`

Which hosts Wazuh has an agent on: id, name, IP, connection status, OS and last
activity.

- **Optional** `status`, `name`, `ip`, `group`, `os_platform`, `version`, `limit`

Omitting `status` returns every agent, disconnected ones included. That is the
point: it is how an investigation tells "nothing happened on that host" from
"that host stopped reporting".

### `get_wazuh_agent_processes`

Processes on an agent host: PID, name, state, PPID, user and command.

- **Requires** `agent_id`
- **Optional** `search` (matches name or command), `limit`

### `get_wazuh_agent_ports`

Network ports on an agent host with local and remote address, protocol, state,
owning process and PID.

- **Requires** `agent_id`, `protocol`, `state`
- **Optional** `limit`

> The last two report the host **as it is now** and take no time parameter.
> They can describe an incident that is still happening; they cannot testify
> about one that has ended.

## Configuration

Environment variables. A `.env` file in the project root works for local
development.

| Variable | Description | Default | Required |
| --- | --- | --- | --- |
| `WAZUH_API_HOST` | Wazuh Manager API host | `localhost` | Yes |
| `WAZUH_API_PORT` | Wazuh Manager API port | `55000` | Yes |
| `WAZUH_API_USERNAME` | Manager API user | `wazuh` | Yes |
| `WAZUH_API_PASSWORD` | Manager API password | `wazuh` | Yes |
| `WAZUH_INDEXER_HOST` | Wazuh Indexer host | `localhost` | Yes |
| `WAZUH_INDEXER_PORT` | Wazuh Indexer port | `9200` | Yes |
| `WAZUH_INDEXER_USERNAME` | Indexer user | `admin` | Yes |
| `WAZUH_INDEXER_PASSWORD` | Indexer password | `admin` | Yes |
| `WAZUH_MCP_AUTH_TOKEN` | Bearer token clients must present | — | Yes, for `http` |
| `WAZUH_VERIFY_SSL` | Verify TLS certificates | `false` | No |
| `WAZUH_TEST_PROTOCOL` | `http` or `https` for Wazuh connections | `https` | No |
| `RUST_LOG` | Log level | `info` | No |

Use accounts that can only read. Two are needed because the tools read from two
places: alerts come from the Indexer, agents and their processes and ports from
the Manager API.

`WAZUH_MCP_AUTH_TOKEN` **fails closed.** With `--transport http` and no token
set, the server refuses to start rather than listening without authentication.

For production set `WAZUH_VERIFY_SSL=true`. The default disables certificate
checks, which is insecure.

## Running

### Streamable HTTP

How the RCA orchestrator uses it.

```bash
export WAZUH_MCP_AUTH_TOKEN=<long random value>
./mcp-server-wazuh --transport http --host 0.0.0.0 --port 8080
```

Clients POST to `/mcp` with `Authorization: Bearer <token>`.

Bind to an address the network already limits. The token is the only thing
between a caller and the alert history.

### stdio

For a local MCP client.

```bash
./mcp-server-wazuh
./mcp-server-wazuh --transport stdio
```

### CLI arguments

| Argument | Description | Default |
| --- | --- | --- |
| `--transport` | `stdio` or `http` | `stdio` |
| `--host` | Bind address, `http` only | `127.0.0.1` |
| `--port` | Bind port, `http` only | `8080` |

## Building

Requires Rust 1.70+ and OpenSSL development headers.

```bash
cargo build --release --features http
cargo test
```

> **glibc.** A binary built on a newer distribution will not start on Ubuntu
> 22.04. Build against glibc 2.31 or older — a `bullseye` image works — for a
> binary that runs on 2.35.

## Relationship to upstream

Upstream ships fourteen tools. Ten of them answer questions about **Wazuh
itself** — cluster health, remoted and weekly collector statistics, the
manager's own logs, rule definitions, vulnerability inventories. In an
investigation those answer "is the monitoring system healthy", not "what
happened to the host", and every tool's schema is re-sent on every turn of an
agent loop, so each one is paid for continuously whether or not it is used.
Trimming the router to four cut the per-turn schema cost by roughly half.

The implementations of the removed tools are still in `src/tools/`, marked
`#[allow(dead_code)]`. They are not in the router, so they cost nothing and are
unreachable; keeping them means restoring one is a router edit rather than a
trip back to upstream.

Two of the removed tools could not have worked here anyway: the vulnerability
tools need indices outside what a read-only account can see, and the cluster
tools need a cluster, which this single-node install does not have.

Other changes from upstream: bearer authentication on the HTTP transport, and a
rewritten `get_wazuh_alert_summary` that reports the alert's command, working
directory and user, and states what the window held before filtering.

## License

MIT, as upstream.
