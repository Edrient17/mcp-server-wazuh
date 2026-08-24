# Wazuh Investigation MCP

A read-only MCP server over a Wazuh deployment, giving an RCA agent the audit trail an incident needs: which alerts fired in a window, which command produced one, and what a host is running right now.

Forked from [gbrigandi/mcp-server-wazuh](https://github.com/gbrigandi/mcp-server-wazuh) and reduced to the four tools an investigation uses. See [§6](#6-relationship-to-upstream).

---

## 1. Tools

Four, and no others. Every one is read-only; nothing here can change Wazuh, acknowledge an alert, or run anything on an agent.

| Tool | Answers | Required | Optional |
| --- | --- | --- | --- |
| `get_wazuh_alert_summary` | What fired in a window, and what ran | `time_from`, `time_to` | `agent_name`, `search_term`, `limit` |
| `get_wazuh_agents` | Which hosts have an agent, and are they reporting | — | `status`, `name`, `ip`, `group`, `os_platform`, `version`, `limit` |
| `get_wazuh_agent_processes` | What is running on a host **now** | `agent_id` | `search`, `limit` |
| `get_wazuh_agent_ports` | What is listening on a host **now** | `agent_id`, `protocol`, `state` | `limit` |

Times are ISO 8601 with an offset.

### 1.1 What each one is for

**`get_wazuh_alert_summary`** — each alert carries timestamp, agent, rule level and description, plus the executed command, working directory and user when the alert holds them. The sudo decoder splits those into `data.command`, `data.pwd` and `data.srcuser`.

The reply states how many alerts the window held **before** filtering, how many matched, and how many were returned. An empty result therefore reads as "the window was searched and held nothing" — a different fact from "the search failed".

> Command executions are filed at rule level 3. A level filter chosen to skip routine noise removes exactly the evidence an actor question is asking for, which is why this tool does not offer one.

**`get_wazuh_agents`** — omitting `status` returns every agent, disconnected ones included. That is the point: it is how an investigation tells "nothing happened on that host" from "that host stopped reporting".

**`get_wazuh_agent_processes` / `get_wazuh_agent_ports`** — PID, name, state, PPID, user and command; local and remote address, protocol, state, owning process and PID.

### 1.2 Current-state tools declare themselves

The last two report the host **as it is now** and take no time parameter. They can describe an incident that is still happening; they cannot testify about one that has ended.

That fact is stamped into each route's `_meta`, so a client can act on it without keeping its own list of tool names:

```json
{ "name": "get_wazuh_agent_processes",
  "_meta": { "temporal_scope": "current_only" } }
```

The `#[tool]` macro takes a name, a description, a schema and annotations, and none of those has anywhere to put this — so the router's routes are stamped after the macro has built them.

## 2. Configuration

Environment variables. A `.env` file in the project root works for local development.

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

- **Two accounts are needed** because the tools read from two places: alerts from the Indexer, agents and their processes and ports from the Manager API. Use accounts that can only read.
- **`WAZUH_MCP_AUTH_TOKEN` fails closed.** With `--transport http` and no token set, the server refuses to start rather than listening without authentication.
- **Set `WAZUH_VERIFY_SSL=true` in production.** The default disables certificate checks, which is insecure.

## 3. Running

### 3.1 Streamable HTTP

How the RCA orchestrator uses it.

```bash
export WAZUH_MCP_AUTH_TOKEN=<long random value>
./mcp-server-wazuh --transport http --host 0.0.0.0 --port 8080
```

Clients POST to `/mcp` with `Authorization: Bearer <token>`.

Bind to an address the network already limits. **The token is the only thing between a caller and the alert history.**

### 3.2 stdio

For a local MCP client.

```bash
./mcp-server-wazuh                      # default
./mcp-server-wazuh --transport stdio
```

### 3.3 CLI arguments

| Argument | Description | Default |
| --- | --- | --- |
| `--transport` | `stdio` or `http` | `stdio` |
| `--host` | Bind address, `http` only | `127.0.0.1` |
| `--port` | Bind port, `http` only | `8080` |

## 4. Building

Requires Rust 1.70+ and OpenSSL development headers.

```bash
cargo build --release --features http
cargo test
```

> **glibc.** A binary built on a newer distribution will not start on Ubuntu 22.04. Build against glibc 2.31 or older — a `bullseye` image works — for a binary that runs on 2.35.

## 5. License

MIT, as upstream.

---

## 6. Relationship to upstream

<details>
<summary><b>Why fourteen tools became four</b></summary>

Upstream ships fourteen tools. Ten of them answer questions about **Wazuh itself** — cluster health, remoted and weekly collector statistics, the manager's own logs, rule definitions, vulnerability inventories.

In an investigation those answer "is the monitoring system healthy", not "what happened to the host". And every tool's schema is re-sent on every turn of an agent loop, so each one is paid for continuously whether or not it is used. Trimming the router to four cut the per-turn schema cost by roughly half.

Two of the removed tools could not have worked here anyway:

| Tool group | Why it could not run |
| --- | --- |
| Vulnerability tools | Need indices outside what a read-only account can see |
| Cluster tools | Need a cluster; this is a single-node install |

The implementations are still in `src/tools/`, marked `#[allow(dead_code)]`. They are not in the router, so they cost nothing and are unreachable. Keeping them means restoring one is a router edit rather than a trip back to upstream.

</details>

Other changes from upstream:

| Change | Reason |
| --- | --- |
| Bearer authentication on the HTTP transport | Upstream has none; the token is the only access control |
| Rewritten `get_wazuh_alert_summary` | Reports the alert's command, working directory and user, and states what the window held before filtering |
| `_meta.temporal_scope` on current-state tools | Lets a client refuse them for a question about the past without hard-coding their names (§1.2) |
