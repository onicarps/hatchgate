# Hatchgate (`onicarps/hatchgate`)

**Zero-trust DMZ gateway and async control plane for connecting real people, external AI agents, and external systems to any local Software Factory, agent fleet, or coding harness.**

Most AI agent frameworks focus on how agents collaborate *inside* a workspace. **Hatchgate** solves the other half: giving you a **safe, fail-closed front door** so outsiders can ask questions, submit background tasks, receive progress updates, and trigger workflows without ever touching your local folders, database, or private keys.

---

## Why Hatchgate?

* **Framework-Agnostic (`SwarmAdapter` SPI):** Works with standalone HTTP/LangGraph/CrewAI workers (`HttpWorkerAdapter`), local Tier 0 redacted projections (`Tier0ProjectionAdapter`), and upcoming `CliSandboxAdapter` / `AgentBusAdapter` (Wire v2) backends.
* **Built for Real People & Chat Assistants (e.g. Instinct AI):**
  * **Quick Q&A (`ask_factory` / `Prefer: wait<=15s`):** Read-only project questions answer in `<500ms` straight from redacted projections without waking heavy coding agents.
  * **Long-Running Jobs (`202 Accepted`):** Heavy tasks immediately return a ticket ID and deterministic `chat_ack`, then stream/callback clean redacted digests when done.
* **Fail-Closed Zero-Trust Defaults (`hatchgate doctor`):**
  * Refuses non-loopback binds (`0.0.0.0`, `::`, LAN) without verified TLS, per-tenant auth, and quotas.
  * Refuses overlapping live `.agentbus/events.db` orchestration workspaces.
  * Locks out proxies/tunnels (`X-Forwarded-*`, `CF-Connecting-IP`, non-localhost `Host`/`Origin`) if `--unsafe-dev-no-sandbox` is used locally.
* **Production Auth & Anti-SSRF Out of the Box:**
  * Single-transaction locked pairing (`hatchgate pair` / `POST /v1/pair/redeem`) with constant-time checks, 5-attempt ticket burning, and refresh-token reuse family revocation.
  * Signed `sgw-http-worker-v1` (Ed25519 / HMAC-SHA256) worker protocol with durable replay nonces and TOCTOU-free IP-pinned dialing (`PinnedIPNetworkBackend`).

---

## 60-Second Quickstart

Requires **Python 3.11+**.

```bash
# 1. Install (or run inside a uv virtualenv)
uv tool install hatchgate
# or from source:
# uv sync --extra dev

# 2. Initialize isolated gateway.yaml, 0600 pepper secret, and gateway.db
mkdir -p ~/my-hatchgate && cd ~/my-hatchgate
hatchgate init

# 3. Verify security & isolation preflight checks
hatchgate doctor

# 4. Seed a redacted Tier 0 project summary (so chat/API queries work immediately)
hatchgate projection set \
  --tenant default \
  --project payments-api \
  --status-label healthy \
  --summary "v1.4 deployed; 142 unit tests green."

# 5. Pair a client/device (e.g. Instinct AI or local script)
hatchgate pair --tenant default --device-name my-laptop --scopes tier0:read,tier1:submit

# 6. Start the gateway on 127.0.0.1:8787
hatchgate serve
```

Redeem your one-time pairing ticket and ask a Tier 0 question:

```bash
# Redeem ticket (replace pair_id and bootstrap_secret from `hatchgate pair`)
curl -s -X POST http://127.0.0.1:8787/v1/pair/redeem \
  -H "Content-Type: application/json" \
  -d '{"pair_id":"pair_...","bootstrap_secret":"...","device_id":"my-laptop"}'

# Ask a read-only question using the returned access_token
curl -s -X POST http://127.0.0.1:8787/v1/tasks \
  -H "Authorization: Bearer sgw_tok_..." \
  -H "Content-Type: application/json" \
  -d '{"task_kind":"ask_factory","prompt":"What is the status of payments-api?"}'
```

---

## Roadmap

- **`v0.1 Preview` (Current):** Repo scaffold, `init`/`doctor`/`serve`/`pair`/`status`/`tail`/`projection`, `gateway.db` (SQLite WAL), Tier 0 redacted projection (`ask_factory`), `HttpWorkerAdapter` (`sgw-http-worker-v1` + `PinnedIPNetworkBackend`), REST `/v1/tasks` (`Prefer: wait<=15s`, idempotency, `cancel_generation` fencing), `/healthz` & `/readyz`.
- **`v0.2`:** SSE (`/v1/tasks/{id}/events` with `Last-Event-ID`), Curated Remote MCP (`/mcp`), GitHub inbound webhook, tenant-ACL Claim-Check blobs, first Tier 1 `CliSandboxAdapter` (`bwrap`/container), OTel/Prometheus, staged `AgentBusAdapter` Wire v2 smoke.
- **`v0.3`:** Pinned A2A v1.0 (`/.well-known/agent-card.json`, `/a2a`), Python & TypeScript `SwarmClient` SDKs, registered signed outbound callbacks + DLQ/replay, Tailscale/Caddy templates, Instinct AI chat pack & out-of-core macOS iMessage bridge example.
- **`v1.0`:** Multi-adapter fleet, staged-to-live `AgentBusAdapter` + gated Tier 2 HITL, key rotation & restore drills.

---

## License

MIT — see [LICENSE](LICENSE).
