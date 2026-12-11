<!--
   SPDX-License-Identifier: MIT
   Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
-->
# sassymcp-edge

A multi-tenant MCP server that runs entirely on Cloudflare — no VPS, no tunnel, no machine that has to stay on. It's the cloud half of [SassyMCP](https://github.com/sassyconsultingllc/SassyMCP): every SassyMCP tool that doesn't need your own machine (GitHub, memory, crosslink, coordination, web inspection, DNS, TLS, text utilities) runs here, for every user, from any MCP client. Built on the [Agents SDK](https://developers.cloudflare.com/agents/): each MCP session runs in a SQLite-backed Durable Object (`McpAgent`), each user gets a private SQLite-backed `UserHub` Durable Object, and the whole thing deploys with one `wrangler deploy`.

Works with Claude Code, Claude Desktop, claude.ai connectors, Cursor, Windsurf and any other MCP client that speaks streamable HTTP (or legacy SSE with a bearer token).

## Tools (134)

Tool names match SassyMCP's without the `sassy_` prefix, with the same arguments, so prompts and playbooks carry over.

| Group | Tools | Backing |
|---|---|---|
| GitHub (90) | all 80 `gh_*` tools (repos, files, atomic multi-file push, branches, tags, releases, issues, PRs, reviews, merges, search, code/secret scanning, Dependabot, notifications, discussions, Actions, advisories, gists, labels, Projects v2, branch protection), the 6 `ghq_*` daily-driver tools, `combo_pr_review`, `github_token_set` / `github_token_status` / `github_token_clear` | GitHub REST + GraphQL with your token |
| Memory (9) | `memory_remember`, `memory_recall`, `memory_search` (SQLite FTS5), `memory_forget`, `memory_context`, `memory_log`, `memory_milestones`, `memory_handoff`, `memory_stats` | your `UserHub` |
| State (3) | `state_set`, `state_get`, `state_clear` | your `UserHub` |
| Crosslink (5) | `crosslink_send`, `crosslink_recv`, `crosslink_register`, `crosslink_broadcast`, `crosslink_status` | your `UserHub` — one queue shared by all your sessions and devices |
| Coordination (4) | `peer_announce`, `peer_list`, `peer_delegate`, `coordination_board` | your `UserHub` |
| Web (9) | `http`, `http_ping`, `url_headers` (security-header grade), `url_tech_stack`, `url_links`, `url_performance`, `dns_lookup` (DoH), `cert_check` (handshake + Certificate Transparency), `fetch_url` | edge `fetch()` through the SSRF guard |
| Utility (3) | `diff`, `hash_text`, `hash_url` | — |
| Meta (7) | `ping`, `tool_catalog`, `tool_usage`, `recent_tool_calls`, `batch` (up to 50 calls, concurrent), `self_check`, `purge_my_data` | — |
| KV memory (4) | `memory_set`, `memory_get`, `memory_list`, `memory_delete` (the original edge memory, kept for compatibility) | Workers KV, AES-256-GCM |

Every tool carries MCP annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`), so clients can auto-approve reads and confirm writes.

### Not ported, by design

Tools that act on your own computer or devices stay in desktop SassyMCP: shell, files, screen/vision, input automation, Android/ADB, iPhone, Bluetooth, Wi-Fi, registry, event logs, processes, local port scans and traceroute. A Worker has no filesystem and can't (and shouldn't) reach your LAN.

### Adding a tool

Add a `tk.def(...)` block in the matching `src/tools/*.ts` file:

```ts
tk.def("my_tool", {
  group: "utility",
  description: "What it does.",
  input: { arg: z.string().max(100) },
  readOnly: true,
  handler: async ({ arg }) => json({ result: arg }),
});
```

The registry gives it validation, the per-user rate limit, call accounting and safe error mapping.

## Auth — per-user tokens, two transports

Every request resolves to an identity (`userId`) before it reaches a tool. Each user's data lives in their own `UserHub` Durable Object (`idFromName("user:<userId>")`) and their own KV prefix, so users never see each other's data.

1. **Bearer token** — each user gets a unique 256-bit token (issued by email, below), sent as `Authorization: Bearer <token>`. Tokens are stored in `OAUTH_KV` **by SHA-256 only**, so a KV read never yields a usable token. The owner token (`MCP_AUTH_TOKEN`, at least 32 characters) maps to `userId "owner"` and is compared timing-safe. Works on `/mcp` and `/sse`.
2. **OAuth 2.1** — for clients that require the OAuth dance (claude.ai connectors). Implemented with [`@cloudflare/workers-oauth-provider`](https://github.com/cloudflare/workers-oauth-provider) 1.x: DCR, S256 PKCE, refresh tokens, RFC 9728 protected-resource metadata, audience-bound tokens (resource `https://<PUBLIC_BASE_URL>/mcp`). The consent page shows the client, its redirect host (with a warning for local apps), and asks for the user's own issued token; the request is kept server-side and the form carries only a single-use, browser-bound handle. OAuth tokens work on `/mcp` only.

The server fails closed — an unrecognized or expired token gets no access. Consider a Cloudflare WAF rate-limiting rule on `/authorize` for defense in depth.

## Provisioning — request a token by email

Point a Cloudflare Email Routing address (e.g. `mcp@your-domain`) at this Worker. On inbound mail the `email()` handler derives a stable `userId` from the sender, mints a unique token into `OAUTH_KV` (TTL `TOKEN_TTL_DAYS`, default 30), and emails the token plus ready-to-paste client config back **to the sender** via Resend (`RESEND_API_KEY` + `PROVISION_FROM`).

Because the token is only ever sent to the envelope sender's mailbox, a spoofed `From` can't receive a usable token — receiving the reply *is* the verification. Guards: one mint per sender per 24h (a repeat re-sends the existing token), a soft global cap (`MAX_USERS`), and an optional allowlist (`ALLOWLIST_ONLY=1` requires an `allow:<email>` KV entry). Re-emailing rotates to a fresh token while preserving the same private memory.

### Trust model: multi-tenant, isolated per token

Each MCP *session* still gets its own Durable Object, and on top of that each *user* has a distinct `userId` and a private, namespaced memory keyspace. Hand out tokens freely — one per person. Revoking a user is a single `OAUTH_KV` delete of their `token:` / `user:` keys.

## Deploy your own

```bash
git clone https://github.com/sassyconsultingllc/sassymcp-edge
cd sassymcp-edge
npm install

# 1. Create the two KV namespaces and paste their IDs into wrangler.jsonc
npx wrangler kv namespace create MEMORY
npx wrangler kv namespace create OAUTH

# 2. Deploy, then set your two secrets (each a 64-hex-char / 32-byte random value)
npx wrangler deploy
npx wrangler secret put MCP_AUTH_TOKEN     # client access key
npx wrangler secret put MEMORY_ENC_KEY     # AES-256 key for memory encryption at rest
```

Keep a copy of `MEMORY_ENC_KEY` somewhere safe — if it's lost, encrypted memory values are unrecoverable.

PowerShell token generation, if you want one made properly:

```powershell
$bytes = [byte[]]::new(32); [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
-join ($bytes | ForEach-Object { $_.ToString('x2') })
```

Your endpoint is `https://sassymcp-edge.<your-subdomain>.workers.dev/mcp` (streamable HTTP; legacy SSE at `/sse`).

### Keeping personal config out of the repo

`wrangler.jsonc` is a generic template. Put your real account ID, KV namespace IDs, and any custom-domain route in `wrangler.personal.jsonc` (gitignored) and use:

```bash
npm run deploy:personal   # wrangler deploy --config wrangler.personal.jsonc
```

A custom domain is one entry in that file (Cloudflare provisions DNS and the certificate automatically on deploy):

```jsonc
"routes": [{ "pattern": "mcp.example.com", "custom_domain": true }]
```

## Connect clients

**Claude Code:**

```bash
claude mcp add --transport http edge-mcp https://<your-endpoint>/mcp --header "Authorization: Bearer <token>"
```

**Claude Desktop** (`%APPDATA%\Claude\claude_desktop_config.json` on Windows, `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS) via the `mcp-remote` shim:

```json
"edge-mcp": {
  "command": "npx",
  "args": ["-y", "mcp-remote", "https://<your-endpoint>/mcp",
           "--header", "Authorization: Bearer <token>"]
}
```

(Use `npx.cmd` as the command on Windows.)

**claude.ai** (web/mobile): Settings → Connectors → Add custom connector → paste `https://<your-endpoint>/mcp`. The OAuth flow opens the authorization page; enter your access key once and you're connected on every device.

## GitHub tokens

`gh_*` tools use the calling user's token. Call `github_token_set` once with a [fine-grained personal access token](https://github.com/settings/personal-access-tokens) scoped to the repositories you want the tools to touch; it's checked against GitHub, encrypted (AES-256-GCM, bound to your userId) and stored in your hub. No tool ever returns it. The owner can instead set a `GITHUB_TOKEN` Worker secret, which only the owner identity can use. The token passes through the `github_token_set` call itself, so your MCP client may log that one call.

## Security posture

- Fail-closed auth on every MCP route; timing-safe key comparison everywhere the key is checked; access tokens stored as SHA-256 hashes; per-user rate limit (`RATE_LIMIT_PER_MIN`, default 240 tool calls/min)
- SSRF guard on every user-steerable request (`http`, `fetch_url`, `url_*`, `http_ping`, `cert_check`, `hash_url`): http/https only on ports 80/443/8080/8443, no embedded credentials, loopback/private/link-local/CGNAT/multicast/documentation ranges blocked including IPv4-mapped, NAT64, 6to4 and Teredo forms, wildcard-DNS hosts (nip.io etc.) blocked, hostnames resolved over DoH and rejected if any address is non-public, redirects followed manually and re-validated at every hop, Authorization/Cookie dropped when a redirect leaves the origin, timeouts and streamed body caps on every request
- GitHub path segments are percent-encoded and dot segments rejected, so an argument can't redirect a call to a different API endpoint
- Mutating `http` verbs require `allow_mutating=true`; irreversible tools require an exact confirm string (`state_clear`, `purge_my_data`)
- Tool errors never include stack traces; call accounting records tool name, latency and success only — never arguments or results
- Memory values are AES-256-GCM encrypted at rest (random IV per write) with a server-held secret — ciphertext is what sits in KV and what the Cloudflare dashboard shows; `memory_set` refuses to store plaintext if `MEMORY_ENC_KEY` is unset. Key *names* stay plaintext so prefix listing works — don't put secrets in key names.
- OAuth state in a dedicated KV namespace; tokens and grants managed by `workers-oauth-provider` (codes are single-use, PKCE enforced)
- Security headers on every non-MCP response: HSTS, CSP (`default-src 'none'; frame-ancestors 'none'` on HTML), nosniff, X-Frame-Options DENY, Referrer-Policy no-referrer, Permissions-Policy, COOP, CORP, no-store
- All user-supplied values HTML-escaped on the authorization page
- No state on the client-facing edge beyond what the protocol requires; persistent data is explicit KV writes

## Development

```bash
npm run dev          # local worker via wrangler dev (secrets in .dev.vars)
npm run typecheck
npm run test:unit    # GitHub client (mocked fetch) + diff property test
EDGE_URL=http://localhost:8787 EDGE_TOKEN=<token> npm run smoke             # ~90 end-to-end checks against a running worker
EDGE_URL=http://localhost:8787 EDGE_TOKEN=<token> node test/oauth-flow.mjs  # DCR -> consent -> token -> /mcp
npm audit
npm run deploy       # or deploy:personal
```

Gotchas: the `agents` package requires zod v4 (`z.record(keyType, valueType)`, `z.url()` instead of `z.string().url()`). The OAuth provider requires its KV binding to be named exactly `OAUTH_KV`. `McpAgent` state is per-session — anything that should persist across sessions goes in the user's `UserHub` (or KV), not the session's Durable Object storage. `PUBLIC_BASE_URL` must be the URL clients connect to: it becomes the OAuth resource (token audience), and protected-resource metadata is only served for that origin.

## Upgrading from 1.x

- **Deploy applies a new Durable Object migration** (`v2`, `UserHub`) — no action needed.
- **OAuth sessions sign in once.** workers-oauth-provider 1.x binds tokens to the resource `https://<PUBLIC_BASE_URL>/mcp`. Clients that refresh against an older grant get `invalid_grant` and re-authorize (Claude does this automatically). OAuth on `/sse` is gone; SSE still works with a bearer token.
- **Bearer tokens keep working.** Old `token:<raw>` KV entries are migrated to hashed `tokenh:` entries on first use and the plaintext entry is deleted.
- **Owner token must be at least 32 characters.**

## License

MIT
