// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// End-to-end smoke test against a running worker (wrangler dev or deployed).
//   EDGE_URL=http://127.0.0.1:8787 EDGE_TOKEN=<owner or user token> node test/smoke.mjs
// Set SMOKE_NETWORK=1 to also exercise tools that call the public internet.

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const base = process.env.EDGE_URL ?? "http://127.0.0.1:8787";
const token = process.env.EDGE_TOKEN;
if (!token) throw new Error("EDGE_TOKEN is required");

let passed = 0;
const failures = [];
function check(name, cond, detail) {
  if (cond) passed++;
  else failures.push(`${name}: ${typeof detail === "string" ? detail : JSON.stringify(detail).slice(0, 400)}`);
}

async function connect(tok) {
  const client = new Client({ name: "smoke", version: "1.0.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${tok}` } } }));
  return client;
}

async function call(client, name, args = {}) {
  const r = await client.callTool({ name, arguments: args });
  const t = r.content?.map((c) => c.text).join("\n") ?? "";
  let data = t;
  try {
    data = JSON.parse(t);
  } catch {}
  return { isError: !!r.isError, data };
}

// --- auth -----------------------------------------------------------------------
{
  const r = await fetch(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: "{}" });
  check("unauthenticated /mcp is 401", r.status === 401, String(r.status));
  check("401 carries resource metadata challenge", /resource_metadata=/.test(r.headers.get("www-authenticate") ?? ""), r.headers.get("www-authenticate"));
  const bad = await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: "Bearer nope", "content-type": "application/json" }, body: "{}" });
  check("bad bearer is 401", bad.status === 401, String(bad.status));
  const sse = await fetch(`${base}/sse`);
  check("/sse without bearer is 401", sse.status === 401, String(sse.status));
  const prm = await fetch(`${base}/.well-known/oauth-protected-resource/mcp`);
  check("protected resource metadata served", prm.ok && (await prm.json()).resource?.endsWith("/mcp"), String(prm.status));
}

const c = await connect(token);
const { tools } = await c.listTools();
const names = new Set(tools.map((t) => t.name));
check("tool count >= 120", tools.length >= 120, String(tools.length));
for (const n of ["ping", "memory_remember", "crosslink_send", "peer_announce", "gh_get_me", "ghq_push", "combo_pr_review", "url_headers", "dns_lookup", "diff", "batch", "purge_my_data"]) check(`tool ${n} registered`, names.has(n), n);
check("every tool has annotations", tools.every((t) => t.annotations && typeof t.annotations.readOnlyHint === "boolean"), tools.find((t) => !t.annotations)?.name);

// --- core -----------------------------------------------------------------------
{
  const r = await call(c, "ping");
  check("ping", !r.isError && r.data.ok === true, r.data);
}

// --- memory ---------------------------------------------------------------------
{
  const key = `smoke_${Date.now()}`;
  let r = await call(c, "memory_remember", { key, value: "TLS pinning via rustls-native-certs; 100% done", tags: "pattern,tls", priority: "high", project: "smoke" });
  check("memory_remember created", r.data.action === "created", r.data);
  r = await call(c, "memory_remember", { key, value: "updated value with rustls", tags: "pattern,tls", priority: "high", project: "smoke" });
  check("memory_remember updated", r.data.action === "updated", r.data);
  r = await call(c, "memory_recall", { key });
  check("memory_recall", r.data.found && r.data.memory.value === "updated value with rustls", r.data);
  r = await call(c, "memory_search", { query: "rustls" });
  check("memory_search full text", r.data.results?.some((m) => m.key === key), r.data);
  r = await call(c, "memory_search", { query: "100%" });
  check("memory_search wildcard chars are literal", Array.isArray(r.data.results), r.data);
  r = await call(c, "memory_search", { tags: "tl" });
  check("memory_search tag match is exact (no substring)", !r.data.results?.some((m) => m.key === key), r.data);
  r = await call(c, "memory_search", { tags: "tls", project: "smoke" });
  check("memory_search tag+project", r.data.results?.some((m) => m.key === key), r.data);
  r = await call(c, "memory_remember", { key, value: "x", priority: "urgent" });
  check("memory_remember rejects bad priority", r.isError, r.data);
  r = await call(c, "memory_log", { event: "smoke milestone", project: "smoke" });
  check("memory_log", !r.isError, r.data);
  r = await call(c, "memory_milestones", { project: "smoke", limit: 5 });
  check("memory_milestones", r.data.count >= 1, r.data);
  r = await call(c, "memory_handoff", { task: "Smoke test run", status: "in-progress", next_steps: "a,b", project: "smoke" });
  check("memory_handoff", r.data.handoff_saved && r.data.crosslink_posted, r.data);
  r = await call(c, "memory_context", { project: "smoke" });
  check("memory_context has handoff + high priority", r.data.pending_handoffs?.length >= 1 && r.data.high_priority?.length >= 1, r.data);
  r = await call(c, "memory_stats");
  check("memory_stats", typeof r.data.total_memories === "number", r.data);
  r = await call(c, "memory_forget", { key });
  check("memory_forget", r.data.forgotten === true, r.data);
  r = await call(c, "memory_recall", { key });
  check("memory_recall after forget", r.data.found === false, r.data);
}

// --- KV memory (legacy) ---------------------------------------------------------
{
  let r = await call(c, "memory_set", { key: "smoke-kv", value: "secret-ish" });
  check("memory_set encrypted", r.data.encrypted === true, r.data);
  r = await call(c, "memory_get", { key: "smoke-kv" });
  check("memory_get roundtrip", r.data.value === "secret-ish", r.data);
  r = await call(c, "memory_list", { prefix: "smoke-" });
  check("memory_list", r.data.keys?.includes("smoke-kv"), r.data);
  r = await call(c, "memory_delete", { key: "smoke-kv" });
  check("memory_delete", r.data.deleted === "smoke-kv", r.data);
}

// --- state ----------------------------------------------------------------------
{
  let r = await call(c, "state_set", { tool_name: "smoke", key: "k", value: "v" });
  check("state_set", !r.isError, r.data);
  r = await call(c, "state_get", { tool_name: "smoke", key: "k" });
  check("state_get", r.data.value === "v", r.data);
  r = await call(c, "state_clear", { tool_name: "smoke" });
  check("state_clear needs confirm", r.isError, r.data);
  r = await call(c, "state_clear", { tool_name: "smoke", confirm: "YES" });
  check("state_clear", r.data.cleared === 1, r.data);
}

// --- crosslink + coordination -----------------------------------------------------
{
  const ch = `smoke-${Date.now()}`;
  let r = await call(c, "crosslink_send", { payload: "hello", channel: ch, session_id: "alice" });
  check("crosslink_send", typeof r.data.id === "number", r.data);
  r = await call(c, "crosslink_recv", { session_id: "bob", channel: ch });
  check("crosslink_recv bob sees it", r.data.count === 1, r.data);
  r = await call(c, "crosslink_recv", { session_id: "bo", channel: ch });
  check("read receipts are exact (bo != bob)", r.data.count === 1, r.data);
  r = await call(c, "crosslink_recv", { session_id: "bob", channel: ch });
  check("crosslink_recv bob already read", r.data.count === 0, r.data);
  r = await call(c, "crosslink_send", { payload: "x".repeat(300 * 1024), channel: ch });
  check("crosslink payload cap", r.isError, r.data);
  r = await call(c, "crosslink_register", { session_id: "smoke-session", name: "smoke", platform: "node" });
  check("crosslink_register", r.data.session_id === "smoke-session", r.data);
  r = await call(c, "crosslink_status");
  check("crosslink_status", r.data.channels?.some((x) => x.channel === ch), r.data);
  r = await call(c, "peer_announce", { peer_id: "smoke-peer", name: "smoke", capabilities: "github,web" });
  check("peer_announce", r.data.announced?.peer_id === "smoke-peer", r.data);
  r = await call(c, "peer_list");
  check("peer_list alive", r.data.peers?.some((p) => p.peer_id === "smoke-peer" && p.alive), r.data);
  r = await call(c, "peer_delegate", { peer_id: "smoke-peer", task: "do the thing" });
  check("peer_delegate", r.data.delegated?.to === "smoke-peer", r.data);
  r = await call(c, "coordination_board");
  check("coordination_board", r.data.handoffs?.some((h) => h.payload?.to === "smoke-peer"), r.data);
}

// --- utilities --------------------------------------------------------------------
{
  let r = await call(c, "diff", { text_a: "a\nb\nc\nd\n", text_b: "a\nB\nc\nd\ne\n" });
  check("diff counts", r.data.added === 2 && r.data.removed === 1, r.data);
  check("diff hunk", /@@ -1,5 \+1,6 @@/.test(r.data.diff) && r.data.diff.includes("-b") && r.data.diff.includes("+B"), r.data.diff);
  r = await call(c, "diff", { text_a: "same", text_b: "same" });
  check("diff identical", r.data.identical === true, r.data);
  r = await call(c, "hash_text", { text: "abc" });
  check("hash_text sha256", r.data.hex === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", r.data);
}

// --- SSRF guard (no network needed: rejected before any fetch) ----------------------
for (const url of [
  "http://127.0.0.1/",
  "http://localhost:8787/",
  "http://169.254.169.254/latest/meta-data/",
  "http://[::1]/",
  "http://[::ffff:127.0.0.1]/",
  "http://[::ffff:7f00:1]/",
  "http://[64:ff9b::a9fe:a9fe]/",
  "http://[2002:7f00:1::]/",
  "http://0x7f000001/",
  "http://2130706433/",
  "http://017700000001/",
  "http://10.0.0.1/",
  "http://100.64.0.1/",
  "http://192.168.1.1/",
  "http://metadata.google.internal/",
  "http://127.0.0.1.nip.io/",
  "http://intranet/",
  "http://user:pass@example.com/",
  "http://example.com:22/",
  "file:///etc/passwd",
  "gopher://example.com/",
]) {
  const r = await call(c, "http", { url });
  check(`SSRF blocked ${url}`, r.isError && /blocked|unsupported|not allowed|invalid|credentials/.test(JSON.stringify(r.data)), r.data);
}
{
  const r = await call(c, "http", { url: "https://example.com/", method: "POST" });
  check("http POST needs allow_mutating", r.isError && /allow_mutating/.test(JSON.stringify(r.data)), r.data);
  const g = await call(c, "gh_get_label", { owner: "a", repo: "..", name: "x" });
  check("gh rejects dot repo", g.isError, g.data);
  const g2 = await call(c, "gh_get_file_contents", { owner: "a", repo: "b", path: "../../user" });
  check("gh rejects dot-segment path", g2.isError && /invalid file path segment/.test(JSON.stringify(g2.data)), g2.data);
  const g3 = await call(c, "gh_get_notification", { thread_id: "../../user" });
  check("gh validates thread id", g3.isError, g3.data);
}

// --- meta ---------------------------------------------------------------------------
{
  let r = await call(c, "batch", { operations: JSON.stringify([{ tool: "ping" }, { tool: "hash_text", args: { text: "x" } }, { tool: "nope" }]) });
  check("batch", r.data.count === 3 && r.data.ok === 2 && r.data.results[2].ok === false, r.data);
  r = await call(c, "batch", { operations: JSON.stringify([{ tool: "batch", args: {} }]) });
  check("batch no nesting", r.isError, r.data);
  r = await call(c, "tool_catalog", { group: "github" });
  check("tool_catalog github >= 85", r.data.total >= 85, r.data.total);
  r = await call(c, "tool_usage");
  check("tool_usage", r.data.tools?.some((t) => t.tool === "ping"), r.data);
  r = await call(c, "recent_tool_calls", { limit: 5 });
  check("recent_tool_calls", r.data.calls?.length === 5, r.data);
  r = await call(c, "self_check");
  check("self_check", r.data.hub?.ok === true && r.data.encryption_at_rest === true, r.data);
  r = await call(c, "purge_my_data");
  check("purge requires confirm", r.isError, r.data);
  r = await call(c, "github_token_status");
  check("github_token_status reports", typeof r.data.configured === "boolean", r.data);
  r = await call(c, "memory_remember", { key: "", value: "x" });
  check("schema validation error is a tool error", r.isError, r.data);
}

// --- network (optional) ----------------------------------------------------------------
if (process.env.SMOKE_NETWORK === "1") {
  let r = await call(c, "url_headers", { url: "https://www.cloudflare.com/" });
  check("url_headers grades", typeof r.data.grade === "string", r.data);
  r = await call(c, "dns_lookup", { hostname: "cloudflare.com", types: "A,MX" });
  check("dns_lookup", Array.isArray(r.data.records?.A), r.data);
  r = await call(c, "url_tech_stack", { url: "https://www.cloudflare.com/" });
  check("url_tech_stack", r.data.detected?.cdn === "Cloudflare", r.data);
  r = await call(c, "http_ping", { urls: "https://example.com,http://127.0.0.1" });
  check("http_ping mixes ok + blocked", r.data.results?.[1]?.status === "blocked", r.data);
  r = await call(c, "gh_get_latest_release", { owner: "cloudflare", repo: "workers-sdk" });
  check("gh read works (token configured) or reports missing token", !r.isError || /token/.test(JSON.stringify(r.data)), r.data);
}

await c.close();
console.log(`passed ${passed}, failed ${failures.length}`);
for (const f of failures) console.log("FAIL", f);
process.exit(failures.length ? 1 : 0);
