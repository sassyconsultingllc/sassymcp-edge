// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// sassymcp-edge: multi-tenant MCP server on Cloudflare Workers.
//   /mcp  streamable HTTP (per-user bearer token or OAuth 2.1)
//   /sse  legacy SSE (per-user bearer token only)
// Identity resolution, provisioning by email, OAuth consent, and the MCP agent.
// Tools live in src/tools/*, per-user persistent state in src/hub.ts.

import { McpAgent } from "agents/mcp";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import OAuthProvider, { AuthorizationError, CimdFetchError, type ConsentDescription } from "@cloudflare/workers-oauth-provider";
import {
  decryptValue,
  ENC_PREFIX,
  encryptValue,
  importMemoryKey,
  randomToken,
  SERVER_NAME,
  SERVER_VERSION,
  sha256Hex,
  timingSafeEqualStr,
  type Env,
  type Props,
} from "./lib/common";
import { selfHostOf } from "./lib/net";
import { Toolkit } from "./tools/registry";
import { registerGitHub } from "./tools/github";
import { registerHubTools } from "./tools/hub-tools";
import { registerMeta } from "./tools/meta";
import { registerWeb } from "./tools/web";

export { UserHub } from "./hub";
export type { Env } from "./lib/common";

interface TokenRecord {
  userId: string;
  email: string;
  scope: string[];
  role: "user";
  created: number;
  expires: number;
}

// --- KV key builders ----------------------------------------------------------
// Access tokens are stored by SHA-256 only: a KV read (dashboard, leaked API
// token, backup) never yields a usable bearer. `token:<raw>` is the pre-2.0
// layout, read once for migration and then deleted.
const tokenHashKey = (h: string) => `tokenh:${h}`;
const legacyTokenKey = (t: string) => `token:${t}`;
const userKey = (e: string) => `user:${e.toLowerCase()}`;
const uidKey = (e: string) => `uid:${e.toLowerCase()}`;
const rlKey = (e: string) => `rl:${e.toLowerCase()}`;
const allowKey = (e: string) => `allow:${e.toLowerCase()}`;
const COUNT_KEY = "stats:user_count";

const DOWNLOAD_KEY = "sassymcp-latest.dxt";
const DOWNLOAD_PATH = "/download/sassymcp.dxt";

// --- the per-session MCP agent (Durable Object) ---------------------------------
export class SassyEdgeMCP extends McpAgent<Env, unknown, Props> {
  server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });

  async init() {
    const props = (): Props => {
      const p = this.props;
      if (!p?.userId) throw new Error("unauthenticated session");
      return p;
    };
    const tk = Toolkit.forSession(this.server, this.env, props, (p) => this.ctx.waitUntil(p), selfHostOf(this.env.PUBLIC_BASE_URL));
    registerMeta(tk);
    registerHubTools(tk);
    registerWeb(tk);
    registerGitHub(tk);
  }
}

// --- auth resolution ------------------------------------------------------------
async function resolveBearer(env: Env, token: string): Promise<Props | null> {
  if (!token || token.length > 512) return null;
  if (env.MCP_AUTH_TOKEN && env.MCP_AUTH_TOKEN.length >= 32 && timingSafeEqualStr(token, env.MCP_AUTH_TOKEN)) {
    return { userId: "owner", email: "owner", role: "owner" };
  }
  const h = await sha256Hex(token);
  let rec = (await env.OAUTH_KV.get(tokenHashKey(h), "json")) as TokenRecord | null;
  if (!rec) {
    rec = (await env.OAUTH_KV.get(legacyTokenKey(token), "json")) as TokenRecord | null;
    if (rec) {
      // one-time migration to the hashed layout
      const ttl = Math.floor((rec.expires - Date.now()) / 1000);
      if (ttl > 60) await env.OAUTH_KV.put(tokenHashKey(h), JSON.stringify(rec), { expirationTtl: ttl });
      await env.OAUTH_KV.delete(legacyTokenKey(token));
    }
  }
  if (!rec) return null;
  if (rec.expires && rec.expires < Date.now()) {
    await env.OAUTH_KV.delete(tokenHashKey(h));
    return null;
  }
  return { userId: rec.userId, email: rec.email, role: "user" };
}

// --- R2 download ------------------------------------------------------------------
async function serveDownload(env: Env): Promise<Response> {
  const obj = await env.DOWNLOADS.get(DOWNLOAD_KEY);
  if (!obj) return new Response("Installer not available yet.", { status: 404, headers: SECURITY_HEADERS });
  const headers = new Headers(SECURITY_HEADERS);
  obj.writeHttpMetadata(headers);
  headers.set("Content-Type", "application/octet-stream");
  headers.set("Content-Disposition", `attachment; filename="${DOWNLOAD_KEY}"`);
  headers.set("Cache-Control", "public, max-age=300");
  if (obj.httpEtag) headers.set("ETag", obj.httpEtag);
  return new Response(obj.body, { headers });
}

// --- email provisioning -------------------------------------------------------------
async function sendMail(env: Env, to: string, subject: string, html: string): Promise<void> {
  if (!env.RESEND_API_KEY || !env.PROVISION_FROM) {
    console.log("[provision] RESEND not configured; cannot send", { subject });
    return;
  }
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from: env.PROVISION_FROM, to, subject, html }),
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) console.log("[provision] resend send failed", res.status);
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

function tokenEmailHtml(base: string, token: string): string {
  const t = escapeHtml(token);
  const root = base.replace(/\/$/, "");
  const url = `${root}/mcp`;
  const dl = `${root}${DOWNLOAD_PATH}`;
  return `<!doctype html><html><body style="font-family:system-ui,sans-serif;color:#111;line-height:1.5">
<h2>Your SassyMCP Edge access token</h2>
<p>This token is private to you. Your memory and data are isolated from every other user.</p>
<p><strong>Endpoint:</strong> <code>${escapeHtml(url)}</code></p>
<p><strong>Token:</strong><br><code style="word-break:break-all">${t}</code></p>
<h3>Claude Code</h3>
<pre style="background:#f4f4f4;padding:12px;border-radius:6px;white-space:pre-wrap">claude mcp add --transport http sassymcp-edge ${escapeHtml(url)} --header "Authorization: Bearer ${t}"</pre>
<h3>Claude Desktop / Cursor</h3>
<pre style="background:#f4f4f4;padding:12px;border-radius:6px;white-space:pre-wrap">{
  "sassymcp-edge": {
    "command": "npx",
    "args": ["-y", "mcp-remote", "${escapeHtml(url)}", "--header", "Authorization: Bearer ${t}"]
  }
}</pre>
<h3>claude.ai</h3>
<p>Settings &rarr; Connectors &rarr; Add custom connector &rarr; <code>${escapeHtml(url)}</code>, then paste this token on the approval page.</p>
<h3>Desktop app (optional)</h3>
<p>Install the latest SassyMCP desktop extension: <a href="${escapeHtml(dl)}">${escapeHtml(dl)}</a></p>
<p style="color:#888;font-size:0.9em">Lost your token? Email this address again and a fresh one will replace it.</p>
</body></html>`;
}

async function storeUserToken(env: Env, email: string, token: string, ttl: number): Promise<void> {
  const key = await importMemoryKey(env);
  const value = key ? await encryptValue(key, token, `user-token:${email.toLowerCase()}`) : token;
  await env.OAUTH_KV.put(userKey(email), value, { expirationTtl: ttl });
}

async function loadUserToken(env: Env, email: string): Promise<string | null> {
  const v = await env.OAUTH_KV.get(userKey(email));
  if (!v) return null;
  if (!v.startsWith(ENC_PREFIX)) return v; // pre-2.0 plaintext entry
  const key = await importMemoryKey(env);
  if (!key) return null;
  try {
    return await decryptValue(key, v, `user-token:${email.toLowerCase()}`);
  } catch {
    return null;
  }
}

async function getOrCreateUserId(env: Env, email: string): Promise<string> {
  const existing = await env.OAUTH_KV.get(uidKey(email));
  if (existing) return existing;
  const uid = "u_" + randomToken(12).replace(/[^A-Za-z0-9_-]/g, "");
  await env.OAUTH_KV.put(uidKey(email), uid);
  return uid;
}

async function handleProvisionEmail(message: ForwardableEmailMessage, env: Env): Promise<void> {
  const from = (message.from ?? "").toLowerCase().trim();
  if (!from || from.length > 254 || !/^[^@\s<>"]+@[^@\s<>"]+\.[^@\s<>"]+$/.test(from)) return;
  const base = env.PUBLIC_BASE_URL ?? "https://mcp-edge.sassyconsultingllc.com";

  if (env.ALLOWLIST_ONLY === "1") {
    const allowed = await env.OAUTH_KV.get(allowKey(from));
    if (!allowed) {
      await sendMail(env, from, "SassyMCP Edge - access request received", "<p>Your address isn't on the allowlist yet. The operator has been notified.</p>");
      return;
    }
  }

  const prevToken = await loadUserToken(env, from);
  const isReturning = !!(await env.OAUTH_KV.get(userKey(from)));

  // One mint per sender per 24h; a repeat re-sends the live token. Replies go
  // only to the envelope sender, so a spoofed From never receives a token.
  if ((await env.OAUTH_KV.get(rlKey(from))) && prevToken) {
    await sendMail(env, from, "Your SassyMCP Edge access token", tokenEmailHtml(base, prevToken));
    return;
  }

  const cap = parseInt(env.MAX_USERS ?? "500", 10);
  const count = parseInt((await env.OAUTH_KV.get(COUNT_KEY)) ?? "0", 10);
  if (!isReturning && count >= cap) {
    await sendMail(env, from, "SassyMCP Edge - signups temporarily full", "<p>The free tier is at capacity right now. Please try again later.</p>");
    return;
  }

  const userId = await getOrCreateUserId(env, from);
  const ttl = parseInt(env.TOKEN_TTL_DAYS ?? "30", 10) * 86400;
  if (prevToken) {
    await env.OAUTH_KV.delete(tokenHashKey(await sha256Hex(prevToken)));
    await env.OAUTH_KV.delete(legacyTokenKey(prevToken));
  }
  const token = randomToken(32);
  const rec: TokenRecord = { userId, email: from, scope: ["mcp"], role: "user", created: Date.now(), expires: Date.now() + ttl * 1000 };
  await env.OAUTH_KV.put(tokenHashKey(await sha256Hex(token)), JSON.stringify(rec), { expirationTtl: ttl });
  await storeUserToken(env, from, token, ttl);
  await env.OAUTH_KV.put(rlKey(from), "1", { expirationTtl: 86400 });
  if (!isReturning) await env.OAUTH_KV.put(COUNT_KEY, String(count + 1));
  await sendMail(env, from, "Your SassyMCP Edge access token", tokenEmailHtml(base, token));
}

// --- security headers + consent page -------------------------------------------------
const SECURITY_HEADERS: Record<string, string> = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Cache-Control": "no-store",
};

const PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

function withSecurity(h: Headers, html = false): Headers {
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) if (!h.has(k)) h.set(k, v);
  if (html) {
    h.set("Content-Type", "text/html; charset=utf-8");
    h.set("Content-Security-Policy", PAGE_CSP);
  }
  return h;
}

const PAGE_STYLE = `
  body { font-family: system-ui, sans-serif; background: #111; color: #ddd; display: flex;
         justify-content: center; padding-top: 8vh; margin: 0; }
  .card { background: #1c1c1c; border: 1px solid #333; border-radius: 8px; padding: 2rem;
          max-width: 28rem; width: 90%; }
  h1 { font-size: 1.2rem; margin-top: 0; }
  dt { color: #888; font-size: 0.8rem; margin-top: 0.6rem; }
  dd { margin: 0.1rem 0 0; word-break: break-all; }
  input[type=password] { width: 100%; box-sizing: border-box; padding: 0.5rem; margin: 1rem 0;
          background: #111; border: 1px solid #444; border-radius: 4px; color: #ddd; }
  .row { display: flex; gap: 0.5rem; }
  button { flex: 1; padding: 0.6rem; border: none; border-radius: 4px; font-size: 1rem; cursor: pointer; }
  .approve { background: #2563eb; color: #fff; } .deny { background: #333; color: #ddd; }
  .err { color: #f87171; font-size: 0.9rem; } .warn { color: #fbbf24; font-size: 0.9rem; }
  .hint { color: #888; font-size: 0.8rem; margin-top: 0.8rem; }
`;

function consentPage(d: ConsentDescription, handle: string, error?: string): string {
  const name = escapeHtml(d.clientName);
  const origin = d.clientDomain ? `Published by <strong>${escapeHtml(d.clientDomain)}</strong>.` : "This app registered itself; its name is not verified.";
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize ${name}</title><style>${PAGE_STYLE}</style></head>
<body><div class="card">
  <h1>Allow ${name} to use your SassyMCP Edge account?</h1>
  <p>${origin}</p>
  <dl>
    <dt>Access will be sent to</dt><dd>${escapeHtml(d.redirectHost)}</dd>
    <dt>Scopes</dt><dd>${escapeHtml(d.scope.join(" ") || "(none requested)")}</dd>
  </dl>
  ${d.redirectIsLoopback ? '<p class="warn">This sends access to an app on your computer. Continue only if you just started signing in from it.</p>' : ""}
  ${error ? `<p class="err">${escapeHtml(error)}</p>` : ""}
  <form method="post" action="/authorize">
    <input type="hidden" name="handle" value="${escapeHtml(handle)}">
    <input type="password" name="key" placeholder="Your access token" autocomplete="off">
    <div class="row">
      <button class="approve" name="decision" value="approve" type="submit">Approve</button>
      <button class="deny" name="decision" value="deny" type="submit" formnovalidate>Deny</button>
    </div>
  </form>
  <p class="hint">Paste the access token emailed to you. Don't have one? Email the provisioning address to receive one.</p>
</div></body></html>`;
}

function htmlError(message: string, status = 400): Response {
  const body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Authorization error</title><style>${PAGE_STYLE}</style></head><body><div class="card"><h1>Can't continue</h1><p class="err">${escapeHtml(message)}</p><p class="hint">Start the connection again from your MCP client.</p></div></body></html>`;
  return new Response(body, { status, headers: withSecurity(new Headers(), true) });
}

// Per-consent-handle failed-token counter, bounded in KV.
async function noteFailedConsent(env: Env, handle: string): Promise<number> {
  const k = `consentfail:${(await sha256Hex(handle)).slice(0, 32)}`;
  const n = parseInt((await env.OAUTH_KV.get(k)) ?? "0", 10) + 1;
  await env.OAUTH_KV.put(k, String(n), { expirationTtl: 900 });
  return n;
}

const defaultHandler = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/" && request.method === "GET") {
      return new Response(
        `${SERVER_NAME} ${SERVER_VERSION} - multi-tenant MCP. Endpoint /mcp (streamable HTTP; bearer token or OAuth 2.1) and /sse (legacy; bearer token only). Request a token by emailing the provisioning address.`,
        { headers: withSecurity(new Headers({ "Content-Type": "text/plain; charset=utf-8" })) },
      );
    }

    try {
      if (url.pathname === "/authorize" && request.method === "GET") {
        let authReq;
        try {
          authReq = await env.OAUTH_PROVIDER.parseAuthRequest(request);
        } catch (e) {
          if (e instanceof AuthorizationError && e.redirectTo) return Response.redirect(e.redirectTo, 302);
          throw e;
        }
        const details = await env.OAUTH_PROVIDER.describeConsent(authReq);
        const consent = await env.OAUTH_PROVIDER.beginConsent(authReq);
        return new Response(consentPage(details, consent.handle), { headers: withSecurity(consent.headers, true) });
      }

      if (url.pathname === "/authorize" && request.method === "POST") {
        const form = await request.formData();
        const handle = String(form.get("handle") ?? "");
        if (!handle) return htmlError("Missing consent handle.");
        if (form.get("decision") !== "approve") {
          const denied = await env.OAUTH_PROVIDER.denyConsent(request, handle);
          return new Response(null, { status: 302, headers: withSecurity(denied.headers) });
        }
        const key = String(form.get("key") ?? "");
        // Check the user's token BEFORE consuming the handle, so a typo can retry.
        const props = await resolveBearer(env, key);
        if (!props) {
          if ((await noteFailedConsent(env, handle)) > 5) return htmlError("Too many invalid tokens. Start the connection again.", 429);
          return htmlError("Invalid or expired access token. Go back and try again, or request a new token by email.", 403);
        }
        const approved = await env.OAUTH_PROVIDER.approveConsent(request, handle);
        const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
          request: approved.request, // from server-side storage, not the form
          userId: props.userId,
          metadata: { approvedAt: new Date().toISOString() },
          scope: approved.request.scope,
          props,
        });
        const h = withSecurity(approved.headers);
        h.set("Location", redirectTo);
        return new Response(null, { status: 302, headers: h });
      }
    } catch (e) {
      if (e instanceof AuthorizationError) return htmlError(e.description ?? "This authorization request is invalid or expired.");
      if (e instanceof CimdFetchError) return htmlError("This app could not be verified.");
      throw e;
    }

    return new Response("Not found", { status: 404, headers: withSecurity(new Headers()) });
  },
};

// One provider per origin (construction validates config; keep it off the hot path).
const providers = new Map<string, OAuthProvider<Env>>();
function providerFor(env: Env, request: Request): OAuthProvider<Env> {
  const origin = (env.PUBLIC_BASE_URL ? new URL(env.PUBLIC_BASE_URL).origin : new URL(request.url).origin).toLowerCase();
  let p = providers.get(origin);
  if (!p) {
    p = new OAuthProvider<Env>({
      apiHandlers: { "/mcp": SassyEdgeMCP.serve("/mcp") },
      defaultHandler,
      authorizeEndpoint: "/authorize",
      tokenEndpoint: "/token",
      clientRegistrationEndpoint: "/register",
      resourceMetadata: { resource: `${origin}/mcp` },
    });
    providers.set(origin, p);
  }
  return p;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === DOWNLOAD_PATH) return serveDownload(env);

    const isMcp = url.pathname === "/mcp" || url.pathname.startsWith("/mcp/");
    const isSse = url.pathname === "/sse" || url.pathname.startsWith("/sse/");

    // Per-user bearer fast path: identity becomes ctx.props for the McpAgent session.
    if (isMcp || isSse) {
      const m = (request.headers.get("authorization") ?? "").match(/^Bearer\s+(\S+)$/i);
      if (m) {
        const props = await resolveBearer(env, m[1]);
        if (props) {
          (ctx as unknown as { props?: Props }).props = props;
          const handler = isSse ? SassyEdgeMCP.serveSSE("/sse") : SassyEdgeMCP.serve("/mcp");
          return handler.fetch(request, env, ctx);
        }
      }
      if (isSse) {
        return new Response("Unauthorized: /sse requires a bearer token. OAuth clients should use /mcp.", {
          status: 401,
          headers: withSecurity(new Headers({ "WWW-Authenticate": 'Bearer realm="sassymcp-edge"', "Content-Type": "text/plain; charset=utf-8" })),
        });
      }
    }
    return providerFor(env, request).fetch(request, env, ctx);
  },

  async email(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(handleProvisionEmail(message, env));
  },
};
