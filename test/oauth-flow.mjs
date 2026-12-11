// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
// End-to-end OAuth 2.1 test: DCR -> /authorize consent -> token -> /mcp.
//   EDGE_URL=http://localhost:8787 EDGE_TOKEN=<token> node test/oauth-flow.mjs
import { createHash, randomBytes } from "node:crypto";
const base = process.env.EDGE_URL ?? "http://localhost:8787";
const tok = process.env.EDGE_TOKEN;
const b64u = (b) => Buffer.from(b).toString("base64url");
let ok = 0, bad = 0;
const t = (n, c, d) => (c ? ok++ : (bad++, console.log("FAIL", n, typeof d === "string" ? d.slice(0, 300) : JSON.stringify(d)?.slice(0, 300))));

const reg = await (await fetch(`${base}/register`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ client_name: "Test <script>alert(1)</script>", redirect_uris: ["http://127.0.0.1:33418/callback"], token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] }) })).json();
t("DCR", !!reg.client_id, reg);
const verifier = b64u(randomBytes(32));
const challenge = b64u(createHash("sha256").update(verifier).digest());
const state = b64u(randomBytes(8));
const au = new URL(`${base}/authorize`);
for (const [k, v] of Object.entries({ response_type: "code", client_id: reg.client_id, redirect_uri: "http://127.0.0.1:33418/callback", code_challenge: challenge, code_challenge_method: "S256", state, resource: `${base}/mcp` })) au.searchParams.set(k, v);
const page = await fetch(au, { redirect: "manual" });
const html = await page.text();
t("consent page 200", page.status === 200, String(page.status) + html.slice(0, 200));
t("client name escaped", !html.includes("<script>alert(1)") && html.includes("&#60;script&#62;"), html.slice(0, 400));
t("loopback warning", html.includes("app on your computer"), "");
t("frame-ancestors none", /frame-ancestors 'none'/.test(page.headers.get("content-security-policy") ?? ""), page.headers.get("content-security-policy"));
const handle = html.match(/name="handle" value="([^"]+)"/)?.[1];
const cookie = (page.headers.getSetCookie?.() ?? []).map((c) => c.split(";")[0]).join("; ");
t("handle + binding cookie", !!handle && !!cookie, { handle, cookie });

const post = (fields, ck = cookie) => fetch(`${base}/authorize`, { method: "POST", redirect: "manual", headers: { "content-type": "application/x-www-form-urlencoded", cookie: ck }, body: new URLSearchParams(fields) });
let r = await post({ handle, key: "wrong-token", decision: "approve" });
t("wrong token 403, handle kept", r.status === 403, String(r.status));
r = await post({ handle, key: tok, decision: "approve" }, "");
t("approve without binding cookie refused", r.status !== 302, String(r.status));
r = await post({ handle, key: tok, decision: "approve" });
const loc = r.headers.get("location") ?? "";
t("approve redirects to client with code", r.status === 302 && loc.startsWith("http://127.0.0.1:33418/callback") && new URL(loc).searchParams.get("state") === state, { status: r.status, loc });
r = await post({ handle, key: tok, decision: "approve" });
t("handle single-use", r.status !== 302, String(r.status));
const code = new URL(loc).searchParams.get("code");
const tokRes = await (await fetch(`${base}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: "http://127.0.0.1:33418/callback", client_id: reg.client_id, code_verifier: verifier, resource: `${base}/mcp` }) })).json();
t("token exchange", !!tokRes.access_token, tokRes);
const init = await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${tokRes.access_token}`, "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } }) });
t("OAuth token reaches /mcp", init.status === 200, String(init.status) + " " + init.headers.get("www-authenticate") + " " + (await init.text()).slice(0, 300));
const reuse = await fetch(`${base}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: "http://127.0.0.1:33418/callback", client_id: reg.client_id, code_verifier: verifier }) });
t("code single-use", reuse.status === 400, String(reuse.status));
const after = await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${tokRes.access_token}`, "content-type": "application/json", accept: "application/json, text/event-stream" }, body: "{}" });
t("code replay revokes issued tokens", after.status === 401, String(after.status));
const sse = await fetch(`${base}/sse`, { headers: { authorization: `Bearer ${tokRes.access_token}` } });
t("OAuth token not accepted on /sse", sse.status === 401, String(sse.status));
await sse.body?.cancel();
console.log(`oauth: ${ok} passed, ${bad} failed`);
process.exit(bad ? 1 : 0);
