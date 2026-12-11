// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
// Unit test for the GitHub client (mocked fetch). Run: npm run test:unit
import { GitHub } from "./.build/gh.mjs";
const calls = [];
globalThis.fetch = async (url, init) => {
  calls.push({ url, method: init.method, body: init.body ? JSON.parse(init.body) : undefined, auth: init.headers.Authorization });
  const u = new URL(url);
  const j = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json" } });
  if (u.pathname.endsWith("/git/refs/heads/feature/x") && init.method === "GET") return j({ object: { sha: "base1" } });
  if (u.pathname.endsWith("/git/commits/base1")) return j({ tree: { sha: "tree0" } });
  if (u.pathname.endsWith("/git/trees")) return j({ sha: "tree1" });
  if (u.pathname.endsWith("/git/commits") && init.method === "POST") return j({ sha: "commit1" });
  if (u.pathname.endsWith("/git/refs/heads/feature/x") && init.method === "PATCH") return j({ ref: "refs/heads/feature/x", object: { sha: init.body && JSON.parse(init.body).sha } });
  if (u.pathname.includes("/flaky")) { calls.flaky = (calls.flaky ?? 0) + 1; return calls.flaky < 3 ? new Response("x", { status: 502 }) : j({ ok: true }); }
  if (u.pathname.includes("/missing")) return j({ message: "Not Found" }, 404);
  return j({ path: u.pathname, search: u.search });
};
const g = new GitHub(async () => "tok123");
let ok = 0, bad = 0;
const t = (n, c, d) => c ? ok++ : (bad++, console.log("FAIL", n, JSON.stringify(d)));
const r = await g.pushFiles("repos/o/r", "feature/x", [{ path: "src/a b.ts", content: "x" }, { path: "README.md", content: "y" }], "msg");
t("push result", r.object.sha === "commit1", r);
const tree = calls.find((c) => c.url.endsWith("/git/trees"));
t("tree entries", tree.body.base_tree === "tree0" && tree.body.tree.length === 2 && tree.body.tree[0].path === "src/a b.ts", tree.body);
const commit = calls.find((c) => c.url.endsWith("/git/commits") && c.method === "POST");
t("commit parents", commit.body.parents[0] === "base1" && commit.body.tree === "tree1", commit.body);
t("auth header", calls.every((c) => c.auth === "Bearer tok123"), calls.map(c=>c.auth));
const f = await g.get("repos/o/r/flaky");
t("retries 5xx", f.ok === true && calls.flaky === 3, calls.flaky);
try { await g.get("repos/o/r/missing"); t("404 throws", false, "no throw"); } catch (e) { t("404 throws GitHubError", /GitHub API 404/.test(e.message), e.message); }
try { await g.pushFiles("repos/o/r", "feature/x", [{ path: "../x", content: "" }], "m"); t("dot path rejected", false, "no throw"); } catch (e) { t("dot path rejected", /invalid file path segment/.test(e.message), e.message); }
const q = await g.get("repos/o/r/issues", { state: "open", labels: "a,b", empty: "" });
t("query encoding drops empty", q.search === "?state=open&labels=a%2Cb", q);
console.log(`github client: ${ok} passed, ${bad} failed`); process.exit(bad ? 1 : 0);
