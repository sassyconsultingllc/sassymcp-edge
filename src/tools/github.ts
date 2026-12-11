// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// GitHub tools, ported from SassyMCP's github_full + github_quick groups and
// the combo_pr_review combo. Same tool names minus the "sassy_" prefix, same
// arguments, same REST/GraphQL calls. Differences from the desktop version:
//   - Every path segment is percent-encoded and dot segments are rejected, so
//     a prompt-injected argument can't turn "get label" into a request against
//     a different endpoint (a DELETE on the repo, say).
//   - Mutations check the response status instead of assuming success.
//   - The token is per user: github_token_set stores it AES-256-GCM encrypted
//     in that user's hub; the owner can also use a GITHUB_TOKEN Worker secret.

import { z } from "zod";
import { b64ToUtf8, decryptValue, encryptValue, fail, importMemoryKey, json, parseJsonArg, UserError, utf8ToB64 } from "../lib/common";
import type { Toolkit } from "./registry";

const API = "https://api.github.com";
const API_VERSION = "2022-11-28";
const NAME = /^[A-Za-z0-9_.-]{1,100}$/;
const SECRET_NAME = "github_token";

export class GitHubError extends UserError {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(`GitHub API ${status}: ${message}`);
  }
}

/** Encode one path segment; reject empty and dot segments. */
function seg(v: string | number, label = "path segment"): string {
  const s = String(v);
  if (s === "" || s === "." || s === "..") throw new UserError(`invalid ${label}: ${JSON.stringify(s)}`);
  if (/[\u0000-\u001f]/.test(s)) throw new UserError(`invalid ${label}: control characters`);
  return encodeURIComponent(s);
}

function ownerRepo(owner: string, repo: string): string {
  if (!NAME.test(owner)) throw new UserError(`invalid owner ${JSON.stringify(owner)}: only letters, digits, '_', '-', '.' allowed`);
  if (!NAME.test(repo) || repo === "." || repo === "..") throw new UserError(`invalid repo ${JSON.stringify(repo)}: only letters, digits, '_', '-', '.' allowed`);
  return `repos/${owner}/${repo}`;
}

/** Multi-segment file path ("src/a b.ts") with each part encoded. */
function filePath(p: string): string {
  const parts = p.replace(/^\/+|\/+$/g, "").split("/");
  if (p.replace(/^\/+|\/+$/g, "") === "") return "";
  return parts.map((x) => seg(x, "file path segment")).join("/");
}

/** Branch names may contain "/" (feature/x); encode each part. */
const refPath = filePath;

type Query = Record<string, string | number | boolean | undefined>;

export class GitHub {
  private tokenP: Promise<string> | null = null;

  /** token may be lazy so argument validation errors surface before any token lookup. */
  constructor(private token: string | (() => Promise<string>)) {}

  private getToken(): Promise<string> {
    return (this.tokenP ??= typeof this.token === "string" ? Promise.resolve(this.token) : this.token());
  }

  async request<T = unknown>(method: string, path: string, opts: { query?: Query; body?: unknown; accept?: string; raw?: boolean } = {}): Promise<{ status: number; data: T; headers: Headers }> {
    const url = new URL(`${API}/${path}`);
    for (const [k, v] of Object.entries(opts.query ?? {})) if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
    const init: RequestInit = {
      method,
      headers: {
        Authorization: `Bearer ${await this.getToken()}`,
        Accept: opts.accept ?? "application/vnd.github+json",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": "SassyMCP-Edge/2.0",
        ...(opts.body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      redirect: "follow",
    };
    let res: Response | undefined;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        res = await fetch(url.toString(), { ...init, signal: AbortSignal.timeout(25000) });
      } catch (e) {
        if (attempt === 2) throw new UserError(`GitHub unreachable: ${(e as Error).message}`);
        await sleep(backoff(attempt));
        continue;
      }
      // Secondary rate limit: honour a short Retry-After once, otherwise surface it.
      if ((res.status === 403 || res.status === 429) && (res.headers.get("retry-after") || res.headers.get("x-ratelimit-remaining") === "0")) {
        const ra = parseInt(res.headers.get("retry-after") ?? "", 10);
        if (attempt === 0 && ra > 0 && ra <= 5) {
          await sleep(ra * 1000);
          continue;
        }
        const reset = res.headers.get("x-ratelimit-reset");
        throw new GitHubError(res.status, `rate limited${reset ? `; resets at ${new Date(parseInt(reset, 10) * 1000).toISOString()}` : ""}${ra ? `; retry after ${ra}s` : ""}`);
      }
      if (res.status >= 500 && attempt < 2) {
        await res.body?.cancel();
        await sleep(backoff(attempt));
        continue;
      }
      break;
    }
    const r = res!;
    const ctype = r.headers.get("content-type") ?? "";
    const raw = r.status === 204 ? "" : await r.text();
    if (r.status >= 400) {
      let msg = raw.slice(0, 500);
      try {
        const j = JSON.parse(raw) as { message?: string; errors?: unknown };
        msg = j.message ?? msg;
        if (j.errors) msg += ` ${JSON.stringify(j.errors).slice(0, 300)}`;
      } catch {
        /* non-JSON error */
      }
      throw new GitHubError(r.status, `${method} /${path.split("?")[0]}: ${msg}`);
    }
    if (opts.raw || !ctype.includes("json") || raw === "") return { status: r.status, data: raw as unknown as T, headers: r.headers };
    return { status: r.status, data: JSON.parse(raw) as T, headers: r.headers };
  }

  get<T = unknown>(path: string, query?: Query) {
    return this.request<T>("GET", path, { query }).then((r) => r.data);
  }
  post<T = unknown>(path: string, body?: unknown) {
    return this.request<T>("POST", path, { body: body ?? {} }).then((r) => r.data);
  }
  put<T = unknown>(path: string, body?: unknown) {
    return this.request<T>("PUT", path, { body: body ?? {} }).then((r) => r.data);
  }
  patch<T = unknown>(path: string, body?: unknown) {
    return this.request<T>("PATCH", path, { body: body ?? {} }).then((r) => r.data);
  }
  del<T = unknown>(path: string, body?: unknown) {
    return this.request<T>("DELETE", path, body === undefined ? {} : { body }).then((r) => r.data);
  }
  async graphql<T = unknown>(query: string, variables: Record<string, unknown>): Promise<T> {
    const r = await this.post<{ data?: T; errors?: { message: string }[] }>("graphql", { query, variables });
    if (r.errors?.length) throw new GitHubError(200, `GraphQL: ${r.errors.map((e) => e.message).join("; ")}`);
    return r.data as T;
  }

  async fileSha(base: string, path: string, branch: string): Promise<string | null> {
    try {
      const d = await this.get<{ sha?: string }>(`${base}/contents/${filePath(path)}`, branch ? { ref: branch } : undefined);
      return d.sha ?? null;
    } catch (e) {
      if (e instanceof GitHubError && e.status === 404) return null;
      throw e;
    }
  }

  /** Atomic multi-file commit via the Git Data API. */
  async pushFiles(base: string, branch: string, files: { path: string; content: string }[], message: string): Promise<unknown> {
    if (!Array.isArray(files) || files.length === 0) throw new UserError("files must be a non-empty JSON array of {path, content}");
    if (files.length > 500) throw new UserError("at most 500 files per push");
    for (const f of files) {
      if (typeof f?.path !== "string" || typeof f?.content !== "string") throw new UserError("each file needs string path and content");
      filePath(f.path); // validates segments
    }
    const ref = await this.get<{ object: { sha: string } }>(`${base}/git/refs/heads/${refPath(branch)}`);
    const baseCommit = await this.get<{ tree: { sha: string } }>(`${base}/git/commits/${seg(ref.object.sha)}`);
    const tree = await this.post<{ sha: string }>(`${base}/git/trees`, {
      base_tree: baseCommit.tree.sha,
      tree: files.map((f) => ({ path: f.path.replace(/^\/+/, ""), mode: "100644", type: "blob", content: f.content })),
    });
    const commit = await this.post<{ sha: string }>(`${base}/git/commits`, { message, tree: tree.sha, parents: [ref.object.sha] });
    return this.patch(`${base}/git/refs/heads/${refPath(branch)}`, { sha: commit.sha });
  }
}

function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

function backoff(attempt: number): number {
  return Math.min(4000, 500 * 2 ** attempt) * (0.5 + Math.random());
}

function decodeContents(data: unknown): unknown {
  if (data && typeof data === "object" && !Array.isArray(data)) {
    const d = data as Record<string, unknown>;
    if (d.encoding === "base64" && typeof d.content === "string") {
      try {
        const { content: _c, ...rest } = d;
        return { ...rest, decoded_content: b64ToUtf8(d.content) };
      } catch {
        return d;
      }
    }
  }
  return data;
}

const page = z.number().int().min(1).max(1000).default(1);
const perPage = (d = 30) => z.number().int().min(1).max(100).default(d);
const owner = z.string().min(1).max(100);
const repo = z.string().min(1).max(100);
const num = z.number().int().min(1);

export function registerGitHub(tk: Toolkit): void {
  const { env } = tk.ctx;

  const resolveToken = async (): Promise<string> => {
    const props = tk.ctx.props();
    const blob = await tk.ctx.hub().secretGet(SECRET_NAME);
    if (blob) {
      const key = await importMemoryKey(env);
      if (!key) throw new UserError("MEMORY_ENC_KEY is not configured on this server; cannot decrypt the stored GitHub token");
      try {
        return await decryptValue(key, blob, `${SECRET_NAME}:${props.userId}`);
      } catch {
        throw new UserError("stored GitHub token could not be decrypted (server key changed?). Run github_token_set again.");
      }
    }
    if (props.role === "owner" && env.GITHUB_TOKEN) return env.GITHUB_TOKEN;
    throw new UserError("no GitHub token configured. Call github_token_set with a fine-grained personal access token.");
  };
  const client = async (): Promise<GitHub> => new GitHub(resolveToken);

  const gh = <S extends z.ZodRawShape>(
    name: string,
    description: string,
    input: S,
    fn: (g: GitHub, a: z.infer<z.ZodObject<S>>) => Promise<unknown>,
    flags: { readOnly?: boolean; destructive?: boolean } = { readOnly: true },
  ) =>
    tk.def(name, {
      group: "github",
      description,
      input,
      openWorld: true,
      ...flags,
      handler: async (a) => json(await fn(await client(), a)),
    });
  const W = { readOnly: false };
  const D = { readOnly: false, destructive: true };

  // --- token management -------------------------------------------------------
  tk.def("github_token_set", {
    group: "github",
    description:
      "Store your GitHub token for the gh_* / ghq_* tools. It is validated against GitHub, then stored AES-256-GCM encrypted in your private hub and never returned by any tool. Use a fine-grained personal access token scoped to the repos you need. Note: the token passes through this tool call, so your MCP client may log it.",
    input: { token: z.string().min(20).max(255) },
    destructive: true,
    handler: async ({ token }) => {
      if (!/^[A-Za-z0-9_]+$/.test(token)) return fail("that doesn't look like a GitHub token");
      const key = await importMemoryKey(env);
      if (!key) return fail("MEMORY_ENC_KEY is not configured on this server; refusing to store a token");
      const me = await new GitHub(token).get<{ login: string }>("user");
      const blob = await encryptValue(key, token, `${SECRET_NAME}:${tk.ctx.props().userId}`);
      await tk.ctx.hub().secretPut(SECRET_NAME, blob);
      return json({ stored: true, login: me.login, encrypted: true });
    },
  });
  tk.def("github_token_clear", {
    group: "github",
    description: "Delete your stored GitHub token from the edge.",
    input: {},
    destructive: true,
    handler: async () => json({ cleared: await tk.ctx.hub().secretDelete(SECRET_NAME) }),
  });
  tk.def("github_token_status", {
    group: "github",
    description: "Report whether a GitHub token is configured and which account it belongs to. Never reveals the token.",
    input: {},
    readOnly: true,
    handler: async () => {
      try {
        const g = await client();
        const r = await g.request<{ login: string }>("GET", "user");
        return json({ configured: true, login: r.data.login, scopes: r.headers.get("x-oauth-scopes"), rate_remaining: r.headers.get("x-ratelimit-remaining") });
      } catch (e) {
        return json({ configured: false, detail: (e as Error).message });
      }
    },
  });

  // --- context ------------------------------------------------------------------
  gh("gh_get_me", "Get the authenticated GitHub user's profile.", {}, (g) => g.get("user"));
  gh("gh_get_teams", "List teams for an organization.", { org: owner }, (g, a) => g.get(`orgs/${seg(a.org, "org")}/teams`));
  gh("gh_get_team_members", "List members of a team.", { org: owner, team_slug: z.string().min(1).max(100) }, (g, a) =>
    g.get(`orgs/${seg(a.org, "org")}/teams/${seg(a.team_slug, "team_slug")}/members`),
  );

  // --- repositories ---------------------------------------------------------------
  gh("gh_search_repos", "Search GitHub repositories.", { query: z.string().min(1).max(256), page, per_page: perPage() }, (g, a) =>
    g.get("search/repositories", { q: a.query, page: a.page, per_page: a.per_page }),
  );
  gh("gh_get_file_contents", "Get file or directory contents. Returns decoded content + SHA.", { owner, repo, path: z.string().max(1024).default(""), ref: z.string().max(255).default("") }, async (g, a) =>
    decodeContents(await g.get(`${ownerRepo(a.owner, a.repo)}/contents/${filePath(a.path)}`, { ref: a.ref })),
  );
  gh(
    "gh_create_file",
    "Create a NEW file. Use push_files or update_file for existing files.",
    { owner, repo, path: z.string().min(1).max(1024), content: z.string(), message: z.string().min(1), branch: z.string().min(1).max(255) },
    (g, a) => g.put(`${ownerRepo(a.owner, a.repo)}/contents/${filePath(a.path)}`, { message: a.message, content: utf8ToB64(a.content), branch: a.branch }),
    W,
  );
  gh(
    "gh_update_file",
    "Update EXISTING file. Auto-fetches blob SHA if not provided.",
    { owner, repo, path: z.string().min(1).max(1024), content: z.string(), message: z.string().min(1), branch: z.string().min(1).max(255), sha: z.string().max(64).default("") },
    async (g, a) => {
      const base = ownerRepo(a.owner, a.repo);
      const sha = a.sha || (await g.fileSha(base, a.path, a.branch));
      if (!sha) throw new UserError(`File ${a.path} not found on ${a.branch}. Use gh_create_file.`);
      return g.put(`${base}/contents/${filePath(a.path)}`, { message: a.message, content: utf8ToB64(a.content), branch: a.branch, sha });
    },
    D,
  );
  gh(
    "gh_delete_file",
    "Delete a file from a repository.",
    { owner, repo, path: z.string().min(1).max(1024), message: z.string().min(1), branch: z.string().min(1).max(255), sha: z.string().max(64).default("") },
    async (g, a) => {
      const base = ownerRepo(a.owner, a.repo);
      const sha = a.sha || (await g.fileSha(base, a.path, a.branch));
      if (!sha) throw new UserError(`File ${a.path} not found on ${a.branch}`);
      return g.del(`${base}/contents/${filePath(a.path)}`, { message: a.message, sha, branch: a.branch });
    },
    D,
  );
  gh(
    "gh_push_files",
    'Push multiple files in one atomic commit via the Git Data API. PREFERRED for all writes. files: JSON array of {"path": "...", "content": "..."}.',
    { owner, repo, branch: z.string().min(1).max(255), message: z.string().min(1), files: z.string().min(2) },
    (g, a) => g.pushFiles(ownerRepo(a.owner, a.repo), a.branch, parseJsonArg(a.files, "files"), a.message),
    D,
  );
  gh(
    "gh_create_repo",
    "Create a new GitHub repository.",
    { name: z.string().regex(NAME), description: z.string().max(350).default(""), private: z.boolean().default(true), auto_init: z.boolean().default(false), org: z.string().max(100).default("") },
    (g, a) => g.post(a.org ? `orgs/${seg(a.org, "org")}/repos` : "user/repos", { name: a.name, description: a.description, private: a.private, auto_init: a.auto_init }),
    W,
  );
  gh("gh_fork_repo", "Fork a repository.", { owner, repo, org: z.string().max(100).default("") }, (g, a) => g.post(`${ownerRepo(a.owner, a.repo)}/forks`, a.org ? { organization: a.org } : {}), W);
  gh(
    "gh_update_repo",
    'Update repo settings. settings: JSON e.g. {"visibility":"public"}',
    { owner, repo, settings: z.string().min(2) },
    (g, a) => g.patch(ownerRepo(a.owner, a.repo), parseJsonArg<Record<string, unknown>>(a.settings, "settings")),
    D,
  );
  gh("gh_get_commit", "Get details for a specific commit.", { owner, repo, sha: z.string().min(1).max(255) }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/commits/${seg(a.sha, "sha")}`));
  gh(
    "gh_list_commits",
    "List commits on a branch.",
    { owner, repo, sha: z.string().max(255).default(""), author: z.string().max(100).default(""), page, per_page: perPage() },
    (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/commits`, { sha: a.sha, author: a.author, page: a.page, per_page: a.per_page }),
  );
  gh("gh_list_branches", "List branches in a repository.", { owner, repo, page, per_page: perPage() }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/branches`, { page: a.page, per_page: a.per_page }));
  gh(
    "gh_create_branch",
    "Create a new branch (from the default branch unless from_branch is set).",
    { owner, repo, branch: z.string().min(1).max(255), from_branch: z.string().max(255).default("") },
    async (g, a) => {
      const base = ownerRepo(a.owner, a.repo);
      const from = a.from_branch || (await g.get<{ default_branch: string }>(base)).default_branch;
      const ref = await g.get<{ object: { sha: string } }>(`${base}/git/refs/heads/${refPath(from)}`);
      refPath(a.branch);
      return g.post(`${base}/git/refs`, { ref: `refs/heads/${a.branch}`, sha: ref.object.sha });
    },
    W,
  );
  gh("gh_list_tags", "List tags in a repository.", { owner, repo, page, per_page: perPage() }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/tags`, { page: a.page, per_page: a.per_page }));
  gh("gh_get_tag", "Get details for a specific tag.", { owner, repo, tag: z.string().min(1).max(255) }, async (g, a) => {
    const base = ownerRepo(a.owner, a.repo);
    const ref = await g.get<{ object: { sha: string; type: string } }>(`${base}/git/refs/tags/${refPath(a.tag)}`);
    if (ref.object.type !== "tag") return { lightweight: true, ref };
    return g.get(`${base}/git/tags/${seg(ref.object.sha, "sha")}`);
  });
  gh("gh_list_releases", "List releases.", { owner, repo, page, per_page: perPage() }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/releases`, { page: a.page, per_page: a.per_page }));
  gh("gh_get_latest_release", "Get latest release.", { owner, repo }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/releases/latest`));
  gh("gh_get_release_by_tag", "Get release by tag name.", { owner, repo, tag: z.string().min(1).max(255) }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/releases/tags/${seg(a.tag, "tag")}`));
  gh("gh_list_starred", "List starred repos. Empty username = authenticated user.", { username: z.string().max(100).default(""), page, per_page: perPage() }, (g, a) =>
    g.get(a.username ? `users/${seg(a.username, "username")}/starred` : "user/starred", { page: a.page, per_page: a.per_page }),
  );
  gh("gh_star_repo", "Star a repository.", { owner, repo }, async (g, a) => {
    await g.request("PUT", `user/starred/${ownerRepo(a.owner, a.repo).slice("repos/".length)}`);
    return { status: "starred", repo: `${a.owner}/${a.repo}` };
  }, W);
  gh("gh_unstar_repo", "Unstar a repository.", { owner, repo }, async (g, a) => {
    await g.del(`user/starred/${ownerRepo(a.owner, a.repo).slice("repos/".length)}`);
    return { status: "unstarred", repo: `${a.owner}/${a.repo}` };
  }, W);
  gh("gh_get_tree", "Get a Git tree. recursive=true for full listing.", { owner, repo, sha: z.string().min(1).max(255), recursive: z.boolean().default(false) }, (g, a) =>
    g.get(`${ownerRepo(a.owner, a.repo)}/git/trees/${seg(a.sha, "sha")}`, a.recursive ? { recursive: 1 } : undefined),
  );

  // --- issues ---------------------------------------------------------------------
  gh("gh_get_issue", "Get issue details.", { owner, repo, issue_number: num }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/issues/${a.issue_number}`));
  gh(
    "gh_list_issues",
    "List issues.",
    { owner, repo, state: z.enum(["open", "closed", "all"]).default("open"), labels: z.string().max(500).default(""), sort: z.enum(["created", "updated", "comments"]).default("created"), direction: z.enum(["asc", "desc"]).default("desc"), page, per_page: perPage() },
    (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/issues`, { state: a.state, labels: a.labels, sort: a.sort, direction: a.direction, page: a.page, per_page: a.per_page }),
  );
  const issueBody = (a: { title?: string; body?: string; state?: string; labels?: string; assignees?: string }) => {
    const p: Record<string, unknown> = {};
    if (a.title) p.title = a.title;
    if (a.body) p.body = a.body;
    if (a.state) p.state = a.state;
    if (a.labels) p.labels = a.labels.split(",").map((s) => s.trim()).filter(Boolean);
    if (a.assignees) p.assignees = a.assignees.split(",").map((s) => s.trim()).filter(Boolean);
    return p;
  };
  gh(
    "gh_create_issue",
    "Create issue. labels/assignees: comma-separated.",
    { owner, repo, title: z.string().min(1).max(256), body: z.string().default(""), labels: z.string().default(""), assignees: z.string().default("") },
    (g, a) => g.post(`${ownerRepo(a.owner, a.repo)}/issues`, issueBody(a)),
    W,
  );
  gh(
    "gh_update_issue",
    "Update an issue.",
    { owner, repo, issue_number: num, title: z.string().max(256).default(""), body: z.string().default(""), state: z.enum(["", "open", "closed"]).default(""), labels: z.string().default(""), assignees: z.string().default("") },
    (g, a) => g.patch(`${ownerRepo(a.owner, a.repo)}/issues/${a.issue_number}`, issueBody(a)),
    W,
  );
  gh("gh_add_issue_comment", "Add a comment to an issue.", { owner, repo, issue_number: num, body: z.string().min(1) }, (g, a) =>
    g.post(`${ownerRepo(a.owner, a.repo)}/issues/${a.issue_number}/comments`, { body: a.body }), W,
  );
  gh(
    "gh_search_issues",
    "Search issues and PRs across GitHub.",
    { query: z.string().min(1).max(256), sort: z.string().max(32).default(""), order: z.enum(["asc", "desc"]).default("desc"), page, per_page: perPage() },
    (g, a) => g.get("search/issues", { q: a.query, sort: a.sort, order: a.order, page: a.page, per_page: a.per_page }),
  );

  // --- pull requests ------------------------------------------------------------------
  gh("gh_get_pr", "Get PR details.", { owner, repo, pull_number: num }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/pulls/${a.pull_number}`));
  gh(
    "gh_list_prs",
    "List pull requests.",
    { owner, repo, state: z.enum(["open", "closed", "all"]).default("open"), sort: z.enum(["created", "updated", "popularity", "long-running"]).default("created"), direction: z.enum(["asc", "desc"]).default("desc"), base: z.string().max(255).default(""), head: z.string().max(255).default(""), page, per_page: perPage() },
    (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/pulls`, { state: a.state, sort: a.sort, direction: a.direction, base: a.base, head: a.head, page: a.page, per_page: a.per_page }),
  );
  gh(
    "gh_create_pr",
    "Create a pull request.",
    { owner, repo, title: z.string().min(1).max(256), head: z.string().min(1).max(255), base: z.string().min(1).max(255), body: z.string().default(""), draft: z.boolean().default(false) },
    (g, a) => g.post(`${ownerRepo(a.owner, a.repo)}/pulls`, { title: a.title, head: a.head, base: a.base, body: a.body, draft: a.draft }),
    W,
  );
  gh(
    "gh_update_pr",
    "Update a PR.",
    { owner, repo, pull_number: num, title: z.string().max(256).default(""), body: z.string().default(""), state: z.enum(["", "open", "closed"]).default(""), base: z.string().max(255).default("") },
    (g, a) => {
      const p: Record<string, unknown> = {};
      if (a.title) p.title = a.title;
      if (a.body) p.body = a.body;
      if (a.state) p.state = a.state;
      if (a.base) p.base = a.base;
      return g.patch(`${ownerRepo(a.owner, a.repo)}/pulls/${a.pull_number}`, p);
    },
    W,
  );
  gh(
    "gh_merge_pr",
    "Merge a PR. merge_method: merge, squash, rebase.",
    { owner, repo, pull_number: num, merge_method: z.enum(["merge", "squash", "rebase"]).default("squash"), commit_title: z.string().default(""), commit_message: z.string().default("") },
    (g, a) => {
      const p: Record<string, unknown> = { merge_method: a.merge_method };
      if (a.commit_title) p.commit_title = a.commit_title;
      if (a.commit_message) p.commit_message = a.commit_message;
      return g.put(`${ownerRepo(a.owner, a.repo)}/pulls/${a.pull_number}/merge`, p);
    },
    D,
  );
  gh("gh_pr_files", "Get files changed in a PR.", { owner, repo, pull_number: num, page, per_page: perPage(100) }, (g, a) =>
    g.get(`${ownerRepo(a.owner, a.repo)}/pulls/${a.pull_number}/files`, { page: a.page, per_page: a.per_page }),
  );
  gh("gh_pr_reviews", "Get reviews on a PR.", { owner, repo, pull_number: num }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/pulls/${a.pull_number}/reviews`));
  gh("gh_pr_review_comments", "Get review comments on a PR.", { owner, repo, pull_number: num }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/pulls/${a.pull_number}/comments`));
  gh(
    "gh_create_pr_review",
    "Create PR review. event: APPROVE, REQUEST_CHANGES, COMMENT. comments: optional JSON array of review comments.",
    { owner, repo, pull_number: num, event: z.enum(["APPROVE", "REQUEST_CHANGES", "COMMENT"]), body: z.string().default(""), comments: z.string().default("") },
    (g, a) => {
      const p: Record<string, unknown> = { event: a.event };
      if (a.body) p.body = a.body;
      if (a.comments) p.comments = parseJsonArg(a.comments, "comments");
      return g.post(`${ownerRepo(a.owner, a.repo)}/pulls/${a.pull_number}/reviews`, p);
    },
    W,
  );
  gh("gh_update_pr_branch", "Update PR branch with latest from base.", { owner, repo, pull_number: num }, (g, a) => g.put(`${ownerRepo(a.owner, a.repo)}/pulls/${a.pull_number}/update-branch`), W);
  gh("gh_pr_status", "Get combined status checks and check runs for a PR's head commit.", { owner, repo, pull_number: num }, async (g, a) => {
    const base = ownerRepo(a.owner, a.repo);
    const pr = await g.get<{ head: { sha: string } }>(`${base}/pulls/${a.pull_number}`);
    const [status, checks] = await Promise.all([g.get(`${base}/commits/${seg(pr.head.sha)}/status`), g.get(`${base}/commits/${seg(pr.head.sha)}/check-runs`)]);
    return { head_sha: pr.head.sha, status, check_runs: checks };
  });

  // --- search ---------------------------------------------------------------------------
  gh("gh_search_code", "Search code across GitHub.", { query: z.string().min(1).max(256), page, per_page: perPage() }, (g, a) => g.get("search/code", { q: a.query, page: a.page, per_page: a.per_page }));
  gh(
    "gh_search_users",
    "Search GitHub users.",
    { query: z.string().min(1).max(256), sort: z.string().max(32).default(""), order: z.enum(["asc", "desc"]).default("desc"), page, per_page: perPage() },
    (g, a) => g.get("search/users", { q: a.query, sort: a.sort, order: a.order, page: a.page, per_page: a.per_page }),
  );
  gh("gh_search_orgs", "Search GitHub organizations.", { query: z.string().min(1).max(240), page, per_page: perPage() }, (g, a) => g.get("search/users", { q: `${a.query} type:org`, page: a.page, per_page: a.per_page }));

  // --- code scanning / secret scanning / dependabot ---------------------------------------
  const alertState = z.string().max(32).default("open");
  gh("gh_list_code_scanning", "List code scanning alerts.", { owner, repo, state: alertState, page }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/code-scanning/alerts`, { state: a.state, page: a.page }));
  gh("gh_get_code_scanning", "Get specific code scanning alert.", { owner, repo, alert_number: num }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/code-scanning/alerts/${a.alert_number}`));
  gh("gh_list_secret_scanning", "List secret scanning alerts.", { owner, repo, state: alertState, page }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/secret-scanning/alerts`, { state: a.state, page: a.page }));
  gh("gh_get_secret_scanning", "Get specific secret scanning alert.", { owner, repo, alert_number: num }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/secret-scanning/alerts/${a.alert_number}`));
  gh("gh_list_dependabot", "List Dependabot alerts.", { owner, repo, state: alertState, page }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/dependabot/alerts`, { state: a.state, page: a.page }));
  gh("gh_get_dependabot", "Get specific Dependabot alert.", { owner, repo, alert_number: num }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/dependabot/alerts/${a.alert_number}`));

  // --- notifications ---------------------------------------------------------------------------
  const threadId = z.string().regex(/^\d{1,20}$/, "thread_id must be numeric");
  gh("gh_list_notifications", "List notifications.", { all_notifs: z.boolean().default(false), page }, (g, a) => g.get("notifications", { all: a.all_notifs ? "true" : undefined, page: a.page }));
  gh("gh_get_notification", "Get notification thread.", { thread_id: threadId }, (g, a) => g.get(`notifications/threads/${a.thread_id}`));
  gh("gh_mark_notification_read", "Mark notification read.", { thread_id: threadId }, async (g, a) => {
    await g.patch(`notifications/threads/${a.thread_id}`);
    return { status: "read", thread_id: a.thread_id };
  }, W);
  gh("gh_mark_all_read", "Mark all notifications read.", {}, async (g) => {
    await g.put("notifications", { read: true });
    return { status: "all_read" };
  }, W);
  gh("gh_notification_sub", "Set notification subscription. ignored=true to mute.", { thread_id: threadId, ignored: z.boolean().default(false) }, (g, a) =>
    g.put(`notifications/threads/${a.thread_id}/subscription`, { ignored: a.ignored }), W,
  );
  gh("gh_repo_notification_sub", "Set repo notification subscription.", { owner, repo, ignored: z.boolean().default(false) }, (g, a) =>
    g.put(`${ownerRepo(a.owner, a.repo)}/subscription`, { subscribed: !a.ignored, ignored: a.ignored }), W,
  );

  // --- discussions (GraphQL) ------------------------------------------------------------------------
  gh("gh_list_discussions", "List discussions (GraphQL).", { owner, repo, per_page: perPage(10) }, async (g, a) => {
    ownerRepo(a.owner, a.repo);
    const d = await g.graphql<{ repository?: { discussions?: { nodes: unknown[] } } }>(
      "query($o:String!,$r:String!,$n:Int!){repository(owner:$o,name:$r){discussions(first:$n,orderBy:{field:UPDATED_AT,direction:DESC}){nodes{number title url author{login}createdAt category{name}answeredAt}}}}",
      { o: a.owner, r: a.repo, n: a.per_page },
    );
    return d.repository?.discussions?.nodes ?? [];
  });
  gh("gh_get_discussion", "Get discussion by number (GraphQL).", { owner, repo, number: num }, async (g, a) => {
    ownerRepo(a.owner, a.repo);
    const d = await g.graphql<{ repository?: { discussion?: unknown } }>(
      "query($o:String!,$r:String!,$n:Int!){repository(owner:$o,name:$r){discussion(number:$n){number title url body author{login}createdAt category{name}comments(first:20){nodes{body author{login}createdAt}}}}}",
      { o: a.owner, r: a.repo, n: a.number },
    );
    return d.repository?.discussion ?? {};
  });
  gh("gh_list_discussion_categories", "List discussion categories.", { owner, repo }, async (g, a) => {
    ownerRepo(a.owner, a.repo);
    const d = await g.graphql<{ repository?: { discussionCategories?: { nodes: unknown[] } } }>(
      "query($o:String!,$r:String!){repository(owner:$o,name:$r){discussionCategories(first:25){nodes{id name description emoji}}}}",
      { o: a.owner, r: a.repo },
    );
    return d.repository?.discussionCategories?.nodes ?? [];
  });

  // --- actions ------------------------------------------------------------------------------------------
  const workflowId = z.string().regex(/^[A-Za-z0-9_.-]{1,255}$/, "workflow_id is a numeric id or a workflow file name");
  gh(
    "gh_list_runs",
    "List workflow runs.",
    { owner, repo, workflow_id: z.union([workflowId, z.literal("")]).default(""), status: z.string().max(32).default(""), page, per_page: perPage(20) },
    (g, a) => {
      const base = ownerRepo(a.owner, a.repo);
      return g.get(a.workflow_id ? `${base}/actions/workflows/${seg(a.workflow_id)}/runs` : `${base}/actions/runs`, { status: a.status, page: a.page, per_page: a.per_page });
    },
  );
  gh("gh_get_run", "Get workflow run.", { owner, repo, run_id: num }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/actions/runs/${a.run_id}`));
  gh(
    "gh_trigger_workflow",
    "Trigger workflow dispatch. inputs: optional JSON object.",
    { owner, repo, workflow_id: workflowId, ref: z.string().min(1).max(255).default("main"), inputs: z.string().default("") },
    async (g, a) => {
      const body: Record<string, unknown> = { ref: a.ref };
      if (a.inputs) body.inputs = parseJsonArg(a.inputs, "inputs");
      await g.post(`${ownerRepo(a.owner, a.repo)}/actions/workflows/${seg(a.workflow_id)}/dispatches`, body);
      return { status: "triggered", workflow: a.workflow_id, ref: a.ref };
    },
    W,
  );
  gh("gh_get_job_logs", "Get workflow job logs (last 50,000 characters).", { owner, repo, job_id: num }, async (g, a) => {
    const r = await g.request<string>("GET", `${ownerRepo(a.owner, a.repo)}/actions/jobs/${a.job_id}/logs`, { raw: true, accept: "application/vnd.github+json" });
    const t = String(r.data);
    return t.length > 50000 ? { truncated: true, total_chars: t.length, tail: t.slice(-50000) } : t;
  });

  // --- advisories ------------------------------------------------------------------------------------------
  gh(
    "gh_list_global_advisories",
    "List global security advisories.",
    { ecosystem: z.string().max(32).default(""), severity: z.string().max(16).default(""), page, per_page: perPage(20) },
    (g, a) => g.get("advisories", { ecosystem: a.ecosystem, severity: a.severity, page: a.page, per_page: a.per_page }),
  );
  gh("gh_get_advisory", "Get global advisory by GHSA ID.", { ghsa_id: z.string().regex(/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/i, "expected a GHSA-xxxx-xxxx-xxxx id") }, (g, a) => g.get(`advisories/${a.ghsa_id}`));
  gh("gh_list_repo_advisories", "List repo security advisories.", { owner, repo, state: z.string().max(32).default(""), page }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/security-advisories`, { state: a.state, page: a.page }));

  // --- gists --------------------------------------------------------------------------------------------------
  const gistId = z.string().regex(/^[0-9a-f]{20,40}$/i, "gist_id is a hex id");
  gh("gh_list_gists", "List gists. Empty username = authenticated user.", { username: z.string().max(100).default(""), page, per_page: perPage() }, (g, a) =>
    g.get(a.username ? `users/${seg(a.username, "username")}/gists` : "gists", { page: a.page, per_page: a.per_page }),
  );
  gh("gh_get_gist", "Get a gist.", { gist_id: gistId }, (g, a) => g.get(`gists/${a.gist_id}`));
  gh("gh_create_gist", 'Create gist. files: JSON {"filename": {"content": "..."}}.', { files: z.string().min(2), description: z.string().default(""), public: z.boolean().default(false) }, (g, a) => {
    const body: Record<string, unknown> = { files: parseJsonArg(a.files, "files"), public: a.public };
    if (a.description) body.description = a.description;
    return g.post("gists", body);
  }, W);
  gh("gh_update_gist", 'Update gist. files: JSON {"filename": {"content": "..."}}.', { gist_id: gistId, files: z.string().min(2), description: z.string().default("") }, (g, a) => {
    const body: Record<string, unknown> = { files: parseJsonArg(a.files, "files") };
    if (a.description) body.description = a.description;
    return g.patch(`gists/${a.gist_id}`, body);
  }, D);

  // --- labels -----------------------------------------------------------------------------------------------------
  const color = z.string().regex(/^#?[0-9a-fA-F]{6}$|^$/, "color is 6 hex digits").default("");
  gh("gh_list_labels", "List labels.", { owner, repo, page, per_page: perPage(100) }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/labels`, { page: a.page, per_page: a.per_page }));
  gh("gh_get_label", "Get a label.", { owner, repo, name: z.string().min(1).max(100) }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/labels/${seg(a.name, "label name")}`));
  gh("gh_create_label", "Create label. color: hex without #.", { owner, repo, name: z.string().min(1).max(100), color, description: z.string().max(100).default("") }, (g, a) => {
    const body: Record<string, unknown> = { name: a.name };
    if (a.color) body.color = a.color.replace(/^#/, "");
    if (a.description) body.description = a.description;
    return g.post(`${ownerRepo(a.owner, a.repo)}/labels`, body);
  }, W);
  gh("gh_update_label", "Update a label.", { owner, repo, name: z.string().min(1).max(100), new_name: z.string().max(100).default(""), color, description: z.string().max(100).default("") }, (g, a) => {
    const body: Record<string, unknown> = {};
    if (a.new_name) body.new_name = a.new_name;
    if (a.color) body.color = a.color.replace(/^#/, "");
    if (a.description) body.description = a.description;
    return g.patch(`${ownerRepo(a.owner, a.repo)}/labels/${seg(a.name, "label name")}`, body);
  }, W);

  // --- projects v2 (GraphQL) ----------------------------------------------------------------------------------------
  gh("gh_list_projects", "List projects v2.", { owner, is_org: z.boolean().default(false), per_page: perPage(20) }, async (g, a) => {
    const t = a.is_org ? "organization" : "user";
    const d = await g.graphql<Record<string, { projectsV2?: { nodes: unknown[] } }>>(`query($o:String!,$n:Int!){${t}(login:$o){projectsV2(first:$n){nodes{id number title url closed}}}}`, { o: a.owner, n: a.per_page });
    return d[t]?.projectsV2?.nodes ?? [];
  });
  gh("gh_get_project", "Get project by number.", { project_number: num, owner, is_org: z.boolean().default(false) }, async (g, a) => {
    const t = a.is_org ? "organization" : "user";
    const d = await g.graphql<Record<string, { projectV2?: unknown }>>(
      `query($o:String!,$n:Int!){${t}(login:$o){projectV2(number:$n){id number title url closed shortDescription items(first:50){nodes{id content{...on Issue{title number}...on PullRequest{title number}...on DraftIssue{title}}}}}}}`,
      { o: a.owner, n: a.project_number },
    );
    return d[t]?.projectV2 ?? {};
  });

  // --- branch protection ----------------------------------------------------------------------------------------------
  const branch = z.string().min(1).max(255).default("main");
  gh(
    "gh_protect_branch",
    "Set branch protection rules.",
    { owner, repo, branch, require_pr: z.boolean().default(false), required_approvals: z.number().int().min(0).max(6).default(0), enforce_admins: z.boolean().default(true), allow_force_push: z.boolean().default(false), allow_deletions: z.boolean().default(false) },
    (g, a) =>
      g.put(`${ownerRepo(a.owner, a.repo)}/branches/${seg(a.branch, "branch")}/protection`, {
        enforce_admins: a.enforce_admins,
        required_status_checks: null,
        restrictions: null,
        allow_force_pushes: a.allow_force_push,
        allow_deletions: a.allow_deletions,
        required_pull_request_reviews: a.require_pr || a.required_approvals > 0 ? { required_approving_review_count: Math.max(a.required_approvals, 1), dismiss_stale_reviews: true } : null,
      }),
    D,
  );
  gh("gh_get_branch_protection", "Get branch protection rules.", { owner, repo, branch }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/branches/${seg(a.branch, "branch")}/protection`));
  gh("gh_remove_branch_protection", "Remove branch protection.", { owner, repo, branch }, async (g, a) => {
    await g.del(`${ownerRepo(a.owner, a.repo)}/branches/${seg(a.branch, "branch")}/protection`);
    return { status: "removed", branch: a.branch };
  }, D);

  // --- quick (daily-driver) aliases -------------------------------------------------------------------------------------
  gh(
    "ghq_push",
    'Push files atomically (create or update). THE daily-driver tool. files: JSON array of {"path": "...", "content": "..."}.',
    { owner, repo, branch: z.string().min(1).max(255), message: z.string().min(1), files: z.string().min(2) },
    (g, a) => g.pushFiles(ownerRepo(a.owner, a.repo), a.branch, parseJsonArg(a.files, "files"), a.message),
    D,
  );
  gh("ghq_get", "Get file contents + SHA from a repo.", { owner, repo, path: z.string().min(1).max(1024), ref: z.string().max(255).default("") }, async (g, a) =>
    decodeContents(await g.get(`${ownerRepo(a.owner, a.repo)}/contents/${filePath(a.path)}`, { ref: a.ref })),
  );
  gh("ghq_issue", "Create an issue. labels: comma-separated.", { owner, repo, title: z.string().min(1).max(256), body: z.string().default(""), labels: z.string().default("") }, (g, a) =>
    g.post(`${ownerRepo(a.owner, a.repo)}/issues`, issueBody(a)), W,
  );
  gh("ghq_issues", "List issues.", { owner, repo, state: z.enum(["open", "closed", "all"]).default("open"), page }, (g, a) => g.get(`${ownerRepo(a.owner, a.repo)}/issues`, { state: a.state, page: a.page, per_page: 30 }));
  gh("ghq_pr", "Create a pull request.", { owner, repo, title: z.string().min(1).max(256), head: z.string().min(1).max(255), base: z.string().min(1).max(255), body: z.string().default("") }, (g, a) =>
    g.post(`${ownerRepo(a.owner, a.repo)}/pulls`, { title: a.title, head: a.head, base: a.base, body: a.body }), W,
  );
  gh("ghq_protect", "Protect a branch (no force push, no delete, enforce on admins).", { owner, repo, branch }, (g, a) =>
    g.put(`${ownerRepo(a.owner, a.repo)}/branches/${seg(a.branch, "branch")}/protection`, {
      enforce_admins: true,
      required_status_checks: null,
      required_pull_request_reviews: null,
      restrictions: null,
      allow_force_pushes: false,
      allow_deletions: false,
    }), D,
  );

  // --- combo ------------------------------------------------------------------------------------------------------------
  gh(
    "combo_pr_review",
    "Fetch PR metadata, diff (first 5000 chars), issue comments and CI check runs in one call.",
    { owner, repo, pr: num },
    async (g, a) => {
      const base = ownerRepo(a.owner, a.repo);
      const strip = (o: unknown): unknown => {
        if (Array.isArray(o)) return o.map(strip);
        if (o && typeof o === "object") return Object.fromEntries(Object.entries(o).filter(([k]) => !k.endsWith("_url") && k !== "_links").map(([k, v]) => [k, strip(v)]));
        return o;
      };
      const pr = await g.get<{ head?: { sha?: string } }>(`${base}/pulls/${a.pr}`);
      const sha = pr.head?.sha ?? "";
      const safe = <T>(p: Promise<T>) => p.catch((e: Error) => ({ _fetch_error: e.message }));
      const [diff, comments, checks] = await Promise.all([
        safe(g.request<string>("GET", `${base}/pulls/${a.pr}`, { accept: "application/vnd.github.diff", raw: true }).then((r) => String(r.data))),
        safe(g.get(`${base}/issues/${a.pr}/comments`, { per_page: 20 })),
        safe(sha ? g.get(`${base}/commits/${seg(sha)}/check-runs`) : g.get(`${base}/pulls/${a.pr}/commits`)),
      ]);
      let diffText = typeof diff === "string" ? diff : JSON.stringify(diff);
      const truncated = diffText.length > 5000;
      if (truncated) diffText = diffText.slice(0, 5000) + `\n\n<<truncated — full diff is ${diffText.length} chars>>`;
      return { pr: strip(pr), diff: diffText, diff_truncated: truncated, comments: strip(comments), check_runs: strip(checks) };
    },
  );
}
