// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// Meta tools (catalog, usage, batch, self-check, data purge) and the original
// edge tools (ping, KV memory_*, fetch_url), kept for compatibility.

import { z } from "zod";
import {
  decryptValue,
  ENC_PREFIX,
  encryptValue,
  fail,
  importMemoryKey,
  json,
  parseJsonArg,
  SERVER_NAME,
  SERVER_VERSION,
  text,
  UserError,
  type ToolResult,
} from "../lib/common";
import { decodeBody, safeFetch } from "../lib/net";
import type { Toolkit } from "./registry";

const memPrefix = (userId: string) => `mem:${userId}:`;

export function registerMeta(tk: Toolkit): void {
  const { env } = tk.ctx;
  const uid = () => tk.ctx.props().userId;

  tk.def("ping", {
    group: "core",
    description: "Health check. Confirms the edge MCP is alive and returns server time, version and the calling identity.",
    input: {},
    readOnly: true,
    handler: async () => text({ ok: true, server: SERVER_NAME, version: SERVER_VERSION, userId: uid(), time: new Date().toISOString() }),
  });

  tk.def("tool_catalog", {
    group: "meta",
    description: "List every tool on this server with its group and read-only/destructive flags. group filters to one group.",
    input: { group: z.string().max(32).default("") },
    readOnly: true,
    handler: async ({ group }) => {
      const all = tk.catalog().filter((t) => !group || t.group === group);
      const groups: Record<string, number> = {};
      for (const t of tk.catalog()) groups[t.group] = (groups[t.group] ?? 0) + 1;
      return json({ total: all.length, groups, tools: all.map(({ name, group: g, readOnly, destructive }) => ({ name, group: g, readOnly, destructive })) });
    },
  });

  tk.def("tool_usage", {
    group: "meta",
    description: "Your tool usage stats at the edge: calls, errors, average latency and last use per tool.",
    input: {},
    readOnly: true,
    handler: async () => json({ tools: await tk.ctx.hub().toolUsage() }),
  });

  tk.def("recent_tool_calls", {
    group: "meta",
    description: "Your most recent tool calls (name, time, latency, success). Arguments and results are never recorded.",
    input: { limit: z.number().int().min(1).max(500).default(50) },
    readOnly: true,
    handler: async ({ limit }) => json({ calls: await tk.ctx.hub().recentCalls(limit) }),
  });

  tk.def("batch", {
    group: "meta",
    description:
      'Run up to 50 tool calls concurrently. operations: JSON array of {"tool": "...", "args": {...}}. Every operation goes through the normal path (validation, rate limit, accounting). batch cannot be nested. max_concurrent 1-16 (default 5); timeout_seconds per operation (default 60); stop_on_error skips pending operations after the first failure. Results come back in request order.',
    input: {
      operations: z.string().min(2),
      max_concurrent: z.number().int().min(1).max(16).default(5),
      timeout_seconds: z.number().min(1).max(120).default(60),
      stop_on_error: z.boolean().default(false),
    },
    handler: async (a) => {
      const ops = parseJsonArg<{ tool: string; args?: unknown }[]>(a.operations, "operations");
      if (!Array.isArray(ops) || ops.length === 0) return fail("operations must be a non-empty JSON array");
      if (ops.length > 50) return fail("at most 50 operations");
      if (ops.some((o) => !o || typeof o.tool !== "string")) return fail("each operation needs a string 'tool'");
      if (ops.some((o) => o.tool === "batch")) return fail("batch cannot be nested");
      const results: Record<string, unknown>[] = new Array(ops.length);
      let stopped = false;
      let next = 0;
      const worker = async () => {
        for (;;) {
          const i = next++;
          if (i >= ops.length) return;
          const op = ops[i];
          if (stopped) {
            results[i] = { index: i, tool: op.tool, ok: false, skipped: true, error: "skipped after earlier failure" };
            continue;
          }
          const t0 = Date.now();
          let res: ToolResult;
          try {
            res = await Promise.race([
              tk.call(op.tool, op.args ?? {}),
              new Promise<ToolResult>((_, rej) => setTimeout(() => rej(new UserError(`timed out after ${a.timeout_seconds}s`)), a.timeout_seconds * 1000)),
            ]);
          } catch (e) {
            res = fail((e as Error).message);
          }
          const ok = !res.isError;
          const body = res.content.map((c) => c.text).join("\n");
          let parsed: unknown = body;
          try {
            parsed = JSON.parse(body);
          } catch {
            /* plain text */
          }
          results[i] = { index: i, tool: op.tool, ok, elapsed_ms: Date.now() - t0, result: ok ? parsed : null, error: ok ? null : parsed };
          if (!ok && a.stop_on_error) stopped = true;
        }
      };
      await Promise.all(Array.from({ length: Math.min(a.max_concurrent, ops.length) }, worker));
      return json({ count: results.length, ok: results.filter((r) => r.ok).length, results });
    },
  });

  tk.def("self_check", {
    group: "meta",
    description: "Server self-check: configured features (encryption key, owner GitHub token, provisioning), hub reachability, storage and tool count.",
    input: {},
    readOnly: true,
    handler: async () => {
      const t0 = Date.now();
      let hub: Record<string, unknown>;
      try {
        const s = await tk.ctx.hub().memoryStats();
        hub = { ok: true, ms: Date.now() - t0, full_text_search: s.full_text_search, storage_bytes: s.storage_bytes };
      } catch (e) {
        hub = { ok: false, error: (e as Error).message };
      }
      return json({
        server: SERVER_NAME,
        version: SERVER_VERSION,
        role: tk.ctx.props().role,
        tools: tk.catalog().length,
        encryption_at_rest: !!(await importMemoryKey(env)),
        owner_github_token: tk.ctx.props().role === "owner" ? !!env.GITHUB_TOKEN : undefined,
        provisioning_email: !!(env.RESEND_API_KEY && env.PROVISION_FROM),
        rate_limit_per_min: parseInt(env.RATE_LIMIT_PER_MIN ?? "240", 10) || 240,
        hub,
      });
    },
  });

  tk.def("purge_my_data", {
    group: "meta",
    description: "Permanently delete everything you have stored at the edge: hub memory, milestones, state, crosslink messages, sessions, stored GitHub token, call stats, and KV memory_* values. Irreversible: requires confirm='DELETE MY DATA'.",
    input: { confirm: z.string().default("") },
    destructive: true,
    handler: async ({ confirm }) => {
      if (confirm !== "DELETE MY DATA") return fail("Refused: this is irreversible. Re-run with confirm='DELETE MY DATA'.");
      await tk.ctx.hub().purgeAll();
      let kvDeleted = 0;
      for (const prefix of [memPrefix(uid()), `audit:${uid()}:`]) {
        let cursor: string | undefined;
        do {
          const page = await env.MEMORY.list({ prefix, cursor });
          await Promise.all(page.keys.map((k) => env.MEMORY.delete(k.name)));
          kvDeleted += page.keys.length;
          cursor = page.list_complete ? undefined : page.cursor;
        } while (cursor);
      }
      return json({ purged: true, kv_keys_deleted: kvDeleted });
    },
  });

  // --- original edge tools (kept for compatibility) ------------------------------------
  tk.def("memory_set", {
    group: "core",
    description: "Store a value in your private KV memory (AES-256-GCM encrypted at rest, isolated per user). Survives across sessions and devices. Optional TTL. For searchable, tagged memory use memory_remember.",
    input: { key: z.string().min(1).max(512), value: z.string().max(1024 * 1024), ttl_seconds: z.number().int().min(60).optional() },
    destructive: true,
    handler: async ({ key, value, ttl_seconds }) => {
      const k = await importMemoryKey(env);
      if (!k) return fail("MEMORY_ENC_KEY secret is not set (expects 64 hex chars / 32 bytes). Refusing to store plaintext.");
      await env.MEMORY.put(memPrefix(uid()) + key, await encryptValue(k, value), ttl_seconds ? { expirationTtl: ttl_seconds } : undefined);
      return text({ stored: key, encrypted: true, ttl_seconds: ttl_seconds ?? null });
    },
  });

  tk.def("memory_get", {
    group: "core",
    description: "Read a value from your private KV memory (decrypted transparently).",
    input: { key: z.string().min(1).max(512) },
    readOnly: true,
    handler: async ({ key }) => {
      const raw = await env.MEMORY.get(memPrefix(uid()) + key);
      if (raw === null) return text({ key, found: false });
      if (!raw.startsWith(ENC_PREFIX)) return text({ key, found: true, value: raw, encrypted: false });
      const k = await importMemoryKey(env);
      if (!k) return fail("MEMORY_ENC_KEY secret is not set; cannot decrypt.", { key, found: true });
      try {
        return text({ key, found: true, value: await decryptValue(k, raw) });
      } catch {
        return fail("Decryption failed: MEMORY_ENC_KEY does not match the key this value was written with.", { key, found: true });
      }
    },
  });

  tk.def("memory_list", {
    group: "core",
    description: "List the keys in your private KV memory, optionally filtered by prefix.",
    input: { prefix: z.string().max(512).optional() },
    readOnly: true,
    handler: async ({ prefix }) => {
      const base = memPrefix(uid());
      const keys: string[] = [];
      let cursor: string | undefined;
      do {
        const page = await env.MEMORY.list({ prefix: base + (prefix ?? ""), cursor });
        keys.push(...page.keys.map((k) => k.name.slice(base.length)));
        cursor = page.list_complete ? undefined : page.cursor;
      } while (cursor);
      return text({ count: keys.length, keys });
    },
  });

  tk.def("memory_delete", {
    group: "core",
    description: "Delete a key from your private KV memory.",
    input: { key: z.string().min(1).max(512) },
    destructive: true,
    handler: async ({ key }) => {
      await env.MEMORY.delete(memPrefix(uid()) + key);
      return text({ deleted: key });
    },
  });

  tk.def("fetch_url", {
    group: "core",
    description: "HTTP request executed from Cloudflare's edge. Returns status, headers and body text (capped at 256 KB). Public hosts only; redirects are re-validated hop by hop.",
    input: {
      url: z.url(),
      method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]).default("GET"),
      headers: z.record(z.string(), z.string()).optional(),
      body: z.string().optional(),
    },
    openWorld: true,
    handler: async ({ url, method, headers, body }) => {
      const r = await safeFetch(url, { method, headers, body, selfHost: tk.ctx.selfHost });
      return text({ status: r.status, statusText: r.statusText, headers: r.headers, body: decodeBody(r.body), truncated: r.truncated, final_url: r.url, redirects: r.redirects });
    },
  });
}
