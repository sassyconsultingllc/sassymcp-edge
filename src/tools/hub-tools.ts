// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// Memory, tool state, crosslink and coordination tools, ported from SassyMCP's
// memory, infrastructure (state_*), v020 (crosslink_*, peer_*) groups. Storage
// is the caller's UserHub Durable Object, so every session of the same user —
// Claude Code, claude.ai, a phone — sees the same memory and message queues.

import { z } from "zod";
import { csv, fail, json } from "../lib/common";
import { DEVICE_HANDOFF_CHANNEL, PEER_CHANNEL, TASK_HANDOFF_CHANNEL } from "../hub";
import type { Toolkit } from "./registry";

const priority = z.enum(["critical", "high", "normal", "low"]);

function newId(prefix: string): string {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
}

export function registerHubTools(tk: Toolkit): void {
  const hub = () => tk.ctx.hub();

  // --- memory ---------------------------------------------------------------------
  tk.def("memory_remember", {
    group: "memory",
    description:
      "Store a memory that persists across sessions and devices. key naming: task_<concept>_<project>_state, pattern_<concept>, blocker_<concept>_<project>, decision_<concept>. tags: comma-separated (e.g. task-active,tls). priority: critical, high, normal, low. Upserts on key.",
    input: { key: z.string().min(1).max(512), value: z.string().max(1024 * 1024), tags: z.string().max(1024).default(""), priority: priority.default("normal"), project: z.string().max(256).default("") },
    destructive: true,
    handler: async (a) => json(await hub().remember(a.key, a.value, csv(a.tags), a.priority, a.project)),
  });

  tk.def("memory_recall", {
    group: "memory",
    description: "Recall a specific memory by key.",
    input: { key: z.string().min(1).max(512) },
    readOnly: true,
    handler: async ({ key }) => {
      const m = await hub().recall(key);
      return m ? json({ found: true, memory: m, error: null }) : json({ found: false, memory: null, error: `No memory found for key: ${key}` });
    },
  });

  tk.def("memory_search", {
    group: "memory",
    description: "Search memories by text (full-text over keys, values, tags and projects), tags (all must match exactly), project, or priority. Newest first.",
    input: { query: z.string().max(500).default(""), tags: z.string().max(1024).default(""), project: z.string().max(256).default(""), priority: z.union([priority, z.literal("")]).default(""), limit: z.number().int().min(1).max(200).default(20) },
    readOnly: true,
    handler: async (a) => {
      const results = await hub().search(a.query, csv(a.tags), a.project, a.priority, a.limit);
      return json({ count: results.length, results });
    },
  });

  tk.def("memory_forget", {
    group: "memory",
    description: "Delete a memory. Use when information is no longer relevant.",
    input: { key: z.string().min(1).max(512) },
    destructive: true,
    handler: async ({ key }) => {
      const ok = await hub().forget(key);
      return json(ok ? { forgotten: true, key, error: null } : { forgotten: false, key, error: `No memory found for key: ${key}` });
    },
  });

  tk.def("memory_context", {
    group: "memory",
    description:
      "Load full context for session startup: critical and high-priority memories, active tasks, blockers, recent memories, patterns, recent milestones and pending task handoffs. Call at the START of every session.",
    input: { project: z.string().max(256).default("") },
    readOnly: true,
    handler: async ({ project }) => json(await hub().context(project)),
  });

  tk.def("memory_log", {
    group: "memory",
    description: 'Log a milestone event (e.g. "deployed v1.0", "merged PR #42").',
    input: { event: z.string().min(1).max(8192), project: z.string().max(256).default(""), tags: z.string().max(1024).default("") },
    handler: async (a) => {
      await hub().logMilestone(a.event, a.project, csv(a.tags));
      return json({ logged: a.event, project: a.project });
    },
  });

  tk.def("memory_milestones", {
    group: "memory",
    description: "View recent milestones, optionally filtered by project.",
    input: { project: z.string().max(256).default(""), limit: z.number().int().min(1).max(100).default(20) },
    readOnly: true,
    handler: async (a) => {
      const milestones = await hub().milestones(a.project, a.limit);
      return json({ count: milestones.length, milestones });
    },
  });

  tk.def("memory_handoff", {
    group: "memory",
    description:
      "Write a session handoff to BOTH memory (task_..._state, high priority, tags task-active,handoff) and the crosslink 'task-handoff' channel, and log a milestone. The next session resumes with memory_context and crosslink_recv. List fields are comma-separated.",
    input: {
      task: z.string().min(1).max(512),
      status: z.enum(["in-progress", "blocked", "needs-review", "paused", "completed"]).default("in-progress"),
      completed: z.string().default(""),
      next_steps: z.string().default(""),
      blockers: z.string().default(""),
      files_touched: z.string().default(""),
      project: z.string().max(256).default(""),
      context_notes: z.string().max(64 * 1024).default(""),
    },
    handler: async (a) => {
      const handoff = {
        task: a.task,
        status: a.status,
        completed: csv(a.completed),
        next_steps: csv(a.next_steps),
        blockers: csv(a.blockers),
        files_touched: csv(a.files_touched),
        project: a.project,
        context_notes: a.context_notes,
        timestamp: Date.now() / 1000,
      };
      const slug = a.task.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 40);
      const key = a.project ? `task_${slug}_${a.project}_state` : `task_${slug}_state`;
      const payload = JSON.stringify(handoff);
      await hub().remember(key, payload, ["task-active", "handoff"], "high", a.project);
      let crosslink_posted = true;
      try {
        await hub().post("memory", TASK_HANDOFF_CHANNEL, payload, 0);
      } catch {
        crosslink_posted = false;
      }
      await hub().logMilestone(`Handoff: ${a.task} (${a.status})`, a.project, ["handoff"]);
      return json({ handoff_saved: true, memory_key: key, crosslink_channel: TASK_HANDOFF_CHANNEL, crosslink_posted, next_session: "Call memory_context to resume." });
    },
  });

  tk.def("memory_stats", {
    group: "memory",
    description: "Memory system stats: total memories, by priority, projects, milestones, storage used.",
    input: {},
    readOnly: true,
    handler: async () => json(await hub().memoryStats()),
  });

  // --- tool state -------------------------------------------------------------------
  tk.def("state_set", {
    group: "state",
    description: "Persist any value for any tool across sessions (namespaced by tool_name).",
    input: { tool_name: z.string().min(1).max(256), key: z.string().min(1).max(512), value: z.string().max(1024 * 1024) },
    destructive: true,
    handler: async (a) => {
      await hub().stateSet(a.tool_name, a.key, a.value);
      return json({ saved: `${a.tool_name}.${a.key}` });
    },
  });

  tk.def("state_get", {
    group: "state",
    description: "Retrieve persistent state for a tool.",
    input: { tool_name: z.string().min(1).max(256), key: z.string().min(1).max(512) },
    readOnly: true,
    handler: async (a) => {
      const v = await hub().stateGet(a.tool_name, a.key);
      return json({ tool_name: a.tool_name, key: a.key, found: v !== null, value: v });
    },
  });

  tk.def("state_clear", {
    group: "state",
    description: "Clear state for one tool, or all tools when tool_name is empty. Irreversible: requires confirm='YES' (exact).",
    input: { tool_name: z.string().max(256).default(""), confirm: z.string().default("") },
    destructive: true,
    handler: async (a) => {
      if (a.confirm !== "YES") return fail(`Refused: clearing state for ${a.tool_name ? `tool '${a.tool_name}'` : "ALL tools"} is irreversible. Re-run with confirm='YES'.`);
      return json({ cleared: await hub().stateClear(a.tool_name), scope: a.tool_name || "all" });
    },
  });

  // --- crosslink ----------------------------------------------------------------------
  tk.def("crosslink_send", {
    group: "crosslink",
    description: "Send a message to your private crosslink queue, readable from any of your sessions or devices. ttl_seconds: auto-expire (0 = never).",
    input: { payload: z.string().min(1).max(256 * 1024), channel: z.string().min(1).max(256).default("default"), session_id: z.string().max(256).default(""), ttl_seconds: z.number().int().min(0).max(31536000).default(0) },
    handler: async (a) => json(await hub().post(a.session_id || newId("edge"), a.channel, a.payload, a.ttl_seconds)),
  });

  tk.def("crosslink_recv", {
    group: "crosslink",
    description: "Read messages from a crosslink channel, newest first. Marks them read for this session_id (read receipts are per reader).",
    input: { session_id: z.string().min(1).max(256).default("sassymcp"), channel: z.string().min(1).max(256).default("default"), limit: z.number().int().min(1).max(200).default(20), unread_only: z.boolean().default(true), since: z.string().max(64).default("") },
    handler: async (a) => {
      const messages = await hub().read(a.session_id, a.channel, a.limit, a.unread_only, a.since);
      return json({ messages, count: messages.length });
    },
  });

  tk.def("crosslink_register", {
    group: "crosslink",
    description: "Register (or refresh) a session. session_id is generated if empty; name/platform identify it on the board.",
    input: { session_id: z.string().max(256).default(""), name: z.string().max(256).default(""), platform: z.string().max(256).default("") },
    handler: async (a) => json(await hub().registerSession(a.session_id || newId("session"), a.name, a.platform)),
  });

  tk.def("crosslink_broadcast", {
    group: "crosslink",
    description: "Broadcast a message to every channel that has messages (or 'default' if none).",
    input: { payload: z.string().min(1).max(256 * 1024), session_id: z.string().min(1).max(256).default("sassymcp") },
    handler: async (a) => {
      const chans = (await hub().channels()).map((c) => c.channel).filter((c) => c !== PEER_CHANNEL);
      const targets = chans.length ? chans.slice(0, 50) : ["default"];
      const results: Record<string, unknown>[] = [];
      for (const ch of targets) results.push(await hub().post(a.session_id, ch, a.payload, 0));
      return json({ broadcast_to: targets, results });
    },
  });

  tk.def("crosslink_status", {
    group: "crosslink",
    description: "Crosslink status: total messages, channels with counts, registered sessions.",
    input: {},
    readOnly: true,
    handler: async () => json(await hub().crosslinkStatus()),
  });

  // --- coordination -------------------------------------------------------------------
  tk.def("peer_announce", {
    group: "coordination",
    description:
      "Announce/refresh this agent as a live peer (heartbeat). peer_id: stable id (generated if empty). capabilities: comma-separated. endpoint: optional URL. ttl_seconds: how long this heartbeat counts as alive (0 = board default).",
    input: { peer_id: z.string().max(256).default(""), name: z.string().max(256).default(""), platform: z.string().max(256).default(""), capabilities: z.string().max(2048).default(""), endpoint: z.string().max(2048).default(""), ttl_seconds: z.number().int().min(0).max(86400).default(0) },
    handler: async (a) => {
      const peer_id = a.peer_id || newId("peer");
      const payload = { peer_id, name: a.name, platform: a.platform, capabilities: csv(a.capabilities), endpoint: a.endpoint, ttl_seconds: a.ttl_seconds, announced_at: new Date().toISOString() };
      await hub().registerSession(peer_id, a.name, a.platform);
      const msg = await hub().post(peer_id, PEER_CHANNEL, JSON.stringify(payload), Math.max(a.ttl_seconds, 0) * 4 || 86400);
      return json({ announced: payload, message: msg });
    },
  });

  tk.def("peer_list", {
    group: "coordination",
    description: "List peers, newest heartbeat first. Peers with no heartbeat within stale_seconds are flagged alive=false.",
    input: { stale_seconds: z.number().int().min(10).max(86400).default(300) },
    readOnly: true,
    handler: async ({ stale_seconds }) => {
      const peers = await hub().peers(stale_seconds);
      return json({ peers, count: peers.length, alive: peers.filter((p) => p.alive).length });
    },
  });

  tk.def("peer_delegate", {
    group: "coordination",
    description: "Hand a task to ONE peer. The recipient reads it with crosslink_recv on the channel (default 'device-handoff') and acts on messages whose 'to' equals its peer_id.",
    input: { peer_id: z.string().min(1).max(256), task: z.string().min(1).max(8192), context: z.string().max(64 * 1024).default(""), next_steps: z.string().default(""), from_peer: z.string().max(256).default(""), channel: z.string().min(1).max(256).default(DEVICE_HANDOFF_CHANNEL) },
    handler: async (a) => {
      const from = a.from_peer || "edge";
      const payload = { to: a.peer_id, from, task: a.task, context: a.context, next_steps: csv(a.next_steps), delegated_at: new Date().toISOString() };
      const msg = await hub().post(from, a.channel, JSON.stringify(payload), 0);
      return json({ delegated: payload, channel: a.channel, message: msg });
    },
  });

  tk.def("coordination_board", {
    group: "coordination",
    description: "One-call coordination snapshot: live peers, channel activity, recent handoff timeline (device-handoff + task-handoff) and sessions. Does not mark anything read.",
    input: { stale_seconds: z.number().int().min(10).max(86400).default(300), handoff_limit: z.number().int().min(1).max(100).default(20) },
    readOnly: true,
    handler: async (a) => {
      const b = await hub().board(a.stale_seconds, a.handoff_limit);
      const parse = (p: string): unknown => {
        try {
          return JSON.parse(p);
        } catch {
          return p;
        }
      };
      return json({ ...b, handoffs: b.handoffs.map((h) => ({ ...h, payload: parse(h.payload) })) });
    },
  });
}
