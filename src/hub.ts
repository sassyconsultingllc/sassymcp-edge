// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// UserHub: one SQLite-backed Durable Object per user (idFromName("user:<id>")).
// MCP sessions are separate Durable Objects, so anything that must outlive a
// session or be shared between a user's sessions (memory, milestones, tool
// state, crosslink messages, peers, call stats, encrypted secrets) lives here.
// Tenancy is structural: a stub is only ever obtained for the caller's own
// userId, and nothing in this class accepts a userId argument.

import { DurableObject } from "cloudflare:workers";

export const PEER_CHANNEL = "peer-announce";
export const DEVICE_HANDOFF_CHANNEL = "device-handoff";
export const TASK_HANDOFF_CHANNEL = "task-handoff";

const MAX_KEY = 512;
const MAX_SHORT = 256;
const MAX_VALUE = 1024 * 1024; // memory value / state value
const MAX_PAYLOAD = 256 * 1024; // crosslink payload
const MAX_MEMORIES = 50000;
const MAX_MESSAGES = 20000;
const MAX_CALL_ROWS = 5000;

export interface MemoryRecord {
  key: string;
  value: string;
  tags: string;
  priority: string;
  project: string;
  created_at: number;
  updated_at: number;
  access_count: number;
}

export interface Milestone {
  id: number;
  event: string;
  project: string;
  tags: string;
  timestamp: number;
}

export interface Message {
  id: number;
  session_id: string;
  channel: string;
  payload: string;
  created_at: string;
  ttl_seconds: number;
}

export interface SessionRow {
  session_id: string;
  name: string;
  platform: string;
  last_seen: string;
  created_at: string;
}

export interface PeerInfo {
  peer_id: string;
  name: string;
  platform: string;
  capabilities: string[];
  endpoint: string;
  last_seen: string;
  age_seconds: number;
  alive: boolean;
}

export interface ChannelInfo {
  channel: string;
  messages: number;
  last: string;
}

export interface MemoryStats {
  total_memories: number;
  by_priority: Record<string, number>;
  milestones: number;
  projects: string[];
  full_text_search: boolean;
  storage_bytes: number;
}

export interface HandoffEntry {
  id: number;
  channel: string;
  from: string;
  created_at: string;
  payload: string;
}

export interface MemoryContext {
  critical: MemoryRecord[];
  high_priority: MemoryRecord[];
  active_tasks: MemoryRecord[];
  blockers: MemoryRecord[];
  recent_memories: MemoryRecord[];
  patterns: MemoryRecord[];
  milestones: Milestone[];
  pending_handoffs: { id: number; created_at: string; payload: string }[];
}

export interface Board {
  peers: PeerInfo[];
  alive: number;
  channels: ChannelInfo[];
  handoffs: HandoffEntry[];
  sessions: SessionRow[];
  generated_at: string;
}

export class HubError extends Error {}

function check(cond: boolean, msg: string): void {
  if (!cond) throw new HubError(`rejected: ${msg}`);
}

function bytes(s: string): number {
  return new TextEncoder().encode(s).byteLength;
}

function likeEscape(s: string): string {
  return s.replace(/[\\%_]/g, (c) => "\\" + c);
}

function rows<T>(cursor: SqlStorageCursor<Record<string, SqlStorageValue>>): T[] {
  return cursor.toArray() as unknown as T[];
}

const PRIORITIES = new Set(["critical", "high", "normal", "low"]);

export class UserHub extends DurableObject {
  private sql: SqlStorage;
  private fts = false;
  private window = { start: 0, count: 0 };

  constructor(ctx: DurableObjectState, env: unknown) {
    super(ctx, env as never);
    this.sql = ctx.storage.sql;
    ctx.blockConcurrencyWhile(async () => this.migrate());
  }

  private migrate(): void {
    const s = this.sql;
    s.exec(`CREATE TABLE IF NOT EXISTS memories (
      key TEXT PRIMARY KEY, value TEXT NOT NULL, tags TEXT NOT NULL DEFAULT '',
      priority TEXT NOT NULL DEFAULT 'normal', project TEXT NOT NULL DEFAULT '',
      created_at REAL NOT NULL, updated_at REAL NOT NULL, access_count INTEGER NOT NULL DEFAULT 0)`);
    s.exec(`CREATE INDEX IF NOT EXISTS idx_mem_updated ON memories(updated_at)`);
    s.exec(`CREATE TABLE IF NOT EXISTS milestones (
      id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, project TEXT NOT NULL DEFAULT '',
      tags TEXT NOT NULL DEFAULT '', timestamp REAL NOT NULL)`);
    s.exec(`CREATE TABLE IF NOT EXISTS state (
      tool TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, updated_at REAL NOT NULL,
      PRIMARY KEY (tool, key))`);
    s.exec(`CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, channel TEXT NOT NULL,
      payload TEXT NOT NULL, created_at TEXT NOT NULL, ttl_seconds INTEGER NOT NULL DEFAULT 0,
      expires_at REAL)`);
    s.exec(`CREATE INDEX IF NOT EXISTS idx_msg_chan ON messages(channel, id)`);
    s.exec(`CREATE TABLE IF NOT EXISTS reads (message_id INTEGER NOT NULL, reader TEXT NOT NULL,
      PRIMARY KEY (message_id, reader))`);
    s.exec(`CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '',
      platform TEXT NOT NULL DEFAULT '', last_seen TEXT NOT NULL, created_at TEXT NOT NULL)`);
    s.exec(`CREATE TABLE IF NOT EXISTS calls (id INTEGER PRIMARY KEY AUTOINCREMENT, tool TEXT NOT NULL,
      ts REAL NOT NULL, ms INTEGER NOT NULL, ok INTEGER NOT NULL)`);
    s.exec(`CREATE TABLE IF NOT EXISTS secrets (name TEXT PRIMARY KEY, blob TEXT NOT NULL, updated_at REAL NOT NULL)`);
    try {
      s.exec(`CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(key, value, tags, project, tokenize='unicode61')`);
      this.fts = true;
    } catch {
      this.fts = false;
    }
  }

  // --- rate limiting + call accounting --------------------------------------
  /** Fixed one-minute window. Returns remaining calls, or throws when exhausted. */
  async admit(limitPerMinute: number): Promise<number> {
    const now = Date.now();
    if (now - this.window.start >= 60000) this.window = { start: now, count: 0 };
    this.window.count++;
    if (this.window.count > limitPerMinute) {
      const retry = Math.ceil((this.window.start + 60000 - now) / 1000);
      throw new HubError(`rate limit: ${limitPerMinute} tool calls per minute exceeded; retry in ${retry}s`);
    }
    return limitPerMinute - this.window.count;
  }

  async recordCall(tool: string, ms: number, ok: boolean): Promise<void> {
    const s = this.sql;
    s.exec(`INSERT INTO calls (tool, ts, ms, ok) VALUES (?, ?, ?, ?)`, tool.slice(0, 128), Date.now(), Math.round(ms), ok ? 1 : 0);
    s.exec(`DELETE FROM calls WHERE id <= (SELECT MAX(id) FROM calls) - ?`, MAX_CALL_ROWS);
  }

  async toolUsage(): Promise<{ tool: string; calls: number; errors: number; avg_ms: number; last_used: string }[]> {
    return rows<{ tool: string; calls: number; errors: number; avg_ms: number; last: number }>(
      this.sql.exec(`SELECT tool, COUNT(*) AS calls, SUM(1 - ok) AS errors, CAST(AVG(ms) AS INTEGER) AS avg_ms, MAX(ts) AS last
                     FROM calls GROUP BY tool ORDER BY calls DESC`),
    ).map((r) => ({ tool: r.tool, calls: r.calls, errors: r.errors, avg_ms: r.avg_ms, last_used: new Date(r.last).toISOString() }));
  }

  async recentCalls(limit: number): Promise<{ tool: string; at: string; ms: number; ok: boolean }[]> {
    return rows<{ tool: string; ts: number; ms: number; ok: number }>(
      this.sql.exec(`SELECT tool, ts, ms, ok FROM calls ORDER BY id DESC LIMIT ?`, Math.min(Math.max(limit, 1), 500)),
    ).map((r) => ({ tool: r.tool, at: new Date(r.ts).toISOString(), ms: r.ms, ok: !!r.ok }));
  }

  // --- memory ---------------------------------------------------------------
  private ftsSync(key: string, rec: MemoryRecord | null): void {
    if (!this.fts) return;
    this.sql.exec(`DELETE FROM memories_fts WHERE key = ?`, key);
    if (rec) this.sql.exec(`INSERT INTO memories_fts (key, value, tags, project) VALUES (?, ?, ?, ?)`, rec.key, rec.value, rec.tags, rec.project);
  }

  async remember(key: string, value: string, tags: string[], priority: string, project: string): Promise<{ key: string; action: string }> {
    check(key.length > 0 && bytes(key) <= MAX_KEY, `key must be 1..${MAX_KEY} bytes`);
    check(bytes(value) <= MAX_VALUE, `value exceeds ${MAX_VALUE} bytes`);
    check(PRIORITIES.has(priority), `priority must be one of ${[...PRIORITIES].join(", ")}`);
    const tagStr = tags.join(",");
    check(bytes(tagStr) <= MAX_SHORT * 4 && bytes(project) <= MAX_SHORT, "tags/project too long");
    const now = Date.now() / 1000;
    const existing = this.sql.exec(`SELECT created_at, access_count FROM memories WHERE key = ?`, key).toArray()[0];
    if (!existing) {
      const count = this.sql.exec(`SELECT COUNT(*) AS n FROM memories`).one().n as number;
      check(count < MAX_MEMORIES, `memory is full (${MAX_MEMORIES} entries); forget something first`);
    }
    this.sql.exec(
      `INSERT INTO memories (key, value, tags, priority, project, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, tags = excluded.tags, priority = excluded.priority,
         project = excluded.project, updated_at = excluded.updated_at`,
      key, value, tagStr, priority, project, now, now,
    );
    this.ftsSync(key, { key, value, tags: tagStr, priority, project, created_at: now, updated_at: now, access_count: 0 });
    return { key, action: existing ? "updated" : "created" };
  }

  async recall(key: string): Promise<MemoryRecord | null> {
    const r = rows<MemoryRecord>(this.sql.exec(`SELECT * FROM memories WHERE key = ?`, key))[0];
    if (!r) return null;
    this.sql.exec(`UPDATE memories SET access_count = access_count + 1 WHERE key = ?`, key);
    return { ...r, access_count: r.access_count + 1 };
  }

  async search(query: string, tags: string[], project: string, priority: string, limit: number): Promise<MemoryRecord[]> {
    const lim = Math.min(Math.max(limit || 20, 1), 200);
    const where: string[] = [];
    const params: SqlStorageValue[] = [];
    let from = "memories m";
    if (query) {
      if (this.fts) {
        // Quote every term so user text is data, never FTS syntax.
        const terms = query.match(/[\p{L}\p{N}_\-.]+/gu) ?? [];
        if (terms.length) {
          from = "memories m JOIN memories_fts f ON f.key = m.key";
          where.push("memories_fts MATCH ?");
          params.push(terms.map((t) => `"${t.replace(/"/g, '""')}"*`).join(" "));
        } else {
          where.push("(m.key LIKE ? ESCAPE '\\' OR m.value LIKE ? ESCAPE '\\')");
          params.push(`%${likeEscape(query)}%`, `%${likeEscape(query)}%`);
        }
      } else {
        where.push("(m.key LIKE ? ESCAPE '\\' OR m.value LIKE ? ESCAPE '\\')");
        params.push(`%${likeEscape(query)}%`, `%${likeEscape(query)}%`);
      }
    }
    for (const t of tags) {
      // exact tag membership in the comma list
      where.push("(',' || m.tags || ',') LIKE ? ESCAPE '\\'");
      params.push(`%,${likeEscape(t)},%`);
    }
    if (project) {
      where.push("m.project LIKE ? ESCAPE '\\'");
      params.push(`%${likeEscape(project)}%`);
    }
    if (priority) {
      where.push("m.priority = ?");
      params.push(priority);
    }
    const sql = `SELECT m.* FROM ${from} ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY m.updated_at DESC LIMIT ?`;
    return rows<MemoryRecord>(this.sql.exec(sql, ...params, lim));
  }

  async forget(key: string): Promise<boolean> {
    const n = this.sql.exec(`DELETE FROM memories WHERE key = ?`, key).rowsWritten;
    this.ftsSync(key, null);
    return n > 0;
  }

  async logMilestone(event: string, project: string, tags: string[]): Promise<void> {
    check(event.length > 0 && bytes(event) <= 8192, "event must be 1..8192 bytes");
    this.sql.exec(`INSERT INTO milestones (event, project, tags, timestamp) VALUES (?, ?, ?, ?)`, event, project, tags.join(","), Date.now() / 1000);
    this.sql.exec(`DELETE FROM milestones WHERE id <= (SELECT MAX(id) FROM milestones) - ?`, 10000);
  }

  async milestones(project: string, limit: number): Promise<Milestone[]> {
    const lim = Math.min(Math.max(limit || 20, 1), 100);
    if (project)
      return rows<Milestone>(this.sql.exec(`SELECT * FROM milestones WHERE project LIKE ? ESCAPE '\\' ORDER BY id DESC LIMIT ?`, `%${likeEscape(project)}%`, lim));
    return rows<Milestone>(this.sql.exec(`SELECT * FROM milestones ORDER BY id DESC LIMIT ?`, lim));
  }

  async context(project: string): Promise<MemoryContext> {
    return {
      critical: await this.search("", [], project, "critical", 10),
      high_priority: await this.search("", [], project, "high", 10),
      active_tasks: await this.search("", ["task-active"], project, "", 10),
      blockers: await this.search("", ["blocker"], project, "", 10),
      recent_memories: await this.search("", [], project, "", 10),
      patterns: await this.search("", ["pattern"], "", "", 10),
      milestones: await this.milestones(project, 5),
      pending_handoffs: (await this.peek(TASK_HANDOFF_CHANNEL, 5)).map((m) => ({ id: m.id, created_at: m.created_at, payload: m.payload })),
    };
  }

  async memoryStats(): Promise<MemoryStats> {
    const total = this.sql.exec(`SELECT COUNT(*) AS n FROM memories`).one().n as number;
    const byPriority: Record<string, number> = Object.fromEntries(
      this.sql.exec(`SELECT priority, COUNT(*) AS n FROM memories GROUP BY priority`).toArray().map((r) => [String(r.priority), Number(r.n)]),
    );
    const milestones = this.sql.exec(`SELECT COUNT(*) AS n FROM milestones`).one().n as number;
    const projects = this.sql.exec(`SELECT DISTINCT project FROM memories WHERE project != '' ORDER BY project`).toArray().map((r) => String(r.project));
    return { total_memories: total, by_priority: byPriority, milestones, projects, full_text_search: this.fts, storage_bytes: this.sql.databaseSize };
  }

  // --- tool state -------------------------------------------------------------
  async stateSet(tool: string, key: string, value: string): Promise<void> {
    check(tool.length > 0 && bytes(tool) <= MAX_SHORT && key.length > 0 && bytes(key) <= MAX_KEY, "tool/key length out of range");
    check(bytes(value) <= MAX_VALUE, `value exceeds ${MAX_VALUE} bytes`);
    this.sql.exec(
      `INSERT INTO state (tool, key, value, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(tool, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      tool, key, value, Date.now() / 1000,
    );
  }

  async stateGet(tool: string, key: string): Promise<string | null> {
    const r = this.sql.exec(`SELECT value FROM state WHERE tool = ? AND key = ?`, tool, key).toArray()[0];
    return r ? (r.value as string) : null;
  }

  async stateClear(tool: string): Promise<number> {
    return tool ? this.sql.exec(`DELETE FROM state WHERE tool = ?`, tool).rowsWritten : this.sql.exec(`DELETE FROM state`).rowsWritten;
  }

  // --- crosslink --------------------------------------------------------------
  private expire(): void {
    this.sql.exec(`DELETE FROM reads WHERE message_id IN (SELECT id FROM messages WHERE expires_at IS NOT NULL AND expires_at < ?)`, Date.now());
    this.sql.exec(`DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at < ?`, Date.now());
  }

  async post(sessionId: string, channel: string, payload: string, ttlSeconds: number): Promise<Record<string, unknown>> {
    check(sessionId.length > 0 && bytes(sessionId) <= MAX_SHORT, `session_id must be 1..${MAX_SHORT} bytes`);
    check(channel.length > 0 && bytes(channel) <= MAX_SHORT, `channel must be 1..${MAX_SHORT} bytes`);
    check(bytes(payload) <= MAX_PAYLOAD, `payload exceeds ${MAX_PAYLOAD} bytes; split it or use state_set`);
    const ttl = Math.max(0, Math.min(ttlSeconds || 0, 365 * 86400));
    this.expire();
    const now = new Date();
    const r = this.sql
      .exec(
        `INSERT INTO messages (session_id, channel, payload, created_at, ttl_seconds, expires_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING id`,
        sessionId, channel, payload, now.toISOString(), ttl, ttl ? now.getTime() + ttl * 1000 : null,
      )
      .one();
    const overflow = this.sql.exec(`SELECT MAX(id) - ? AS cut FROM messages`, MAX_MESSAGES).one().cut as number | null;
    if (overflow && overflow > 0) {
      this.sql.exec(`DELETE FROM reads WHERE message_id <= ?`, overflow);
      this.sql.exec(`DELETE FROM messages WHERE id <= ?`, overflow);
    }
    return { id: r.id, session_id: sessionId, channel, created_at: now.toISOString(), ttl_seconds: ttl };
  }

  /** Read and mark read for `reader`. Read receipts are exact per reader (no substring matching). */
  async read(reader: string, channel: string, limit: number, unreadOnly: boolean, sinceIso: string): Promise<Message[]> {
    check(reader.length > 0 && bytes(reader) <= MAX_SHORT, "session_id required");
    this.expire();
    const lim = Math.min(Math.max(limit || 20, 1), 200);
    const params: SqlStorageValue[] = [channel];
    let q = `SELECT id, session_id, channel, payload, created_at, ttl_seconds FROM messages m WHERE channel = ?`;
    if (unreadOnly) {
      q += ` AND NOT EXISTS (SELECT 1 FROM reads r WHERE r.message_id = m.id AND r.reader = ?)`;
      params.push(reader);
    }
    if (sinceIso) {
      q += ` AND created_at > ?`;
      params.push(sinceIso);
    }
    q += ` ORDER BY id DESC LIMIT ?`;
    const msgs = rows<Message>(this.sql.exec(q, ...params, lim));
    for (const m of msgs) this.sql.exec(`INSERT OR IGNORE INTO reads (message_id, reader) VALUES (?, ?)`, m.id, reader);
    return msgs;
  }

  /** Read without marking (dashboards, context). */
  async peek(channel: string, limit: number): Promise<Message[]> {
    this.expire();
    return rows<Message>(
      this.sql.exec(`SELECT id, session_id, channel, payload, created_at, ttl_seconds FROM messages WHERE channel = ? ORDER BY id DESC LIMIT ?`, channel, Math.min(Math.max(limit, 1), 500)),
    );
  }

  async channels(): Promise<ChannelInfo[]> {
    this.expire();
    return rows(this.sql.exec(`SELECT channel, COUNT(*) AS messages, MAX(created_at) AS last FROM messages GROUP BY channel ORDER BY last DESC`));
  }

  async registerSession(sessionId: string, name: string, platform: string): Promise<SessionRow> {
    check(sessionId.length > 0 && bytes(sessionId) <= MAX_SHORT && bytes(name) <= MAX_SHORT && bytes(platform) <= MAX_SHORT, "session fields too long");
    const now = new Date().toISOString();
    this.sql.exec(
      `INSERT INTO sessions (session_id, name, platform, last_seen, created_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(session_id) DO UPDATE SET last_seen = excluded.last_seen,
         name = CASE WHEN excluded.name != '' THEN excluded.name ELSE sessions.name END,
         platform = CASE WHEN excluded.platform != '' THEN excluded.platform ELSE sessions.platform END`,
      sessionId, name, platform, now, now,
    );
    this.sql.exec(`DELETE FROM sessions WHERE session_id NOT IN (SELECT session_id FROM sessions ORDER BY last_seen DESC LIMIT 1000)`);
    return rows<SessionRow>(this.sql.exec(`SELECT * FROM sessions WHERE session_id = ?`, sessionId))[0];
  }

  async sessions(): Promise<SessionRow[]> {
    return rows<SessionRow>(this.sql.exec(`SELECT * FROM sessions ORDER BY last_seen DESC LIMIT 200`));
  }

  async crosslinkStatus(): Promise<{ total_messages: number; channels: ChannelInfo[]; sessions: SessionRow[] }> {
    this.expire();
    return {
      total_messages: this.sql.exec(`SELECT COUNT(*) AS n FROM messages`).one().n as number,
      channels: await this.channels(),
      sessions: await this.sessions(),
    };
  }

  // --- peers ------------------------------------------------------------------
  async peers(staleSeconds: number): Promise<PeerInfo[]> {
    const msgs = await this.peek(PEER_CHANNEL, 500);
    const seen = new Map<string, PeerInfo>();
    for (const m of msgs) {
      let data: Record<string, unknown> = {};
      try {
        data = JSON.parse(m.payload);
      } catch {
        /* non-JSON announce */
      }
      const pid = String(data.peer_id || m.session_id);
      if (seen.has(pid)) continue;
      const age = (Date.now() - Date.parse(m.created_at)) / 1000;
      const ttl = Number(data.ttl_seconds) || 0;
      seen.set(pid, {
        peer_id: pid,
        name: String(data.name ?? ""),
        platform: String(data.platform ?? ""),
        capabilities: Array.isArray(data.capabilities) ? data.capabilities.map(String) : [],
        endpoint: String(data.endpoint ?? ""),
        last_seen: m.created_at,
        age_seconds: Math.round(age),
        alive: age <= (ttl > 0 ? ttl : staleSeconds),
      });
    }
    return [...seen.values()];
  }

  async board(staleSeconds: number, handoffLimit: number): Promise<Board> {
    const lim = Math.min(Math.max(handoffLimit, 1), 100);
    const handoffs = [...(await this.peek(DEVICE_HANDOFF_CHANNEL, lim)), ...(await this.peek(TASK_HANDOFF_CHANNEL, lim))]
      .sort((a, b) => b.id - a.id)
      .slice(0, lim)
      .map((m) => ({ id: m.id, channel: m.channel, from: m.session_id, created_at: m.created_at, payload: m.payload }));
    const peers = await this.peers(staleSeconds);
    return {
      peers,
      alive: peers.filter((p) => p.alive).length,
      channels: await this.channels(),
      handoffs,
      sessions: await this.sessions(),
      generated_at: new Date().toISOString(),
    };
  }

  // --- secrets (ciphertext only; encryption happens in the Worker) -------------
  async secretPut(name: string, blob: string): Promise<void> {
    check(/^[a-z0-9_.-]{1,64}$/.test(name), "bad secret name");
    check(blob.startsWith("enc1:") && blob.length < 16384, "secret must be an enc1: ciphertext");
    this.sql.exec(
      `INSERT INTO secrets (name, blob, updated_at) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET blob = excluded.blob, updated_at = excluded.updated_at`,
      name, blob, Date.now(),
    );
  }

  async secretGet(name: string): Promise<string | null> {
    const r = this.sql.exec(`SELECT blob FROM secrets WHERE name = ?`, name).toArray()[0];
    return r ? (r.blob as string) : null;
  }

  async secretDelete(name: string): Promise<boolean> {
    return this.sql.exec(`DELETE FROM secrets WHERE name = ?`, name).rowsWritten > 0;
  }

  /** Erase everything this user stored at the edge. */
  async purgeAll(): Promise<void> {
    await this.ctx.storage.deleteAll();
    this.migrate();
  }
}
