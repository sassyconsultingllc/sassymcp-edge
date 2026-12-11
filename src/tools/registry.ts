// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// One place every tool is registered through. The wrapper gives each tool the
// same envelope: per-user rate limit, timing + outcome accounting in the
// caller's UserHub, and error mapping that shows user-facing messages but
// never stack traces or internal detail.

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z, type ZodRawShape } from "zod";
import { fail, hubFor, UserError, type Env, type Props, type ToolResult } from "../lib/common";
import type { UserHub } from "../hub";

export type Group =
  | "core"
  | "memory"
  | "state"
  | "crosslink"
  | "coordination"
  | "github"
  | "web"
  | "utility"
  | "meta";

export interface ToolSpec<S extends ZodRawShape> {
  group: Group;
  description: string;
  input: S;
  /** true when the tool only reads (MCP readOnlyHint). */
  readOnly?: boolean;
  /** true when the tool can delete or overwrite data (MCP destructiveHint). */
  destructive?: boolean;
  /** true when the tool talks to the outside world (MCP openWorldHint). */
  openWorld?: boolean;
  handler: (args: z.infer<z.ZodObject<S>>) => Promise<ToolResult>;
}

interface Entry {
  name: string;
  group: Group;
  description: string;
  readOnly: boolean;
  destructive: boolean;
  schema: z.ZodObject<ZodRawShape>;
  run: (args: unknown) => Promise<ToolResult>;
}

export interface ToolContext {
  env: Env;
  props: () => Props;
  hub: () => DurableObjectStub<UserHub>;
  waitUntil: (p: Promise<unknown>) => void;
  selfHost?: string;
}

// UserHub throws "rejected: ..." for validation and "rate limit: ..." for throttling.
const HUB_MESSAGE = /^(rate limit:|rejected: )/;

export class Toolkit {
  readonly entries = new Map<string, Entry>();

  constructor(
    private server: McpServer,
    readonly ctx: ToolContext,
  ) {}

  static forSession(server: McpServer, env: Env, getProps: () => Props, waitUntil: (p: Promise<unknown>) => void, selfHost?: string): Toolkit {
    let stub: DurableObjectStub<UserHub> | null = null;
    return new Toolkit(server, {
      env,
      props: getProps,
      hub: () => (stub ??= hubFor(env, getProps().userId)),
      waitUntil,
      selfHost,
    });
  }

  def<S extends ZodRawShape>(name: string, spec: ToolSpec<S>): void {
    const schema = z.object(spec.input) as unknown as z.ZodObject<ZodRawShape>;
    const run = async (rawArgs: unknown): Promise<ToolResult> => {
      const started = Date.now();
      let ok = false;
      try {
        const limit = Math.max(10, parseInt(this.ctx.env.RATE_LIMIT_PER_MIN ?? "240", 10) || 240);
        await this.ctx.hub().admit(limit);
        const parsed = schema.safeParse(rawArgs ?? {});
        if (!parsed.success) return fail(`invalid arguments: ${parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ")}`);
        const res = await spec.handler(parsed.data as z.infer<z.ZodObject<S>>);
        ok = !res.isError;
        return res;
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        if (e instanceof UserError || HUB_MESSAGE.test(msg)) return fail(msg);
        if (e instanceof DOMException && (e.name === "TimeoutError" || e.name === "AbortError")) return fail("request timed out");
        console.error(`[tool:${name}]`, msg);
        return fail(`${name} failed: internal error`);
      } finally {
        const ms = Date.now() - started;
        this.ctx.waitUntil(
          this.ctx
            .hub()
            .recordCall(name, ms, ok)
            .catch(() => undefined),
        );
      }
    };
    this.entries.set(name, {
      name,
      group: spec.group,
      description: spec.description,
      readOnly: !!spec.readOnly,
      destructive: !!spec.destructive,
      schema,
      run,
    });
    this.server.registerTool(
      name,
      {
        description: spec.description,
        inputSchema: spec.input,
        annotations: {
          readOnlyHint: !!spec.readOnly,
          destructiveHint: !!spec.destructive,
          openWorldHint: !!spec.openWorld,
        },
      },
      // The SDK validates against inputSchema before this runs; run() validates
      // again so batch() and direct calls share one path.
      (async (args: unknown) => run(args)) as never,
    );
  }

  /** Invoke a registered tool by name (used by batch). */
  async call(name: string, args: unknown): Promise<ToolResult> {
    const e = this.entries.get(name);
    if (!e) return fail(`unknown tool: ${name}`);
    return e.run(args);
  }

  catalog(): { name: string; group: Group; readOnly: boolean; destructive: boolean; description: string }[] {
    return [...this.entries.values()].map(({ name, group, readOnly, destructive, description }) => ({ name, group, readOnly, destructive, description }));
  }
}
