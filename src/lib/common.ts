// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// Shared types and primitives: environment bindings, identity props, MCP
// result helpers, and the crypto helpers used for encryption at rest.

import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import type { UserHub } from "../hub";

export const SERVER_NAME = "sassymcp-edge";
export const SERVER_VERSION = "2.0.0";

export interface Env {
  MEMORY: KVNamespace;
  OAUTH_KV: KVNamespace;
  MCP_OBJECT: DurableObjectNamespace;
  USER_HUB: DurableObjectNamespace<UserHub>;
  DOWNLOADS: R2Bucket; // R2 bucket holding the latest SassyMCP installer
  MCP_AUTH_TOKEN?: string; // owner bearer (maps to userId "owner")
  MEMORY_ENC_KEY?: string; // 64 hex chars / 32 bytes, AES-256-GCM at rest
  GITHUB_TOKEN?: string; // optional: owner-only GitHub token (Worker secret)
  OAUTH_PROVIDER: OAuthHelpers;
  // --- provisioning (multi-tenant) ---
  RESEND_API_KEY?: string;
  PROVISION_FROM?: string;
  PUBLIC_BASE_URL?: string;
  TOKEN_TTL_DAYS?: string;
  MAX_USERS?: string;
  ALLOWLIST_ONLY?: string;
  RATE_LIMIT_PER_MIN?: string; // per-user tool calls per minute, default "240"
}

// Identity attached to every authenticated request (ctx.props / this.props).
export type Props = { userId: string; email: string; role: "owner" | "user" };

export type ToolResult = {
  content: { type: "text"; text: string }[];
  isError?: boolean;
};

/** Pretty JSON result (legacy tools keep this shape). */
export function text(data: unknown): ToolResult {
  return {
    content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data, null, 2) }],
  };
}

/** Compact JSON result: same data, fewer context tokens. */
export function json(data: unknown): ToolResult {
  return {
    content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data) }],
  };
}

/** Tool-level error. isError lets clients distinguish failures from data. */
export function fail(message: string, extra?: Record<string, unknown>): ToolResult {
  return { content: [{ type: "text", text: JSON.stringify({ error: message, ...extra }) }], isError: true };
}

// --- bytes / encoding -------------------------------------------------------
export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToB64(buf: ArrayBuffer | Uint8Array): string {
  const u = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
}

export function b64ToBytes(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

export function utf8ToB64(s: string): string {
  return bytesToB64(new TextEncoder().encode(s));
}

export function b64ToUtf8(s: string): string {
  return new TextDecoder().decode(b64ToBytes(s.replace(/\s+/g, "")));
}

export function randomToken(nBytes = 32): string {
  const b = new Uint8Array(nBytes);
  crypto.getRandomValues(b);
  return bytesToB64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function digestHex(alg: "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512", data: string | ArrayBuffer | Uint8Array): Promise<string> {
  const input = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const h = await crypto.subtle.digest(alg, input);
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export const sha256Hex = (s: string) => digestHex("SHA-256", s);

export function timingSafeEqualStr(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.byteLength !== bb.byteLength) {
    // Still spend a compare so length mismatch isn't a fast path.
    crypto.subtle.timingSafeEqual(ab, ab);
    return false;
  }
  return crypto.subtle.timingSafeEqual(ab, bb);
}

// --- encryption at rest (AES-256-GCM, random 96-bit IV per value) -----------
export const ENC_PREFIX = "enc1:";

const keyCache = new WeakMap<object, Promise<CryptoKey | null>>();

export function importMemoryKey(env: Env): Promise<CryptoKey | null> {
  let p = keyCache.get(env as object);
  if (!p) {
    p = (async () => {
      const raw = env.MEMORY_ENC_KEY?.trim();
      if (!raw || !/^[0-9a-fA-F]{64}$/.test(raw)) return null;
      return crypto.subtle.importKey("raw", hexToBytes(raw), "AES-GCM", false, ["encrypt", "decrypt"]);
    })();
    keyCache.set(env as object, p);
  }
  return p;
}

/** aad binds a ciphertext to its owner/purpose so blobs can't be swapped between users. */
export async function encryptValue(key: CryptoKey, plaintext: string, aad?: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const params: { name: string; iv: Uint8Array; additionalData?: Uint8Array } = { name: "AES-GCM", iv };
  if (aad) params.additionalData = new TextEncoder().encode(aad);
  const ct = await crypto.subtle.encrypt(params, key, new TextEncoder().encode(plaintext));
  return ENC_PREFIX + bytesToB64(iv) + ":" + bytesToB64(ct);
}

export async function decryptValue(key: CryptoKey, stored: string, aad?: string): Promise<string> {
  const [ivB64, ctB64] = stored.slice(ENC_PREFIX.length).split(":");
  const params: { name: string; iv: Uint8Array; additionalData?: Uint8Array } = { name: "AES-GCM", iv: b64ToBytes(ivB64) };
  if (aad) params.additionalData = new TextEncoder().encode(aad);
  const pt = await crypto.subtle.decrypt(params, key, b64ToBytes(ctB64));
  return new TextDecoder().decode(pt);
}

/** Split "a, b ,c" into ["a","b","c"]. */
export function csv(s: string | undefined): string[] {
  return (s ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
}

export function parseJsonArg<T = unknown>(raw: string, what: string): T {
  try {
    return JSON.parse(raw) as T;
  } catch (e) {
    throw new UserError(`${what} is not valid JSON: ${(e as Error).message}`);
  }
}

/** An error whose message is safe and useful to show the caller verbatim. */
export class UserError extends Error {}

export function hubFor(env: Env, userId: string): DurableObjectStub<UserHub> {
  return env.USER_HUB.get(env.USER_HUB.idFromName(`user:${userId}`));
}
