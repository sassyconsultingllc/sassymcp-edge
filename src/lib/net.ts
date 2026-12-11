// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// Outbound HTTP for multi-tenant tools. Every request an authenticated user
// can steer goes through safeFetch(), which:
//   - allows only http/https on default or common ports,
//   - blocks loopback, private, link-local/metadata, CGNAT, multicast,
//     documentation, IPv4-mapped / NAT64 / 6to4-embedded private targets,
//   - resolves hostnames over DoH and rejects any that point at blocked space,
//   - follows redirects manually (max 5) and re-validates every hop,
//   - drops Authorization/Cookie headers when a redirect leaves the origin,
//   - enforces a wall-clock timeout and a streamed body-size cap.

import { UserError } from "./common";

const ALLOWED_PORTS = new Set(["", "80", "443", "8080", "8443"]);
const MAX_REDIRECTS = 5;

function v4ToInt(a: number, b: number, c: number, d: number): number {
  return ((a << 24) >>> 0) + (b << 16) + (c << 8) + d;
}

function v4Blocked(n: number): boolean {
  const inRange = (base: number, bits: number) => bits === 0 || n >>> (32 - bits) === base >>> (32 - bits);
  const ranges: [number, number][] = [
    [v4ToInt(0, 0, 0, 0), 8], // "this" network
    [v4ToInt(10, 0, 0, 0), 8],
    [v4ToInt(100, 64, 0, 0), 10], // CGNAT
    [v4ToInt(127, 0, 0, 0), 8],
    [v4ToInt(169, 254, 0, 0), 16], // link-local, cloud metadata
    [v4ToInt(172, 16, 0, 0), 12],
    [v4ToInt(192, 0, 0, 0), 24], // IETF protocol assignments
    [v4ToInt(192, 0, 2, 0), 24], // TEST-NET-1
    [v4ToInt(192, 88, 99, 0), 24], // 6to4 relay anycast
    [v4ToInt(192, 168, 0, 0), 16],
    [v4ToInt(198, 18, 0, 0), 15], // benchmarking
    [v4ToInt(198, 51, 100, 0), 24], // TEST-NET-2
    [v4ToInt(203, 0, 113, 0), 24], // TEST-NET-3
    [v4ToInt(224, 0, 0, 0), 4], // multicast
    [v4ToInt(240, 0, 0, 0), 4], // reserved + broadcast
  ];
  return ranges.some(([base, bits]) => inRange(base, bits));
}

function parseV4(h: string): number | null {
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const p = m.slice(1).map((x) => parseInt(x, 10));
  if (p.some((x) => x > 255)) return null;
  return v4ToInt(p[0], p[1], p[2], p[3]);
}

/** Expand an IPv6 literal (no brackets, no zone) into 8 hextets, or null. */
export function parseV6(h: string): number[] | null {
  let s = h.toLowerCase();
  if (s.includes("%")) return null; // zone ids never valid in URLs we accept
  // Trailing dotted IPv4 (e.g. ::ffff:127.0.0.1)
  const tail = s.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (tail) {
    const n = parseV4(tail[1]);
    if (n === null) return null;
    s = s.slice(0, -tail[1].length) + ((n >>> 16) & 0xffff).toString(16) + ":" + (n & 0xffff).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - rest.length : 0;
  if (fill < 0 || (halves.length === 1 && head.length !== 8)) return null;
  const parts = [...head, ...Array(fill).fill("0"), ...rest];
  if (parts.length !== 8) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
    out.push(parseInt(p, 16));
  }
  return out;
}

function v6Blocked(w: number[]): boolean {
  const allZero = (from: number, to: number) => w.slice(from, to).every((x) => x === 0);
  if (allZero(0, 8)) return true; // ::
  if (allZero(0, 7) && w[7] === 1) return true; // ::1
  const embedded = (hi: number, lo: number) => v4Blocked(((hi << 16) >>> 0) + lo);
  if (allZero(0, 5) && w[5] === 0xffff) return embedded(w[6], w[7]); // ::ffff:a.b.c.d
  if (allZero(0, 6)) return embedded(w[6], w[7]); // deprecated ::a.b.c.d
  if (w[0] === 0x64 && w[1] === 0xff9b) return embedded(w[6], w[7]); // NAT64 64:ff9b::/96 (and /48 local-use)
  if (w[0] === 0x2002) return embedded(w[1], w[2]); // 6to4 2002:aabb:ccdd::
  if ((w[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
  if ((w[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((w[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local (deprecated)
  if ((w[0] & 0xff00) === 0xff00) return true; // multicast
  if (w[0] === 0x2001 && w[1] === 0x0db8) return true; // documentation
  if (w[0] === 0x2001 && w[1] === 0x0000) return true; // Teredo (embeds arbitrary v4)
  if (w[0] === 0x0100 && allZero(1, 4)) return true; // discard-only 100::/64
  return false;
}

/** True when an IP literal is in non-public space. */
export function isBlockedIp(ip: string): boolean {
  const v4 = parseV4(ip);
  if (v4 !== null) return v4Blocked(v4);
  const v6 = parseV6(ip.replace(/^\[|\]$/g, ""));
  if (v6) return v6Blocked(v6);
  return false;
}

/** Hostname-level block (before any DNS). */
export function isBlockedHost(host: string, selfHost?: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (selfHost && h === selfHost.toLowerCase()) return true; // no requests back into this Worker
  if (parseV4(h) !== null || h.includes(":")) return isBlockedIp(h);
  if (!h.includes(".")) return true; // single-label names resolve internally, if at all
  const blockedSuffixes = [".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp", ".private"];
  if (h === "localhost" || blockedSuffixes.some((s) => h.endsWith(s))) return true;
  if (h === "metadata.google.internal" || h === "metadata.azure.com" || h === "instance-data") return true;
  // Wildcard DNS services that map names to embedded IPs (127.0.0.1.nip.io etc.)
  if (/(^|\.)(nip\.io|sslip\.io|xip\.io|localtest\.me|lvh\.me)$/.test(h)) return true;
  return false;
}

type DohAnswer = { type: number; data: string };

export async function dohQuery(name: string, type: string): Promise<{ status: number; answers: DohAnswer[] }> {
  const u = new URL("https://cloudflare-dns.com/dns-query");
  u.searchParams.set("name", name);
  u.searchParams.set("type", type);
  const res = await fetch(u.toString(), {
    headers: { accept: "application/dns-json" },
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error(`DoH ${type} lookup failed: HTTP ${res.status}`);
  const j = (await res.json()) as { Status: number; Answer?: DohAnswer[] };
  return { status: j.Status, answers: j.Answer ?? [] };
}

/** Resolve A/AAAA (following CNAMEs) and reject if any address is non-public. */
async function assertResolvesPublic(host: string): Promise<void> {
  if (parseV4(host) !== null || host.includes(":")) return; // literal already checked
  const [a, aaaa] = await Promise.all([dohQuery(host, "A"), dohQuery(host, "AAAA")]);
  const ips = [...a.answers, ...aaaa.answers].filter((r) => r.type === 1 || r.type === 28).map((r) => r.data);
  if (ips.length === 0) throw new UserError(`could not resolve ${host}`);
  const bad = ips.find((ip) => isBlockedIp(ip));
  if (bad) throw new UserError(`blocked: ${host} resolves to non-public address ${bad}`);
}

export async function validateTarget(raw: string, selfHost?: string): Promise<URL> {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new UserError(`invalid URL: ${raw.slice(0, 200)}`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new UserError(`unsupported protocol: ${u.protocol}`);
  if (u.username || u.password) throw new UserError("URLs with embedded credentials are not allowed");
  if (!ALLOWED_PORTS.has(u.port)) throw new UserError(`port ${u.port} is not allowed (80, 443, 8080, 8443 only)`);
  if (isBlockedHost(u.hostname, selfHost)) throw new UserError(`blocked host: ${u.hostname} (loopback/private/link-local/metadata/internal)`);
  await assertResolvesPublic(u.hostname.replace(/^\[|\]$/g, ""));
  return u;
}

export interface SafeFetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxBytes?: number;
  followRedirects?: boolean;
  selfHost?: string;
}

export interface SafeFetchResult {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  url: string;
  redirects: string[];
  body: Uint8Array;
  truncated: boolean;
  elapsedMs: number;
}

const SENSITIVE_ON_CROSS_ORIGIN = ["authorization", "cookie", "proxy-authorization"];

async function readCapped(res: Response, maxBytes: number): Promise<{ body: Uint8Array; truncated: boolean }> {
  if (!res.body) return { body: new Uint8Array(), truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (total + value.byteLength > maxBytes) {
      chunks.push(value.subarray(0, maxBytes - total));
      total = maxBytes;
      truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(value);
    total += value.byteLength;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return { body: out, truncated };
}

export async function safeFetch(rawUrl: string, opts: SafeFetchOptions = {}): Promise<SafeFetchResult> {
  const started = Date.now();
  const timeoutMs = Math.min(Math.max(opts.timeoutMs ?? 15000, 1000), 30000);
  const maxBytes = opts.maxBytes ?? 256 * 1024;
  const deadline = AbortSignal.timeout(timeoutMs);
  let method = (opts.method ?? "GET").toUpperCase();
  let body = opts.body;
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(opts.headers ?? {})) {
    if (/[\r\n]/.test(k) || /[\r\n]/.test(v)) throw new UserError(`header ${k} contains a line break`);
    headers[k.toLowerCase()] = v;
  }
  if (!headers["user-agent"]) headers["user-agent"] = "SassyMCP-Edge/2.0 (+https://github.com/sassyconsultingllc/sassymcp-edge)";

  let target = await validateTarget(rawUrl, opts.selfHost);
  const origin0 = target.origin;
  const redirects: string[] = [];
  for (let hop = 0; ; hop++) {
    const res = await fetch(target.toString(), {
      method,
      headers,
      body: method === "GET" || method === "HEAD" ? undefined : body,
      redirect: "manual",
      signal: deadline,
    });
    const loc = res.headers.get("location");
    if (opts.followRedirects !== false && res.status >= 300 && res.status < 400 && loc) {
      if (hop >= MAX_REDIRECTS) throw new UserError(`too many redirects (>${MAX_REDIRECTS})`);
      await res.body?.cancel();
      const next = await validateTarget(new URL(loc, target).toString(), opts.selfHost);
      if (next.origin !== origin0) for (const h of SENSITIVE_ON_CROSS_ORIGIN) delete headers[h];
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === "POST")) {
        method = method === "HEAD" ? "HEAD" : "GET";
        body = undefined;
        delete headers["content-type"];
        delete headers["content-length"];
      }
      redirects.push(next.toString());
      target = next;
      continue;
    }
    const { body: bytes, truncated } = method === "HEAD" ? { body: new Uint8Array(), truncated: false } : await readCapped(res, maxBytes);
    return {
      status: res.status,
      statusText: res.statusText,
      headers: Object.fromEntries(res.headers.entries()),
      url: target.toString(),
      redirects,
      body: bytes,
      truncated,
      elapsedMs: Date.now() - started,
    };
  }
}

export function decodeBody(b: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false, ignoreBOM: false }).decode(b);
}

export function selfHostOf(publicBase?: string): string | undefined {
  if (!publicBase) return undefined;
  try {
    return new URL(publicBase).hostname;
  } catch {
    return undefined;
  }
}
