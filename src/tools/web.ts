// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// Web, network and text utilities, ported from SassyMCP's utility, v020
// (url_*), system (dns_lookup) and forensics (cert_check) groups. Every
// outbound request goes through safeFetch (SSRF-guarded, redirect-revalidating).

import { z } from "zod";
import { digestHex, fail, json, parseJsonArg, UserError } from "../lib/common";
import { unifiedDiff } from "../lib/diff";
import { decodeBody, dohQuery, safeFetch, validateTarget } from "../lib/net";
import type { Toolkit } from "./registry";

const READ_VERBS = new Set(["GET", "HEAD", "OPTIONS"]);

export function registerWeb(tk: Toolkit): void {
  const selfHost = tk.ctx.selfHost;

  tk.def("http", {
    group: "web",
    description:
      'HTTP request from Cloudflare\'s edge. method: GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE. headers: JSON object, e.g. {"Authorization":"Bearer x"}. State-changing verbs need allow_mutating=true. Public hosts only; redirects are re-validated and credentials are dropped when a redirect leaves the origin. Body capped at 1 MB.',
    input: {
      url: z.string().min(1).max(4096),
      method: z.enum(["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]).default("GET"),
      headers: z.string().default(""),
      body: z.string().default(""),
      timeout_seconds: z.number().int().min(1).max(30).default(15),
      allow_mutating: z.boolean().default(false),
    },
    openWorld: true,
    handler: async (a) => {
      if (!READ_VERBS.has(a.method) && !a.allow_mutating) return fail(`${a.method} requires allow_mutating=true. Read-only verbs (GET / HEAD / OPTIONS) run without the flag.`, { method: a.method });
      const headers = a.headers ? parseJsonArg<Record<string, string>>(a.headers, "headers") : {};
      if (typeof headers !== "object" || Array.isArray(headers)) throw new UserError("headers must be a JSON object");
      const r = await safeFetch(a.url, { method: a.method, headers, body: a.body || undefined, timeoutMs: a.timeout_seconds * 1000, maxBytes: 1024 * 1024, selfHost });
      const text = decodeBody(r.body);
      let body: unknown = text;
      if ((r.headers["content-type"] ?? "").includes("json")) {
        try {
          body = JSON.parse(text);
        } catch {
          /* keep text */
        }
      }
      return json({ status: r.status, headers: r.headers, body, method: a.method, url: r.url, redirects: r.redirects, truncated: r.truncated, ms: r.elapsedMs });
    },
  });

  tk.def("http_ping", {
    group: "web",
    description: "Quick health check on multiple URLs (comma-separated, max 20). Returns status code and response time for each.",
    input: { urls: z.string().min(1) },
    readOnly: true,
    openWorld: true,
    handler: async ({ urls }) => {
      const list = urls.split(",").map((u) => u.trim()).filter(Boolean);
      if (list.length > 20) return fail("at most 20 URLs per call");
      const results = await Promise.all(
        list.map(async (url) => {
          try {
            const r = await safeFetch(url, { method: "HEAD", timeoutMs: 8000, selfHost });
            return { url, status: r.status, ms: r.elapsedMs, final_url: r.url };
          } catch (e) {
            return { url, status: e instanceof UserError ? "blocked" : "error", error: (e as Error).message };
          }
        }),
      );
      return json({ results, up: results.filter((r) => typeof r.status === "number" && r.status < 400).length, total: results.length });
    },
  });

  tk.def("url_headers", {
    group: "web",
    description:
      "Fetch and grade HTTP security headers for a URL: HSTS, CSP, X-Frame-Options (or CSP frame-ancestors), X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP. Returns a grade (A+ to F), per-header detail, server info leaks and recommendations.",
    input: { url: z.string().min(1).max(4096), follow_redirects: z.boolean().default(true) },
    readOnly: true,
    openWorld: true,
    handler: async ({ url, follow_redirects }) => {
      const r = await safeFetch(url, { method: "GET", followRedirects: follow_redirects, maxBytes: 1, selfHost });
      const h = r.headers;
      const csp = h["content-security-policy"] ?? "";
      const checks: Record<string, { header: string; severity: "high" | "medium" | "low"; present: boolean; value?: string; note?: string }> = {
        "strict-transport-security": { header: "HSTS", severity: "high", present: false },
        "content-security-policy": { header: "CSP", severity: "high", present: false },
        "x-frame-options": { header: "X-Frame-Options", severity: "medium", present: false },
        "x-content-type-options": { header: "X-Content-Type-Options", severity: "medium", present: false },
        "referrer-policy": { header: "Referrer-Policy", severity: "medium", present: false },
        "permissions-policy": { header: "Permissions-Policy", severity: "low", present: false },
        "cross-origin-opener-policy": { header: "COOP", severity: "low", present: false },
        "cross-origin-resource-policy": { header: "CORP", severity: "low", present: false },
      };
      for (const [k, c] of Object.entries(checks)) {
        if (h[k] !== undefined) {
          c.present = true;
          c.value = h[k];
        }
      }
      if (!checks["x-frame-options"].present && /frame-ancestors/i.test(csp)) {
        checks["x-frame-options"].present = true;
        checks["x-frame-options"].note = "covered by CSP frame-ancestors";
      }
      const notes: string[] = [];
      const hsts = h["strict-transport-security"];
      if (hsts) {
        const maxAge = parseInt(/max-age=(\d+)/i.exec(hsts)?.[1] ?? "0", 10);
        if (maxAge < 15552000) notes.push(`HSTS max-age is ${maxAge}s; use at least 15552000 (180 days), ideally 31536000`);
      }
      if (csp && /'unsafe-inline'/.test(csp) && !/'nonce-|'sha(256|384|512)-/.test(csp)) notes.push("CSP allows 'unsafe-inline' scripts/styles without nonces or hashes");
      if (csp && /\*\s|\*;|\*$/.test(csp)) notes.push("CSP contains a wildcard source");
      if (h["x-xss-protection"] && h["x-xss-protection"].trim() !== "0") notes.push("X-XSS-Protection is deprecated; send 0 or omit it and rely on CSP");
      if (h["content-security-policy-report-only"] && !csp) notes.push("CSP is report-only; enforce it once violations are clean");

      const all = Object.values(checks);
      const present = all.filter((c) => c.present).length;
      const highMissing = all.filter((c) => !c.present && c.severity === "high").map((c) => c.header);
      const mediumMissing = all.filter((c) => !c.present && c.severity === "medium").map((c) => c.header);
      let grade: string;
      if (present === all.length) grade = "A+";
      else if (present >= all.length - 1 && highMissing.length === 0) grade = "A";
      else if (highMissing.length === 0) grade = "B";
      else if (highMissing.length === 1) grade = "C";
      else grade = present > 2 ? "D" : "F";

      const recommendations: string[] = [];
      if (highMissing.includes("HSTS")) recommendations.push("Add Strict-Transport-Security: max-age=31536000; includeSubDomains");
      if (highMissing.includes("CSP")) recommendations.push("Add a Content-Security-Policy (start report-only, then enforce)");
      for (const m of mediumMissing) recommendations.push(`Add ${m}`);
      const leaks = Object.fromEntries(["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"].filter((k) => h[k]).map((k) => [k, h[k]]));
      if (Object.keys(leaks).length) recommendations.push(`Remove server info headers: ${Object.keys(leaks).join(", ")}`);

      return json({
        url: r.url,
        status: r.status,
        grade,
        score: `${present}/${all.length}`,
        headers: Object.fromEntries(all.map((c) => [c.header, { present: c.present, value: c.value ?? null, severity: c.severity, ...(c.note ? { note: c.note } : {}) }])),
        server_leaks: Object.keys(leaks).length ? leaks : null,
        notes,
        recommendations,
        redirects: r.redirects,
      });
    },
  });

  tk.def("url_tech_stack", {
    group: "web",
    description: "Detect technology stack from HTTP headers and HTML (CDN, CMS, framework, analytics).",
    input: { url: z.string().min(1).max(4096) },
    readOnly: true,
    openWorld: true,
    handler: async ({ url }) => {
      const r = await safeFetch(url, { maxBytes: 200 * 1024, selfHost });
      const h = r.headers;
      const bl = decodeBody(r.body).toLowerCase();
      const d: Record<string, unknown> = {};
      if (h.server) d.server = h.server;
      if (h["cf-ray"] || h["cf-cache-status"]) d.cdn = "Cloudflare";
      else if (h["x-vercel-id"] || h["x-vercel-cache"]) d.cdn = "Vercel";
      else if (h["x-nf-request-id"] || h["x-netlify"]) d.cdn = "Netlify";
      else if (h["x-amz-cf-id"]) d.cdn = "CloudFront";
      else if (h["x-fastly-request-id"] || /fastly/i.test(h["x-served-by"] ?? "")) d.cdn = "Fastly";
      else if (h["x-akamai-transformed"] || h["akamai-grn"]) d.cdn = "Akamai";
      if (bl.includes("wp-content") || bl.includes("wp-includes")) d.cms = "WordPress";
      else if (bl.includes("cdn.shopify.com") || bl.includes("shopify.theme")) d.cms = "Shopify";
      else if (bl.includes("static.wixstatic.com")) d.cms = "Wix";
      else if (bl.includes("squarespace.com")) d.cms = "Squarespace";
      else if (bl.includes("/sites/default/files") || bl.includes("drupal-settings-json")) d.cms = "Drupal";
      else if (bl.includes("ghost-") && bl.includes("content=\"ghost")) d.cms = "Ghost";
      if (bl.includes("__next") || bl.includes("_next/static")) d.framework = "Next.js";
      else if (bl.includes("__nuxt") || bl.includes("_nuxt/")) d.framework = "Nuxt";
      else if (bl.includes("ng-version")) d.framework = "Angular";
      else if (bl.includes("data-sveltekit") || bl.includes("/_app/immutable/")) d.framework = "SvelteKit";
      else if (bl.includes("astro-island") || bl.includes("/_astro/")) d.framework = "Astro";
      else if (bl.includes("__remixcontext") || bl.includes("__reactrouter")) d.framework = "Remix / React Router";
      else if (bl.includes("data-reactroot") || bl.includes("react-dom")) d.framework = "React";
      const generator = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i.exec(bl)?.[1];
      if (generator) d.generator = generator;
      const analytics: string[] = [];
      if (bl.includes("googletagmanager.com") || bl.includes("google-analytics.com") || bl.includes("gtag(")) analytics.push("Google Analytics / Tag Manager");
      if (bl.includes("cloudflareinsights.com")) analytics.push("Cloudflare Web Analytics");
      if (bl.includes("plausible.io")) analytics.push("Plausible");
      if (bl.includes("posthog")) analytics.push("PostHog");
      if (bl.includes("segment.com/analytics")) analytics.push("Segment");
      if (bl.includes("hotjar")) analytics.push("Hotjar");
      if (analytics.length) d.analytics = analytics;
      if (h["x-powered-by"]) d.x_powered_by = h["x-powered-by"];
      if (h["strict-transport-security"]) d.hsts = true;
      if (h["alt-svc"]?.includes("h3")) d.http3 = true;
      return json({ url: r.url, detected: d });
    },
  });

  tk.def("url_links", {
    group: "web",
    description: "Extract all links from a URL (internal, external, resources, anchors). Useful for site auditing and SEO.",
    input: { url: z.string().min(1).max(4096), external_only: z.boolean().default(false) },
    readOnly: true,
    openWorld: true,
    handler: async ({ url, external_only }) => {
      const r = await safeFetch(url, { maxBytes: 2 * 1024 * 1024, selfHost });
      const body = decodeBody(r.body);
      const base = new URL(r.url);
      const links = { internal: [] as string[], external: [] as string[], resources: [] as string[], anchors: [] as string[] };
      const seen = new Set<string>();
      for (const m of body.matchAll(/(?:href|src)\s*=\s*["']([^"']+)["']/gi)) {
        const href = m[1].trim();
        if (seen.has(href)) continue;
        seen.add(href);
        if (href.startsWith("#")) {
          links.anchors.push(href);
          continue;
        }
        if (/^(mailto:|tel:|javascript:|data:)/i.test(href)) continue;
        let full: URL;
        try {
          full = new URL(href, base);
        } catch {
          continue;
        }
        if (/\.(css|js|mjs|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|map)$/i.test(full.pathname)) links.resources.push(full.toString());
        else if (full.host.toLowerCase() === base.host.toLowerCase()) links.internal.push(full.toString());
        else links.external.push(full.toString());
      }
      return json({
        url: r.url,
        total_links: links.internal.length + links.external.length,
        internal: links.internal.length,
        external: links.external.length,
        resources: links.resources.length,
        links: external_only ? links.external : links,
        truncated: r.truncated,
      });
    },
  });

  tk.def("url_performance", {
    group: "web",
    description: "Quick performance check from the edge: response time, page size, compression, caching, protocol hints and external resource count.",
    input: { url: z.string().min(1).max(4096) },
    readOnly: true,
    openWorld: true,
    handler: async ({ url }) => {
      const r = await safeFetch(url, { maxBytes: 10 * 1024 * 1024, timeoutMs: 30000, headers: { "accept-encoding": "gzip, br" }, selfHost });
      const h = r.headers;
      const body = decodeBody(r.body);
      return json({
        url: r.url,
        status: r.status,
        response_time_ms: r.elapsedMs,
        page_size_bytes: r.body.byteLength,
        page_size_kb: Math.round((r.body.byteLength / 1024) * 10) / 10,
        size_truncated: r.truncated,
        compressed: !!h["content-encoding"] || /gzip|br|zstd/.test(h["cf-polished"] ?? ""),
        compression: h["content-encoding"] ?? "none (or decoded by the runtime)",
        cache_control: h["cache-control"] ?? "none",
        etag: !!h.etag,
        last_modified: h["last-modified"] ?? null,
        cdn_cache: h["cf-cache-status"] ?? h["x-cache"] ?? null,
        http3_advertised: (h["alt-svc"] ?? "").includes("h3"),
        external_resources: (body.match(/(?:src|href)=["']https?:\/\//gi) ?? []).length,
        scripts: (body.match(/<script\b/gi) ?? []).length,
        stylesheets: (body.match(/<link[^>]+rel=["']?stylesheet/gi) ?? []).length,
        content_type: h["content-type"] ?? "unknown",
        redirects: r.redirects,
      });
    },
  });

  tk.def("dns_lookup", {
    group: "web",
    description: "DNS lookup over DNS-over-HTTPS (Cloudflare 1.1.1.1). types: comma-separated record types (A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV, HTTPS, DS, DNSKEY). Default A,AAAA,CNAME,MX,TXT,NS,CAA.",
    input: { hostname: z.string().min(1).max(253), types: z.string().default("A,AAAA,CNAME,MX,TXT,NS,CAA") },
    readOnly: true,
    openWorld: true,
    handler: async ({ hostname, types }) => {
      const host = hostname.trim().replace(/\.$/, "").toLowerCase();
      if (!/^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)*$/.test(host)) return fail(`invalid hostname: ${hostname}`);
      const allowed = new Set(["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA", "SRV", "HTTPS", "SVCB", "DS", "DNSKEY", "PTR"]);
      const list = types.split(",").map((t) => t.trim().toUpperCase()).filter(Boolean);
      const bad = list.filter((t) => !allowed.has(t));
      if (bad.length) return fail(`unsupported record type(s): ${bad.join(", ")}`);
      const RCODE: Record<number, string> = { 0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED" };
      const out: Record<string, unknown> = {};
      await Promise.all(
        list.map(async (t) => {
          try {
            const r = await dohQuery(host, t);
            out[t] = r.status === 0 ? r.answers.map((a) => a.data) : { rcode: RCODE[r.status] ?? r.status };
          } catch (e) {
            out[t] = { error: (e as Error).message };
          }
        }),
      );
      return json({ hostname: host, resolver: "cloudflare-dns.com (DoH)", records: out });
    },
  });

  tk.def("cert_check", {
    group: "web",
    description:
      "TLS certificate check for a hostname: confirms HTTPS handshakes from the edge, and lists the most recent certificates issued for it from Certificate Transparency logs (issuer, validity window, days left, SANs).",
    input: { hostname: z.string().min(1).max(253), limit: z.number().int().min(1).max(20).default(5) },
    readOnly: true,
    openWorld: true,
    handler: async ({ hostname, limit }) => {
      const host = hostname.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[/:].*$/, "");
      await validateTarget(`https://${host}/`, selfHost);
      let handshake: Record<string, unknown>;
      try {
        const r = await safeFetch(`https://${host}/`, { method: "HEAD", timeoutMs: 10000, followRedirects: false, selfHost });
        handshake = { ok: true, status: r.status, hsts: r.headers["strict-transport-security"] ?? null };
      } catch (e) {
        handshake = { ok: false, error: (e as Error).message };
      }
      let certs: unknown[] = [];
      let ctError: string | undefined;
      try {
        const res = await fetch(`https://crt.sh/?q=${encodeURIComponent(host)}&output=json&exclude=expired&deduplicate=Y`, { signal: AbortSignal.timeout(15000), headers: { "user-agent": "SassyMCP-Edge/2.0" } });
        if (!res.ok) throw new Error(`crt.sh HTTP ${res.status}`);
        const rows = (await res.json()) as { issuer_name: string; common_name: string; name_value: string; not_before: string; not_after: string; serial_number: string; id: number }[];
        certs = rows
          .sort((a, b) => Date.parse(b.not_before) - Date.parse(a.not_before))
          .slice(0, limit)
          .map((c) => ({
            common_name: c.common_name,
            issuer: c.issuer_name,
            not_before: c.not_before,
            not_after: c.not_after,
            days_left: Math.floor((Date.parse(c.not_after + "Z") - Date.now()) / 86400000),
            sans: [...new Set(c.name_value.split("\n"))].slice(0, 50),
            serial: c.serial_number,
            crt_sh: `https://crt.sh/?id=${c.id}`,
          }));
      } catch (e) {
        ctError = (e as Error).message;
      }
      return json({ hostname: host, handshake, certificates: certs, ...(ctError ? { ct_error: ctError } : {}), source: "Certificate Transparency via crt.sh" });
    },
  });

  // --- text utilities ------------------------------------------------------------------
  tk.def("diff", {
    group: "utility",
    description: "Unified diff of two texts (the edge has no filesystem; pass contents). Returns the diff plus added/removed line counts.",
    input: {
      text_a: z.string().max(2_000_000),
      text_b: z.string().max(2_000_000),
      name_a: z.string().max(200).default("a"),
      name_b: z.string().max(200).default("b"),
      context_lines: z.number().int().min(0).max(20).default(3),
    },
    readOnly: true,
    handler: async (a) => json(unifiedDiff(a.text_a, a.text_b, a.name_a, a.name_b, a.context_lines)),
  });

  tk.def("hash_text", {
    group: "utility",
    description: "Hash a string (UTF-8). algorithm: sha256, sha1, sha384, sha512.",
    input: { text: z.string().max(5_000_000), algorithm: z.enum(["sha256", "sha1", "sha384", "sha512"]).default("sha256") },
    readOnly: true,
    handler: async ({ text, algorithm }) => {
      const alg = ({ sha256: "SHA-256", sha1: "SHA-1", sha384: "SHA-384", sha512: "SHA-512" } as const)[algorithm];
      return json({ algorithm, hex: await digestHex(alg, text), bytes: new TextEncoder().encode(text).byteLength });
    },
  });

  tk.def("hash_url", {
    group: "utility",
    description: "Download a public URL (max 25 MB) at the edge and return its SHA-256/SHA-512 — verify a release artifact against a published checksum without downloading it locally.",
    input: { url: z.string().min(1).max(4096), expected_sha256: z.string().regex(/^[0-9a-fA-F]{64}$|^$/).default("") },
    readOnly: true,
    openWorld: true,
    handler: async ({ url, expected_sha256 }) => {
      const r = await safeFetch(url, { maxBytes: 25 * 1024 * 1024, timeoutMs: 30000, selfHost });
      if (r.truncated) return fail("file exceeds 25 MB; refusing to hash a partial download");
      const sha256 = await digestHex("SHA-256", r.body);
      const sha512 = await digestHex("SHA-512", r.body);
      return json({
        url: r.url,
        status: r.status,
        bytes: r.body.byteLength,
        sha256,
        sha512,
        ...(expected_sha256 ? { matches_expected: sha256 === expected_sha256.toLowerCase() } : {}),
      });
    },
  });
}
