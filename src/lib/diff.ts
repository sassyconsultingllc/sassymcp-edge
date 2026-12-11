// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
//
// Line-based unified diff (Myers O((N+M)D) with linear-space trace capped by D).

type Op = { kind: " " | "-" | "+"; line: string; a: number; b: number };

const MAX_EDIT_DISTANCE = 3000; // trace memory ~4*D^2 bytes (~36 MB worst case)

let lastMinimal = true;

function myers(a: string[], b: string[]): Op[] {
  lastMinimal = true;
  const n = a.length;
  const m = b.length;
  const max = n + m;
  const limit = Math.min(max, MAX_EDIT_DISTANCE);
  const offset = max + 1;
  const v = new Int32Array(2 * max + 3);
  // trace[d] holds v[k] for k in [-d-1, d+1] (windowed: index k + d + 1)
  const trace: Int32Array[] = [];
  let found = -1;
  for (let d = 0; d <= limit; d++) {
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && v[offset + k - 1] < v[offset + k + 1]) ? v[offset + k + 1] : v[offset + k - 1] + 1;
      let y = x - k;
      while (x < n && y < m && a[x] === b[y]) {
        x++;
        y++;
      }
      v[offset + k] = x;
      if (x >= n && y >= m) {
        found = d;
        break;
      }
    }
    trace.push(v.slice(offset - d - 1, offset + d + 2));
    if (found >= 0) break;
  }
  if (found < 0) {
    // Too many edits for a minimal diff within the memory budget: emit a valid
    // (non-minimal) block replacement instead of failing.
    lastMinimal = false;
    return [...a.map((line, i) => ({ kind: "-" as const, line, a: i, b: 0 })), ...b.map((line, j) => ({ kind: "+" as const, line, a: n, b: j }))];
  }

  const ops: Op[] = [];
  let x = n;
  let y = m;
  for (let d = found; d > 0; d--) {
    const w = trace[d - 1]; // state before step d, window centered at d-1
    const at = (kk: number) => w[kk + (d - 1) + 1];
    const k = x - y;
    const prevK = k === -d || (k !== d && at(k - 1) < at(k + 1)) ? k + 1 : k - 1;
    const prevX = at(prevK);
    const prevY = prevX - prevK;
    while (x > prevX && y > prevY) {
      ops.push({ kind: " ", line: a[x - 1], a: x - 1, b: y - 1 });
      x--;
      y--;
    }
    if (x === prevX) ops.push({ kind: "+", line: b[y - 1], a: x, b: y - 1 });
    else ops.push({ kind: "-", line: a[x - 1], a: x - 1, b: y });
    x = prevX;
    y = prevY;
  }
  while (x > 0 && y > 0) {
    ops.push({ kind: " ", line: a[x - 1], a: x - 1, b: y - 1 });
    x--;
    y--;
  }
  return ops.reverse();
}

export interface DiffResult {
  diff: string;
  added: number;
  removed: number;
  identical: boolean;
  minimal: boolean;
}

export function unifiedDiff(textA: string, textB: string, nameA = "a", nameB = "b", context = 3): DiffResult {
  const a = textA.split(/\r?\n/);
  const b = textB.split(/\r?\n/);
  if (textA === textB) return { diff: "", added: 0, removed: 0, identical: true, minimal: true };
  // Trim the common prefix/suffix first: cheap, and keeps D small for typical edits.
  let pre = 0;
  while (pre < a.length && pre < b.length && a[pre] === b[pre]) pre++;
  let suf = 0;
  while (suf < a.length - pre && suf < b.length - pre && a[a.length - 1 - suf] === b[b.length - 1 - suf]) suf++;
  const midA = a.slice(pre, a.length - suf);
  const midB = b.slice(pre, b.length - suf);
  const midOps = myers(midA, midB);
  const minimal = lastMinimal;
  const ops: Op[] = [
    ...a.slice(0, pre).map((line, i) => ({ kind: " " as const, line, a: i, b: i })),
    ...midOps.map((o) => ({ ...o, a: o.a + pre, b: o.b + pre })),
    ...a.slice(a.length - suf).map((line, i) => ({ kind: " " as const, line, a: a.length - suf + i, b: b.length - suf + i })),
  ];
  const added = ops.filter((o) => o.kind === "+").length;
  const removed = ops.filter((o) => o.kind === "-").length;

  const out: string[] = [`--- ${nameA}`, `+++ ${nameB}`];
  let i = 0;
  while (i < ops.length) {
    if (ops[i].kind === " ") {
      i++;
      continue;
    }
    let start = Math.max(0, i - context);
    let end = i;
    // extend hunk while changes are within 2*context of each other
    for (let j = i; j < ops.length; j++) {
      if (ops[j].kind !== " ") end = j;
      else if (j - end > 2 * context) break;
    }
    end = Math.min(ops.length - 1, end + context);
    const hunk = ops.slice(start, end + 1);
    const aStart = hunk.find((o) => o.kind !== "+")?.a ?? hunk[0].a;
    const bStart = hunk.find((o) => o.kind !== "-")?.b ?? hunk[0].b;
    const aLen = hunk.filter((o) => o.kind !== "+").length;
    const bLen = hunk.filter((o) => o.kind !== "-").length;
    out.push(`@@ -${aLen ? aStart + 1 : aStart},${aLen} +${bLen ? bStart + 1 : bStart},${bLen} @@`);
    for (const o of hunk) out.push(o.kind + o.line);
    i = end + 1;
    start = i;
  }
  return { diff: out.join("\n"), added, removed, identical: false, minimal };
}
