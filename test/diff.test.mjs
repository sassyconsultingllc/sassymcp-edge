// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shane Smith / Sassy Consulting LLC. See LICENSE.
// Property test: every generated diff, applied as a patch, reproduces text_b.
import { unifiedDiff } from "./.build/diff.mjs";
const rnd=(n,seed)=>{let x=seed;return Array.from({length:n},()=>{x=(x*1103515245+12345)&0x7fffffff;return String(x%50)})};
let bad=0;
for (let s=1;s<300;s++){ const a=rnd(s%40,s), b=rnd((s*7)%40,s+1); const r=unifiedDiff(a.join("\n"),b.join("\n"),"a","b",2);
  // apply patch to verify
  const lines=r.diff.split("\n").slice(2); let out=[], ai=0; const A=a.join("\n").split("\n"), B=b.join("\n").split("\n");
  for (const l of lines){ if(l.startsWith("@@")){ const m=/@@ -(\d+),(\d+)/.exec(l); let st=+m[1]; if(+m[2]>0) st-=1; while(ai<st) out.push(A[ai++]); continue;} if(l[0]===" "){out.push(A[ai++]);} else if(l[0]==="-"){ai++;} else if(l[0]==="+"){out.push(l.slice(1));} }
  while(ai<A.length) out.push(A[ai++]);
  if (!r.identical && out.join("\n")!==B.join("\n")) { bad++; if(bad<3) console.log("mismatch",s,JSON.stringify(a),JSON.stringify(b),r.diff); }
}
const big=Array.from({length:20000},(_,i)=>"line "+i); const big2=big.map((l,i)=>i%10===0?l+"!":l);
const t0=Date.now(); const r=unifiedDiff(big.join("\n"),big2.join("\n")); console.log("big diff",r.added,r.removed,Date.now()-t0,"ms");
console.log("patch-apply mismatches:",bad); process.exit(bad?1:0);
