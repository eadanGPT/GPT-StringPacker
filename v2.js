// Heavily-obfuscated, self-contained AES-256-GCM string packer with:
// - Randomized control-flow order per build
// - String table virtualization (encoded pool + runtime decoder)
// - Anti-debug timing checks
//
// Node.js required (uses 'crypto').

const crypto = require("crypto");

// -------------------- Obfuscation helpers (builder-time) --------------------
function rnd(arr){ return arr[(Math.random()*arr.length)|0]; }

function obNum(n){
  const p = Math.max(1, Math.floor(Math.log2(Math.max(2, n))));
  const basePow = (1<<p);
  const off = n - basePow;
  const c = [
    `(${n}^0)`,
    `(~${~n})`,
    `(${n>>1}<<1|${n&1})`,
    `((1<<${p})+${off})`,
    `((((1<<${p})+${off})+((1<<${p})+${off}))>>1)`,
    `(((${n}+${basePow})-${basePow}))`,
    `(((${n}|0)&255))`,
    `(((${n}^0)^0)+0)`,
    `(((${n>>1}<<1)|(${n&1}))+(~${~n})-(${n>>1}<<1|${n&1})+${n})`
  ];
  return rnd(c);
}
function obArray(bytes){ return `[${bytes.map(b=>obNum(b)).join(',')}]`; }
function junk0(){ const a=(Math.random()*1e3|0)+1,b=(Math.random()*1e3|0)+1; return `((${a}+${b})-(${a}+${b}))`; }

// Build a tiny virtualized string pool: we encode each charCode with mask ^ index, decode at runtime.
function makeStringPool(strings){
  const mask = (Math.random()*128|0)+64; // 64..191
  const pool = strings.map((s, idx) => {
    const enc = Array.from(s).map(ch => (ch.charCodeAt(0) ^ mask ^ (idx & 0x7f)) & 0xff);
    return enc;
  });
  return {mask, pool};
}

// -------------------- Builder --------------------
function createEncryptedExpressionSecureObfMax(plaintext){
  // 1) Encrypt AES-256-GCM
  const key = crypto.randomBytes(32);
  const iv  = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  const keyArr = [...key], ivArr=[...iv], ctArr=[...ct], tagArr=[...tag];

  // 2) Virtualize all sensitive strings in a pool
  const STRS = [
    "require","crypto","from","concat","update","final","toString",
    "createDecipheriv","setAuthTag","aes-256-gcm","utf8"
  ];
  const { mask: POOL_MASK, pool: POOL_DATA } = makeStringPool(STRS);

  // Map to pool indices
  const IDX = Object.fromEntries(STRS.map((s,i)=>[s,i]));

  // 3) Prepare randomized control-flow states
  //    States: 0) setup, 1) anti-debug probe, 2) optional dummy, 3) decrypt, 4) return
  const states = [];
  states[0] = `
    ${junk0()};
    // global & require('crypto') via indirection
    var __G = (function(){ return (function(){ return this; }).call(null) || globalThis; })();
    // string decoder from pool
    var __MASK = ${obNum(POOL_MASK)};
    var __POOL = [${POOL_DATA.map(a=>`[${a.map(x=>obNum(x)).join(',')}]`).join(',')}];
    function __S(i){
      var a = __POOL[i], r = [];
      for(var j=0;j<a.length;j++){ r[j] = String[ ['fr','om','Cha','rCo','de'].join('') ]( (a[j]^(__MASK))^(i&127) ); }
      return r.join('');
    }
    var __REQ = (__G[__S(${obNum(IDX.require)})] || require);
    var __CR = __REQ(__S(${obNum(IDX.crypto)}));

    var __BF = Buffer[ (function(){ var p=[__S(${obNum(IDX.from)})]; return p.join(''); })() ];
    var __K = __BF(${obArray(keyArr)});
    var __IV = __BF(${obArray(ivArr)});
    var __CT = __BF(${obArray(ctArr)});
    var __TAG = __BF(${obArray(tagArr)});

    var __RES = null;
    var __NEXT = ${obNum(1)};
  `;
  states[1] = `
    // Anti-debug timing probe (opaque predicate)
    var __t0 = (typeof process!=='undefined' && process.hrtime && process.hrtime.bigint) ? Number(process.hrtime.bigint()%BigInt(1e9)) : Date.now();
    var __spin = 2e5|0; // light loop
    var __acc = 0;
    for (var __i=0; __i<__spin; __i++){ __acc = (__acc + (__i&1)) & 0x3fffffff; }
    var __t1 = (typeof process!=='undefined' && process.hrtime && process.hrtime.bigint) ? Number(process.hrtime.bigint()%BigInt(1e9)) : Date.now();
    var __delta = (__t1 - __t0); if(__delta<0) __delta += 1e9;
    var __SLOW = (__delta > ${obNum(20000000)}); // ~20ms slice threshold on hrtime path
    __NEXT = __SLOW ? ${obNum(2)} : ${obNum(3)};
  `;
  states[2] = `
    // Dummy path if debugger slows things too much
    ${junk0()};
    // waste work
    var __w=0; for(var __j=0;__j<1e5;__j++){ __w ^= (__j<<1)>>>1; }
    __RES = (0>>1);
    __NEXT = ${obNum(4)};
  `;
  states[3] = `
    ${junk0()};
    var __dec = __CR[ (function(){ var n=__S(${obNum(IDX.createDecipheriv)}); return n; })() ](__S(${obNum(IDX["aes-256-gcm"])}), __K, __IV);
    __dec[ __S(${obNum(IDX.setAuthTag)}) ](__TAG);
    var __out = Buffer[ __S(${obNum(IDX.concat)}) ]([ __dec[ __S(${obNum(IDX.update)}) ](__CT), __dec[ __S(${obNum(IDX.final)}) ]() ]);
    __RES = __out[ __S(${obNum(IDX.toString)}) ](__S(${obNum(IDX.utf8)}));
    __NEXT = ${obNum(4)};
  `;
  states[4] = `return __RES;`;

  // Shuffle state labels (except return which we’ll still allow to move)
  const order = [0,1,2,3,4].sort(()=>Math.random()-0.5);
  const caseMap = new Map(order.map((orig, i)=>[orig, i])); // old -> new index
  function remapBody(src, from, to){
    // Replace occurrences of "__NEXT = <num>;" where <num> equals old index
    const re = new RegExp(`(__NEXT\\s*=\\s*)${from}(\\s*;)`,'g');
    return src.replace(re, `$1${to}$2`);
  }
  // Remap NEXT targets to shuffled indices
  let remappedStates = states.slice();
  remappedStates = remappedStates.map((body, origIdx)=>{
    // replace numeric NEXT assignments we wrote with obfuscated literals; we’ll normalize by writing plain numbers then swap into cases
    let tmp = body;
    for (const from of [0,1,2,3,4]) {
      const to = caseMap.get(from);
      if (to !== undefined) tmp = remapBody(tmp, from, to);
    }
    return tmp;
  });

  // 4) Assemble switch dispatcher with shuffled cases
  const cases = order.map((origIdx, newIdx)=>`case ${newIdx}: ${remappedStates[origIdx]} break;`).join('\n');

  const body = `
    var __STATE = ${caseMap.get(0)};
    while (true){
      switch(__STATE){
        ${cases}
        default: ${junk0()}; return (0>>1);
      }
      __STATE = (typeof __NEXT!=='undefined'?__NEXT:${caseMap.get(4)});
    }
  `;

  // 5) Return the obfuscated no-arg function
  return new Function(body.replace(/\breturn __RES;\b/g, 'return __RES;'));
}

// -------------------- Example --------------------
// const fn = createEncryptedExpressionSecureObfMax("SuperSecret123!");
// console.log(fn()); // "SuperSecret123!"
