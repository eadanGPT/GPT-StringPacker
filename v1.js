// Heavily-obfuscated, self-contained AES-256-GCM string packer (Node.js).
// Returns a function that decrypts and yields the original plaintext at runtime.

const crypto = require("crypto");

// -------------------- Obfuscation helpers --------------------
function randPick(arr){ return arr[(Math.random()*arr.length)|0]; }

function obNum(n){
  // Keep n as 0..255 in this use-case (bytes). Still works for general ints.
  const p = Math.max(1, Math.floor(Math.log2(Math.max(2, n))));
  const basePow = (1<<p);
  const off = n - basePow;

  const candidates = [
    `(${n}^0)`,
    `(~${~n})`,
    `(${n>>1}<<1|${n&1})`,
    `((1<<${p})+${off})`,
    `(((${n>>1}<<1)|(${n&1})) + (~${~n}) - (${n>>1}<<1|${n&1})) + ${n}`,
    `((((1<<${p}) + ${off}) + ((1<<${p}) + ${off})) >> 1)`,
    `(((${n}^0) + (${n>>1}<<1|${n&1})) - ${n} + ${n})`,
    `(((${n}^0) ^ 0) + 0)`,
    `(((${n} + ${basePow}) - ${basePow}))`,
    `((((${n}^0) + ${basePow}) - ${basePow}))`,
    `(((${n} | 0) & 255))`
  ];
  return randPick(candidates);
}

function obArray(bytes){
  return `[${bytes.map(b => obNum(b)).join(',')}]`;
}

function obSplitJoin(str){
  // Represent string via char codes -> fromCharCode at runtime; then split/join camouflage
  const codes = Array.from(str).map(c => c.charCodeAt(0));
  const arrExpr = `[${codes.map(c => obNum(c)).join(',')}]`;
  // Build: String[ 'from' + 'Char' + 'Code' ].apply(null, arr)
  return `((function(S){var m=['fr','om','Cha','rCo','de'];var f=S[m.join('')];return f.apply(null,${arrExpr});})(String))`;
}

function obProp(name){
  // Turn a property name into split/join expression
  const pieces = [];
  for (let i=0;i<name.length;){
    const len = Math.min(3, name.length - i);
    pieces.push(name.slice(i, i+len));
    i += len;
  }
  return `['${pieces.join("','")}'].join('')`;
}

function obRequireCrypto(){
  // Build require('crypto') through indirection and global plumbing
  const reqName = obSplitJoin("require");
  const cryName = obSplitJoin("crypto");
  return `(function(){var g=(function(){return (function(){return this;}).call(null) || globalThis;})();var r=(g[${reqName}]||require);return r(${cryName});})()`;
}

function junkMath(){
  // Small randomized junk arithmetic that collapses to 0
  const a = (Math.random()*1000|0)+1;
  const b = (Math.random()*1000|0)+1;
  return `((${a}+${b})-(${a}+${b}))`;
}

function obBufferFrom(){
  // Buffer['from']
  return `Buffer[${obProp('from')}]`;
}

function obMethodSplit(name){
  // Turn a method name into computed property access with split/join
  return `[${obProp(name)}]`;
}

// -------------------- Builder --------------------
function createEncryptedExpressionSecureObf(plaintext){
  // 1) Encrypt AES-256-GCM
  const key = crypto.randomBytes(32);
  const iv  = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  const keyArr = [...key], ivArr=[...iv], ctArr=[...ct], tagArr=[...tag];

  // 2) Names obfuscation
  const algoExpr = obSplitJoin("aes-256-gcm");
  const updateName = obMethodSplit("update");
  const finalName  = obMethodSplit("final");
  const toStringName = obMethodSplit("toString");
  const concatName= obMethodSplit("concat");
  const createDecName = obMethodSplit("createDecipheriv");
  const setAuthTagName= obMethodSplit("setAuthTag");

  // 3) State machine control-flow flattening
  const states = [
    // 0: setup crypto + buffers
    `
      ${junkMath()};
      var __c = ${obRequireCrypto()};
      var __BF = ${obBufferFrom()};
      var __K = __BF(${obArray(keyArr)});
      var __IV = __BF(${obArray(ivArr)});
      var __CT = __BF(${obArray(ctArr)});
      var __TAG = __BF(${obArray(tagArr)});
      var __ZERO = (0>>1);
      var __ONE  = (1^0);
      var __DUMMY = ((((${obNum(3)}` + `)**${obNum(2)})+${obNum(1)})%${obNum(2)})===${obNum(1)}); // always false
      var __res = null;
      var __idx = ${obNum(1)};
    `,
    // 1: dummy branch (never taken)
    `
      if(__DUMMY){ 
        ${junkMath()};
        __res = __ZERO; 
        __idx = ${obNum(3)};
      } else {
        __idx = ${obNum(2)};
      }
    `,
    // 2: real decryption path
    `
      ${junkMath()};
      var __algo = ${algoExpr};
      var __dec = __c${createDecName}(__algo, __K, __IV);
      __dec${setAuthTagName}(__TAG);
      var __out = Buffer${concatName}([ __dec${updateName}(__CT), __dec${finalName}() ]);
      __res = __out${toStringName}(${obSplitJoin('utf8')});
      __idx = ${obNum(3)};
    `,
    // 3: return
    `
      return __res;
    `
  ];

  // Flattened dispatcher
  const dispatcher = `
    var __state = ${obNum(0)};
    while(true){
      switch(__state){
        case ${obNum(0)}: ${states[0]} __state = __idx; break;
        case ${obNum(1)}: ${states[1]} __state = __idx; break;
        case ${obNum(2)}: ${states[2]} __state = __idx; break;
        case ${obNum(3)}: ${states[3]}
      }
    }
  `;

  // 4) Add a few no-op wrappers and opaque predicate gates
  const outerOpaque = `
    var __A=${obNum(7)}, __B=${obNum(3)}, __C = (__A*${obNum(2)} - __B - __A + __B);
    if(((__C + ${obNum(10)}) - ${obNum(10)}) !== __C){ ${junkMath()}; }
  `;

  const body = `
    ${outerOpaque}
    ${dispatcher}
  `;

  // 5) Return the obfuscated no-arg function
  return new Function(body);
}

// -------------------- Example --------------------
// const fn = createEncryptedExpressionSecureObf("SuperSecret123!");
// console.log(fn()); // "SuperSecret123!"
