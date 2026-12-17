// Cost of the resource encryption alone (no HTTP, no signatures), as a function of the resource size.
// Runs the CSS's own VeraCrypto (or the app's vera-crypto.js) in the container's Node:
//   docker exec -i solid-css node - /community-server/dist/util/VeraCrypto.js < crypto_micro.js
// Reported per size (median ms over N runs):
//   encrypt  = encryptResource: K_R, salt, E = AES-256-GCM(JSON{R, salt}) as base64url, H(E), h, h_K
//   decrypt  = decryptResource: base64url decode, AES-256-GCM open, JSON parse, check of h
//   aes      = AES-256-GCM seal of the raw bytes only, to separate the cipher from encoding and hashing
//   |E|/|R|  = expansion of the ciphertext as carried in the header/body
const crypto = require('crypto');
const vc = require(process.argv[2]);
const sizes = (process.argv[3] || '1024,10240,102400,1048576,5242880,10485760,26214400,67108864').split(',').map(Number);
const median = (a) => { const s = [...a].sort((x, y) => x - y); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const time = (fn) => { const t = process.hrtime.bigint(); const out = fn(); return [out, Number(process.hrtime.bigint() - t) / 1e6]; };
const rows = [];
for (const size of sizes) {
  const runs = size >= 26214400 ? 10 : size >= 1048576 ? 30 : 200;
  const R = 'a'.repeat(size);
  const raw = Buffer.from(R);
  const enc = [], dec = [], aes = [];
  let ratio = 0;
  for (let i = 0; i < runs + 3; i++) {
    const [er, te] = time(() => vc.encryptResource(R));
    const [, td] = time(() => vc.decryptResource(er.E, er.kR, er.h));
    const [, ta] = time(() => { const c = crypto.createCipheriv('aes-256-gcm', er.kR, crypto.randomBytes(12)); return Buffer.concat([c.update(raw), c.final(), c.getAuthTag()]); });
    if (i >= 3) { enc.push(te); dec.push(td); aes.push(ta); }
    ratio = er.E.length / size;
  }
  const row = { size, runs, encrypt: median(enc), decrypt: median(dec), aes: median(aes), ratio };
  rows.push(row);
  console.error(JSON.stringify(row));
}
console.log(JSON.stringify(rows));
