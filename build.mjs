// Encrypts payload.json into site/data.json using AES-256-GCM.
// Usage: LN_SITE_KEY=<base64url 32-byte key> node build.mjs <payload.json> <outdir>
import { readFileSync, writeFileSync } from "fs";
import { randomBytes, createCipheriv } from "crypto";

const keyB64u = process.env.LN_SITE_KEY;
if (!keyB64u) { console.error("LN_SITE_KEY env var missing"); process.exit(1); }
const key = Buffer.from(keyB64u.replace(/-/g, "+").replace(/_/g, "/"), "base64");
if (key.length !== 32) { console.error("LN_SITE_KEY must decode to 32 bytes, got " + key.length); process.exit(1); }

const payloadPath = process.argv[2] || "payload.json";
const outDir = process.argv[3] || "site";

const plaintext = readFileSync(payloadPath);
JSON.parse(plaintext.toString()); // validate JSON before publishing

const iv = randomBytes(12);
const cipher = createCipheriv("aes-256-gcm", key, iv);
const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);

writeFileSync(`${outDir}/data.json`, JSON.stringify({
  v: 1,
  iv: iv.toString("base64"),
  ct: ct.toString("base64"),
}));
console.log(`Wrote ${outDir}/data.json (${ct.length} bytes ciphertext)`);
