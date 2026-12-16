const crypto = require("crypto");
const https = require("https");

// --- weak hashes
const a = crypto.createHash("md5").update(data).digest("hex"); // expect: weak-hash
const b = crypto.createHash('sha1').update(data).digest('hex'); // expect: weak-hash
const c = crypto.createHash("sha256").update(data).digest("hex");
const d = crypto.createHash("sha512").update(data).digest("hex");
const e = await crypto.subtle.digest("SHA-1", buf); // expect: weak-hash
const f = await crypto.subtle.digest("SHA-256", buf);
// const old = crypto.createHash("md5");
/* const old2 = crypto.createHash("sha1"); */
console.log("do not use md5 or sha1 for passwords");
const algoName = "md5"; // a plain label, nothing is hashed
function describeHashes() { return ["md5", "sha1", "sha256"].join(","); }

// --- ciphers
const k1 = crypto.createCipheriv("aes-128-ecb", key, null); // expect: ecb-mode
const k2 = crypto.createCipheriv("aes-256-gcm", key, nonce);
const k3 = crypto.createCipheriv("des-ede3-cbc", key, iv); // expect: weak-cipher
const k4 = crypto.createCipheriv("rc4", key, ""); // expect: weak-cipher
const k5 = crypto.createCipheriv("aes-256-cbc", key, "0000000000000000"); // expect: static-iv
const k6 = crypto.createCipheriv("aes-256-cbc", key, crypto.randomBytes(16));
const k7 = crypto.createCipheriv("chacha20-poly1305", key, nonce);
const note = "aes-128-ecb is not allowed here";

// --- randomness
const token = Math.random().toString(36).slice(2); // expect: insecure-random-js
const sessionId = Math.floor(Math.random() * 1e9); // expect: insecure-random-js
function makePasswordResetCode() { return Math.random().toString().slice(2, 8); } // expect: insecure-random-js
const x = Math.random() * canvas.width;
const jitter = 1000 + Math.random() * 250;
items.sort(() => Math.random() - 0.5);
const safeToken = crypto.randomBytes(32).toString("hex");
const uuid = crypto.randomUUID();

// --- TLS
const agent1 = new https.Agent({ rejectUnauthorized: false }); // expect: tls-verification-disabled
const agent2 = new https.Agent({ rejectUnauthorized: true });
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // expect: tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1";
const opts = { host: "example.com", rejectUnauthorized: process.env.STRICT !== "0" };

// --- keys
crypto.generateKeyPairSync("rsa", { modulusLength: 1024 }); // expect: small-rsa-key
crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
crypto.generateKeyPairSync("rsa", { modulusLength: 4096 });
crypto.generateKeyPairSync("ed25519");
const bits = { modulusLength: 1024 }; const unrelated = bits; // expect: small-rsa-key
