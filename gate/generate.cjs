// Run in a private directory. Transfer only site_digest to the gate.
const { randomInt, randomBytes, pbkdf2Sync } = require('node:crypto');
const { writeFileSync } = require('node:fs');
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
let secret;
do {
  secret = Array.from({ length: 8 }, () => alphabet[randomInt(alphabet.length)]).join('');
} while (!/[A-Z]/.test(secret) || !/[0-9]/.test(secret));
const salt = randomBytes(16);
const digest = pbkdf2Sync(secret, salt, 600000, 32, 'sha256');
const signingKey = randomBytes(32);
const opts = { mode: 0o600, flag: 'wx' };
writeFileSync('site_secret', secret + '\n', opts);
writeFileSync('site_digest', Buffer.concat([salt, digest, signingKey]).toString('hex') + '\n', opts);
