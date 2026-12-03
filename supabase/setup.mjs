// One-time (re-runnable) setup of Home Security in the Family Gym Supabase project. Runs on SAE:
//   node setup.mjs        with env SB_REF, SB_ANON, SB_SERVICE, SB_DBPASS, OWNERS (comma list, default "himanshu,mummy,papa"),
//                         CLOUD_JSON (default C:\PersonWatch\cloud.json), CODES_OUT (owner codes, JSON).
//                         ROSEMONT_JSON (optional): also create the ROSEMONT detector account and write its cloud.json there.
// Applies schema.sql, creates/updates one sign-in per owner (10-digit code) plus the SAE device account, keeps the
// VAPID keys stable across re-runs (re-generating them would break every phone's push subscription), writes cloud.json.
// Owner codes are only re-generated with RESET_CODES=1 (otherwise existing owners keep theirs).
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import pg from 'pg';
import * as webpush from 'web-push';

const env = (k, d) => process.env[k] ?? d ?? (() => { throw new Error(`missing env ${k}`); })();
const ref = env('SB_REF'), anon = env('SB_ANON'), service = env('SB_SERVICE'), dbpass = env('SB_DBPASS');
const url = `https://${ref}.supabase.co`;
const domain = 'home-security.invalid';
const owners = env('OWNERS', 'himanshu,mummy,papa').split(',').map(s => s.trim()).filter(s => /^[a-z0-9-]{1,32}$/.test(s));
const cloudJson = env('CLOUD_JSON', 'C:\\PersonWatch\\cloud.json');
const codesOut = env('CODES_OUT', path.resolve('owner-codes.json'));
const here = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));

async function sql(text) {
  let last;
  for (const host of ['aws-0-ap-south-1.pooler.supabase.com', 'aws-1-ap-south-1.pooler.supabase.com']) {
    const c = new pg.Client({ host, port: 5432, user: `postgres.${ref}`, password: dbpass, database: 'postgres', ssl: { rejectUnauthorized: false } });
    try { await c.connect(); } catch (e) { last = e; continue; }
    try { return await c.query(text); } finally { await c.end(); }
  }
  throw last;
}

const SH = { apikey: service, Authorization: `Bearer ${service}`, 'Content-Type': 'application/json' };
async function admin(method, p, body) {
  const r = await fetch(`${url}/auth/v1/admin/${p}`, { method, headers: SH, body: body && JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`${method} ${p}: HTTP ${r.status} ${JSON.stringify(j).slice(0, 200)}`);
  return j;
}
const digits = n => Array.from({ length: n }, () => crypto.randomInt(10)).join('');

console.log('Applying schema…');
await sql(fs.readFileSync(path.join(here, 'schema.sql'), 'utf8'));

const users = (await admin('GET', 'users?per_page=1000')).users;
async function upsertUser(email, password, meta) {
  const u = users.find(x => x.email === email);
  const body = { email, email_confirm: true, app_metadata: meta, ...(password ? { password } : {}) };
  if (u) { await admin('PUT', `users/${u.id}`, body); return false; }
  if (!password) throw new Error(`new user ${email} needs a password`);
  await admin('POST', 'users', body); return true;
}

const prevCodes = fs.existsSync(codesOut) ? JSON.parse(fs.readFileSync(codesOut, 'utf8')) : {};
const codes = {};
for (const o of owners) {
  const email = `${o}@${domain}`, exists = users.some(x => x.email === email);
  const code = exists && process.env.RESET_CODES !== '1' ? null : digits(10);
  await upsertUser(email, code, { sec: 'owner' });
  codes[o] = code || prevCodes[o] || '(unchanged)';
  console.log(`owner ${o}: ${exists ? (code ? 'code reset' : 'kept') : 'created'}`);
}

const prev = fs.existsSync(cloudJson) ? JSON.parse(fs.readFileSync(cloudJson, 'utf8')) : {};
const devPass = crypto.randomBytes(24).toString('base64url');
await upsertUser(`sae@${domain}`, devPass, { sec: 'device' });
const vapid = prev.vapid?.publicKey ? prev.vapid : { ...(await webpush.generateVAPIDKeys()), subject: 'mailto:security@home-security.invalid' };
fs.writeFileSync(cloudJson, JSON.stringify({ url, anonKey: anon, email: `sae@${domain}`, password: devPass, vapid }, null, 2));
fs.writeFileSync(codesOut, JSON.stringify(codes, null, 2));
// Second detector (ROSEMONT, primary): its own device sign-in, same VAPID keys so both can push the same phones.
const peerJson = process.env.ROSEMONT_JSON;
if (peerJson) {
  const peerPass = crypto.randomBytes(24).toString('base64url');
  await upsertUser(`rosemont@${domain}`, peerPass, { sec: 'device' });
  fs.writeFileSync(peerJson, JSON.stringify({ url, anonKey: anon, email: `rosemont@${domain}`, password: peerPass, vapid }, null, 2));
  console.log(`rosemont device account ready, ${peerJson} written`);
}
console.log(`device account ready, ${cloudJson} written`);
console.log(`VAPID public key: ${vapid.publicKey}`);
