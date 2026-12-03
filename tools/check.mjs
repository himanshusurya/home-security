// CI check: every JS file parses, and version.json equals APP_VERSION in app.js (the Settings "About" card shows it).
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';

let bad = 0;
for (const f of ['app.js', 'sw.js', 'config.js']) {
  try { execFileSync(process.execPath, ['--check', f], { stdio: 'pipe' }); }
  catch (e) { console.error(`${f}: ${String(e.stderr).trim()}`); bad++; }
}
const app = fs.readFileSync('app.js', 'utf8');
const v = (app.match(/const APP_VERSION = '([^']+)'/) || [])[1];
const j = JSON.parse(fs.readFileSync('version.json', 'utf8')).version;
if (!v || v !== j) { console.error(`version.json (${j}) must equal APP_VERSION (${v})`); bad++; }
JSON.parse(fs.readFileSync('manifest.webmanifest', 'utf8'));
const cfg = fs.readFileSync('config.js', 'utf8');
if (/service_role|sb_secret_/i.test(cfg)) { console.error('config.js must never contain a service-role key'); bad++; }
if (bad) process.exit(1);
console.log(`ok: v${v}`);
