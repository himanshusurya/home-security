// Home Security phone app (no build step). Talks only to Supabase; ROSEMONT (primary) and SAE (standby) detect and push alerts there.
const APP_VERSION = '0.9.1';
const CFG = window.HS_CONFIG || {};
const $ = (s, r = document) => r.querySelector(s);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const LS = {
  get: (k, d) => { try { const v = localStorage.getItem(`hs.${k}`); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set: (k, v) => localStorage.setItem(`hs.${k}`, JSON.stringify(v)),
  del: (k) => localStorage.removeItem(`hs.${k}`),
};
const OFFLINE_SEC = 90;
const fmtTime = (t) => (t ? new Date(t).toLocaleString('en-IN', { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit', second: '2-digit', hour12: true }) : '-');
function ago(t) {
  if (!t) return 'never';
  const s = Math.max(0, (Date.now() - new Date(t).getTime()) / 1000);
  if (s < 60) return `${s | 0}s ago`;
  if (s < 3600) return `${(s / 60) | 0} min ago`;
  if (s < 86400) return `${(s / 3600) | 0} h ago`;
  return `${(s / 86400) | 0} d ago`;
}
function toast(msg, ms = 3500) {
  const t = $('#toast'); t.textContent = msg; t.hidden = false;
  clearTimeout(toast.t); toast.t = setTimeout(() => { t.hidden = true; }, ms);
}

/* ---------------- Supabase (REST + Auth + Storage) ---------------- */
const SB = {
  saveAuth(j) {
    LS.set('auth', { access_token: j.access_token, refresh_token: j.refresh_token, expires_at: Date.now() + j.expires_in * 1000,
      who: j.user?.email?.split('@')[0] || LS.get('auth', {})?.who, role: j.user?.app_metadata?.sec || LS.get('auth', {})?.role });
  },
  async authCall(grant, body) {
    const r = await fetch(`${CFG.supabaseUrl}/auth/v1/token?grant_type=${grant}`, {
      method: 'POST', headers: { apikey: CFG.anonKey, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(j.error_description || j.msg || `HTTP ${r.status}`); e.status = r.status; throw e; }
    this.saveAuth(j);
  },
  async login(who, code) {
    await this.authCall('password', { email: `${who}@${CFG.userDomain}`, password: code });
    if (LS.get('auth')?.role !== 'owner') { LS.del('auth'); throw new Error('This sign-in is not a Home Security owner'); }
  },
  authed: () => LS.get('auth')?.role === 'owner',
  async token() {
    const a = LS.get('auth');
    if (!a) return null;
    if (Date.now() < a.expires_at - 60000) return a.access_token;
    try { await this.authCall('refresh_token', { refresh_token: a.refresh_token }); }
    catch (e) { if (e.status === 400 || e.status === 401) { LS.del('auth'); route(); } throw e; }
    return LS.get('auth').access_token;
  },
  async call(path, opts = {}) {
    const t = await this.token();
    if (!t) throw new Error('Not signed in');
    const r = await fetch(`${CFG.supabaseUrl}${path}`, {
      ...opts, headers: { apikey: CFG.anonKey, Authorization: `Bearer ${t}`, 'Content-Type': 'application/json', ...(opts.headers || {}) } });
    const text = await r.text();
    if (!r.ok) throw new Error(`HTTP ${r.status}: ${text.slice(0, 140)}`);
    return text ? JSON.parse(text) : null;
  },
  rest(p, o) { return this.call(`/rest/v1/${p}`, o); },
};

/* ---------------- data ---------------- */
const D = { state: null, stateAt: null, alerts: [], urls: new Map(), err: '', loaded: false, seenId: LS.get('seenId', 0) };
async function signUrls(paths) {
  const need = paths.filter((p) => p && !(D.urls.get(p)?.exp > Date.now() + 60000));
  if (!need.length) return;
  const res = await SB.call('/storage/v1/object/sign/sec-snaps', { method: 'POST', body: JSON.stringify({ expiresIn: 3600, paths: need }) });
  for (const r of res || []) if (r.signedURL) D.urls.set(r.path, { url: `${CFG.supabaseUrl}/storage/v1${r.signedURL}`, exp: Date.now() + 3600000 });
}
async function refresh() {
  if (!SB.authed() || refresh.busy) return;
  refresh.busy = true;
  try {
    const rows = await SB.rest('sec_state?select=id,at,state&id=in.(1,2)');
    const st = rows.find((r) => r.id === 1), rs = rows.find((r) => r.id === 2);
    D.state = st?.state || null; D.stateAt = st?.at || null;
    D.rose = rs?.state || null; D.roseAt = rs?.at || null;
    D.alerts = await SB.rest('sec_alert?select=id,at,kind,cam,detail,snap,ack_at,ack_by,src,seen&order=at.desc&limit=60');
    try { [D.mode] = await SB.rest('sec_mode?select=*&id=eq.1'); } catch { /* older database: no modes yet */ }
    await signUrls(D.alerts.map((a) => a.snap));
    D.err = ''; D.loaded = true;
    sirenForNewAlerts();
  } catch (e) { D.err = e.message; }
  finally { refresh.busy = false; }
  if (location.hash.replace(/^#\/?/, '') === '' || location.hash === '#/') renderHome();
}

/* ---------------- phone siren ---------------- */
// Plays while the app is open. When the app is closed, Android only plays the notification sound + vibration.
const SIREN_FRESH_MS = 2 * 60000;
const PS = { ctx: null, osc: null, gain: null, sweep: null, vib: null, stopT: null, alertId: null };
const audioCtx = () => (PS.ctx ||= new (window.AudioContext || window.webkitAudioContext)());
document.addEventListener('pointerdown', () => { try { audioCtx().resume(); } catch { /* no audio */ } }, { passive: true });

function sirenForNewAlerts() {
  if (PS.osc && PS.alertId && D.alerts.find((x) => x.id === PS.alertId)?.ack_at) phoneSirenStop(); // stopped from another phone or SAE
  if (document.hidden) return;
  const last = LS.get('sirenId', null);
  const top = D.alerts.find((a) => (a.kind === 'PERSON' || a.kind === 'TEST') && !a.ack_at);
  if (last == null) { LS.set('sirenId', D.alerts[0]?.id || 0); return; } // first run on this phone: don't ring for old alerts
  if (top && top.id > last && Date.now() - new Date(top.at) < SIREN_FRESH_MS) phoneSirenStart(top);
}
function phoneSirenStart(a, { test = false } = {}) {
  if (!test) { LS.set('sirenId', Math.max(a.id, LS.get('sirenId', 0))); if (!LS.get('phoneSiren', true)) return; }
  phoneSirenStop();
  PS.alertId = test ? null : a.id;
  try {
    const ctx = audioCtx(); ctx.resume();
    PS.gain = ctx.createGain(); PS.gain.gain.value = 0.7; PS.gain.connect(ctx.destination);
    PS.osc = ctx.createOscillator(); PS.osc.type = 'sawtooth'; PS.osc.frequency.value = 700; PS.osc.connect(PS.gain); PS.osc.start();
    let up = true;
    const glide = () => { const t = ctx.currentTime; PS.osc.frequency.setValueAtTime(PS.osc.frequency.value, t); PS.osc.frequency.linearRampToValueAtTime(up ? 1500 : 700, t + 0.45); up = !up; };
    glide(); PS.sweep = setInterval(glide, 450);
  } catch { /* vibration + screen still work */ }
  if (navigator.vibrate) { navigator.vibrate([600, 200, 600, 200, 600]); PS.vib = setInterval(() => navigator.vibrate([600, 200, 600, 200, 600]), 2600); }
  PS.stopT = setTimeout(phoneSirenStop, test ? 10000 : 60000);
  let ov = $('#sirenOv');
  if (!ov) { ov = document.createElement('div'); ov.id = 'sirenOv'; document.body.append(ov); }
  ov.innerHTML = `<div class="siren-box"><div class="siren-icon">🚨</div>
    <h2>${test ? 'Test: phone siren' : a.kind === 'TEST' ? `Person at ${esc(a.cam)} (test)` : `Person at ${esc(a.cam)}`}</h2>
    <p class="muted">${test ? 'This is how the phone sounds when SAE sees a person (stops by itself in 10 s).' : esc(fmtTime(a.at))}</p>
    <button class="btn block" id="sirenStop">Stop phone siren</button>
    ${test ? '' : `<button class="btn primary block mt" id="sirenView">Stop &amp; view picture</button>${a.kind === 'PERSON' ? '<button class="btn danger block mt" id="sirenAck">Stop SAE siren too</button>' : ''}`}</div>`;
  ov.hidden = false;
  $('#sirenStop').addEventListener('click', phoneSirenStop);
  $('#sirenView')?.addEventListener('click', () => { phoneSirenStop(); openAlert(a.id); });
  $('#sirenAck')?.addEventListener('click', () => { phoneSirenStop(); command('ack'); });
}
function phoneSirenStop() {
  clearInterval(PS.sweep); clearInterval(PS.vib); clearTimeout(PS.stopT);
  try { PS.osc?.stop(); PS.osc?.disconnect(); PS.gain?.disconnect(); } catch { /* already stopped */ }
  PS.osc = PS.gain = PS.sweep = PS.vib = null;
  navigator.vibrate?.(0);
  const ov = $('#sirenOv'); if (ov) ov.hidden = true;
}

/* ---------------- commands ---------------- */
const CMD_LABEL = { ack: 'Stop siren', silent_on: 'Mute siren', silent_off: 'Enable siren', camaudio_on: 'Camera audio on',
  camaudio_off: 'Camera audio off', test_alert: 'Test alert', test_push: 'Test notification', test_phone: 'Fake person alert', light_test: 'Light test', light_on: 'Light on', light_off: 'Light off' };
let cmdBusy = 0;
async function command(cmd, arg = null) {
  cmdBusy++;
  try { return await runCommand(cmd, arg); } finally { cmdBusy--; }
}
async function runCommand(cmd, arg) {
  toast(`${CMD_LABEL[cmd]}: sending…`, 20000);
  try {
    const [row] = await SB.rest('sec_cmd', { method: 'POST', headers: { Prefer: 'return=representation' }, body: JSON.stringify({ cmd, arg }) });
    for (let i = 0; i < 25; i++) {
      await new Promise((r) => setTimeout(r, i < 10 ? 700 : 1500));
      const [c] = await SB.rest(`sec_cmd?select=done_at,ok,result&id=eq.${row.id}`);
      if (c?.done_at) { toast(`${c.ok ? '✅' : '⚠️'} ${CMD_LABEL[cmd]}: ${c.result || (c.ok ? 'done' : 'failed')}`); refresh(); return c.ok; }
    }
    toast(`⚠️ SAE hasn't picked up "${CMD_LABEL[cmd]}" yet. Is it online?`, 6000);
  } catch (e) { toast(`⚠️ ${CMD_LABEL[cmd]} failed: ${e.message}`, 6000); }
  return false;
}

/* ---------------- modes: Home / Away / Sleep ---------------- */
// One shared row (sec_mode) both detectors follow. The detectors do the gating; the app only sets and explains it.
const MODE_INFO = {
  home: { icon: '🏠', name: 'Home', what: 'Everyone is home: people on the cameras are ignored (no alerts, no siren).' },
  away: { icon: '🔒', name: 'Away', what: 'House is empty: a person on any camera alerts.' },
  sleep: { icon: '🌙', name: 'Sleep', what: 'Night: only the chosen cameras alert, and only during the sleep hours.' },
};
const hm = (s) => { const [h, m] = String(s).split(':').map(Number); return h * 60 + m; };
const nowMin = () => { const d = new Date(); return d.getHours() * 60 + d.getMinutes(); };
const inSleep = (m) => { const s = hm(m.sleep_start), e = hm(m.sleep_end), n = nowMin(); return s === e || (s < e ? n >= s && n < e : n >= s || n < e); };
function allCams() {
  const m = new Map();
  for (const c of [...(D.state?.cams || []), ...(D.rose?.cams || [])]) if (c.label) m.set(c.label, { label: c.label, role: c.role || m.get(c.label)?.role || 'outdoor' });
  return [...m.values()];
}
const sleepCams = (m) => m.sleep_cams || allCams().filter((c) => c.role === 'outdoor').map((c) => c.label);
function modeSummary() {
  const m = D.mode;
  if (!m) return null;
  const armUntil = new Date(m.mode_at).getTime() + m.arm_delay_sec * 1000, arming = m.mode !== 'home' && Date.now() < armUntil;
  let line;
  if (m.mode === 'home') line = 'No camera is armed.';
  else if (m.mode === 'away') line = 'All cameras armed.';
  else line = `${sleepCams(m).join(', ') || 'No cameras chosen'} · ${m.sleep_start}–${m.sleep_end}${inSleep(m) ? ' · armed now' : ` · armed from ${m.sleep_start}`}${m.siren_sleep ? '' : ' · siren off'}`;
  if (arming) line += ` · arms in ${Math.ceil((armUntil - Date.now()) / 1000)} s`;
  // A detector that is online but still reports another mode hasn't picked up the change (yet).
  const behind = [['ROSEMONT', D.rose, D.roseAt], ['SAE', D.state, D.stateAt]]
    .filter(([, s, at]) => at && Date.now() - new Date(at) < OFFLINE_SEC * 1000 && s?.mode && s.mode.mode !== m.mode).map(([n]) => n);
  return { m, line, arming, behind, by: String(m.set_by || '').split('@')[0] };
}
async function setMode(patch, label) {
  toast(`${label}: saving…`, 10000);
  try {
    const [row] = await SB.rest('sec_mode?id=eq.1', { method: 'PATCH', headers: { Prefer: 'return=representation' }, body: JSON.stringify(patch) });
    if (!row) throw new Error('not allowed');
    D.mode = row; toast(`✅ ${label}`); refresh();
    return true;
  } catch (e) { toast(`⚠️ ${label} failed: ${e.message}`, 6000); return false; }
}

/* ---------------- push notifications ---------------- */
const pushSupported = () => 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
function b64urlToBytes(s) {
  const b = atob((s + '='.repeat((4 - (s.length % 4)) % 4)).replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}
async function pushState() {
  if (!pushSupported()) return 'unsupported';
  if (Notification.permission === 'denied') return 'denied';
  const reg = await navigator.serviceWorker.ready;
  const sub = await reg.pushManager.getSubscription();
  return sub ? 'on' : 'off';
}
async function enablePush() {
  if (!pushSupported()) { toast('This browser cannot receive notifications. On iPhone, add the app to the Home Screen first.', 7000); return; }
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') { toast('Notifications were not allowed.', 5000); renderCurrent(); return; }
  try {
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64urlToBytes(CFG.vapidPublicKey) });
    const j = sub.toJSON();
    await SB.rest('sec_push?on_conflict=endpoint', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
      body: JSON.stringify({ endpoint: j.endpoint, sub: { endpoint: j.endpoint, keys: j.keys } }) });
    LS.set('pushEndpoint', j.endpoint);
    toast('✅ Notifications on for this phone');
  } catch (e) { toast(`⚠️ Could not turn on notifications: ${e.message}`, 7000); }
  renderCurrent();
}
async function disablePush() {
  try {
    const reg = await navigator.serviceWorker.ready;
    const sub = await reg.pushManager.getSubscription();
    const ep = sub?.endpoint || LS.get('pushEndpoint');
    if (ep) await SB.rest(`sec_push?endpoint=eq.${encodeURIComponent(ep)}`, { method: 'DELETE' }).catch(() => {});
    if (sub) await sub.unsubscribe();
    LS.del('pushEndpoint');
  } catch { /* */ }
}
// Keep the server copy of this phone's subscription fresh (browsers rotate them).
async function resyncPush() {
  if (!pushSupported() || Notification.permission !== 'granted' || !SB.authed()) return;
  const reg = await navigator.serviceWorker.ready;
  const sub = await reg.pushManager.getSubscription();
  if (!sub) return;
  const j = sub.toJSON();
  await SB.rest('sec_push?on_conflict=endpoint', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
    body: JSON.stringify({ endpoint: j.endpoint, sub: { endpoint: j.endpoint, keys: j.keys } }) }).catch(() => {});
  LS.set('pushEndpoint', j.endpoint);
}

/* ---------------- views ---------------- */
const app = $('#app');
function renderSignIn(err = '') {
  $('#menuBtn').hidden = true;
  const owners = CFG.owners || ['himanshu'];
  app.innerHTML = `
    <section class="card">
      <h2>Sign in</h2>
      <form class="signin" id="signin">
        <label class="f">Who
          <select name="who">${owners.map((o) => `<option value="${esc(o)}">${esc(o[0].toUpperCase() + o.slice(1))}</option>`).join('')}</select></label>
        <label class="f">Security code
          <input name="code" type="password" inputmode="numeric" autocomplete="current-password" required minlength="6" maxlength="64"></label>
        ${err ? `<p class="err">${esc(err)}</p>` : ''}
        <button class="btn primary block" type="submit">Sign in</button>
        <p class="muted">Ask Himanshu for your code. This sign-in is separate from the Family Gym app.</p>
      </form>
    </section>`;
  $('#signin').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const btn = e.target.querySelector('button'); btn.disabled = true; btn.textContent = 'Signing in…';
    try { await SB.login(String(f.get('who')), String(f.get('code')).trim()); await refresh(); route(); }
    catch (er) { renderSignIn(er.status === 400 ? 'Wrong code.' : er.message); }
  });
}

function saeHealth() {
  if (!D.stateAt) return { cls: 'bad', text: 'SAE has not reported yet', sub: '' };
  const age = (Date.now() - new Date(D.stateAt).getTime()) / 1000;
  const s = D.state || {};
  if (age > OFFLINE_SEC) return { cls: 'bad', text: 'SAE is offline', sub: `Last seen ${ago(D.stateAt)} (${fmtTime(D.stateAt)})` };
  if (s.phase === 'needs-login' || s.login?.needed) return { cls: 'warn', text: 'SAE is signed out of ezyKam+', sub: `Scan the QR · updated ${ago(D.stateAt)}` };
  if (s.phase !== 'watching') return { cls: 'warn', text: `SAE: ${s.phase || 'starting'}`, sub: `Updated ${ago(D.stateAt)} · v${s.version || '?'}` };
  return { cls: 'ok', text: 'Watching', sub: `Updated ${ago(D.stateAt)} · PersonWatch v${s.version || '?'}` };
}
function roseHealth() {
  if (!D.roseAt) return { cls: 'bad', text: 'not set up' };
  const r = D.rose || {}, age = (Date.now() - new Date(D.roseAt).getTime()) / 1000;
  if (age > OFFLINE_SEC) return { cls: 'bad', text: `offline · last seen ${ago(D.roseAt)}` };
  const cams = r.cams || [], live = cams.filter((c) => c.live).length;
  return { cls: live === cams.length && cams.length ? 'ok' : 'warn', text: `watching ${live}/${cams.length} cameras · v${r.version || '?'}` };
}
// Outdoor light: ROSEMONT switches the relay over the LAN and reports its state right after each command, while SAE only
// copies it on its next status push. Use ROSEMONT's light while it is online; SAE's otherwise (it is the cloud fallback).
function lightInfo() {
  const sae = D.state?.light || null, rose = D.rose?.light || null;
  const roseOn = rose && D.roseAt && (Date.now() - new Date(D.roseAt).getTime()) / 1000 <= OFFLINE_SEC;
  if (!roseOn) return sae;
  const saeNewer = sae?.lastOn && (!rose.lastOn || new Date(sae.lastOn) > new Date(rose.lastOn));
  return saeNewer ? { ...rose, lastOn: sae.lastOn, lastWhy: sae.lastWhy } : rose;
}
// Overall status: the house is covered while either detector is online.
function overallHealth() {
  const sae = saeHealth(), rose = roseHealth();
  if (sae.cls === 'ok' && rose.cls === 'ok') return { cls: 'ok', text: 'Watching', sae, rose };
  if (sae.cls === 'bad' && rose.cls === 'bad') return { cls: 'bad', text: 'Both detectors are offline', sae, rose };
  return { cls: 'warn', text: sae.cls === 'bad' ? 'Watching (SAE is offline)' : rose.cls === 'bad' ? 'Watching (ROSEMONT is offline)' : 'Watching', sae, rose };
}
const srcLabel = (a) => { const s = (a.seen?.length ? a.seen : [a.src || 'sae']).map((x) => String(x).toUpperCase()); return s.join(' + '); };

let lastKey = '';
function renderHome(force = false) {
  if (!SB.authed()) return renderSignIn();
  $('#menuBtn').hidden = false;
  const s = D.state || {}, h = overallHealth(), online = h.sae.cls !== 'bad';
  const ms = modeSummary();
  const key = JSON.stringify([D.stateAt && Math.floor((Date.now() - new Date(D.stateAt)) / 10000), s, D.roseAt && Math.floor((Date.now() - new Date(D.roseAt)) / 10000), D.rose, D.alerts.map((a) => [a.id, a.ack_at]), D.err, D.loaded, pushState.cache, ms?.line, ms?.behind, D.mode]);
  if (!force && key === lastKey) return;
  lastKey = key;
  const al = s.alert || {}, siren = s.siren || {}, latched = al.latched;
  const alertActive = online && (al.active || siren.on);
  const signedOut = online && (s.phase === 'needs-login' || !!s.login?.needed);
  const unacked = D.alerts.filter((a) => !a.ack_at && a.kind === 'PERSON' && Date.now() - new Date(a.at) < 3600000);
  const cams = s.cams || [];
  const roseOn = h.rose.cls !== 'bad', roseCams = new Map((D.rose?.cams || []).map((c) => [c.label, c]));
  const camLabels = [...new Set([...cams.map((c) => c.label), ...roseCams.keys()])];
  const push = pushState.cache;
  app.innerHTML = `
    ${alertActive ? `
    <section class="card alert">
      <div class="big">🚨 ${esc(al.title || (latched ? `${latched.kind === 'TEST' ? 'Test' : 'Person'} at ${latched.cam}` : 'Alert'))}</div>
      <p class="muted">${esc(al.sub || '')}${siren.on ? ' · Siren is sounding' : ''}</p>
      <button class="btn danger block" data-cmd="ack">Stop siren &amp; clear alert</button>
    </section>` : ''}
    ${signedOut ? `
    <section class="card alert">
      <div class="big">🔒 SIGNED OUT — scan QR</div>
      <p class="muted">ezyKam+ signed out on SAE${s.login?.since ? ` at ${esc(fmtTime(s.login.since))}` : ''}: SAE's cameras are NOT being watched.</p>
      ${s.login?.qr ? `<img class="qr" src="${esc(s.login.qr)}&v=${esc(s.login.qrAt || '')}" alt="ezyKam+ login QR code">` : '<p class="muted">Waiting for the QR code picture from SAE…</p>'}
      <p class="muted">Open the ezyKam+ app on <b>another</b> phone → Me → Scan, and point it at this code (or at SAE's screen). Codes expire in a few minutes; SAE refreshes it and this picture by itself. Watching restarts on its own once scanned.</p>
    </section>` : ''}
    <section class="card">
      <div class="status"><span class="dot ${h.cls}"></span><div><div class="big">${esc(h.text)}</div></div></div>
      <div class="row"><span><span class="dot sm ${h.rose.cls}"></span> <b>ROSEMONT</b> <span class="muted">primary · alerts only</span></span><span class="muted">${esc(h.rose.text)}</span></div>
      <div class="row"><span><span class="dot sm ${h.sae.cls}"></span> <b>SAE</b> <span class="muted">standby · siren</span></span><span class="muted">${esc(h.sae.cls === 'ok' ? h.sae.sub : `${h.sae.text}${h.sae.sub ? ` · ${h.sae.sub}` : ''}`)}</span></div>
      ${D.err ? `<p class="err">Can't reach the server: ${esc(D.err)}</p>` : ''}
      ${!alertActive && latched ? `<div class="row mt"><span class="muted">Last alert: ${esc(latched.cam)} · ${esc(fmtTime(latched.at))}</span>
        <button class="btn small" data-cmd="ack">Clear</button></div>` : ''}
    </section>
    ${ms ? `
    <section class="card">
      <h2>Mode</h2>
      <div class="seg" role="group" aria-label="Mode">${Object.entries(MODE_INFO).map(([k, v]) =>
        `<button class="${ms.m.mode === k ? 'on' : ''}" data-mode="${k}" aria-pressed="${ms.m.mode === k}">${v.icon} ${v.name}</button>`).join('')}</div>
      <p class="muted mt">${esc(MODE_INFO[ms.m.mode].what)}<br><b>${esc(ms.line)}</b>${ms.by ? ` · set by ${esc(ms.by)} ${esc(ago(ms.m.mode_at))}` : ''}</p>
      ${ms.behind.length ? `<p class="warn-t"><span class="dot sm warn"></span> ${esc(ms.behind.join(' and '))} still on the old mode…</p>` : ''}
    </section>` : ''}
    <section class="card" id="recent">
      <h2>👤 Recent people${unacked.length ? ` · ${unacked.length} new` : ''}</h2>
      ${D.alerts.length ? `<div class="gallery">${D.alerts.slice(0, D.showAll ? 999 : 6).map((a) => {
        const u = a.snap && D.urls.get(a.snap)?.url;
        return `<button class="shot ${!a.ack_at && a.id > D.seenId && Date.now() - new Date(a.at) < 86400000 ? 'new' : ''}" data-alert="${a.id}">
          ${u ? `<img src="${esc(u)}" alt="" loading="lazy">` : '<img alt="">'}
          <div><span class="k">${a.kind === 'TEST' ? 'Test' : 'Person'}</span> · ${esc(a.cam)}<br><span class="muted">${esc(fmtTime(a.at))} · ${esc(srcLabel(a))}</span></div></button>`;
      }).join('')}</div>
      ${D.alerts.length > 6 ? `<button class="btn block mt" id="moreBtn">${D.showAll ? 'Show fewer' : `Show all ${D.alerts.length}`}</button>` : ''}` : `<p class="muted">${D.loaded ? 'No people seen in the last 7 days.' : 'Loading…'}</p>`}
      <p class="muted">Tap a picture to see it full size. Pictures are kept for 7 days.</p>
    </section>
    ${push !== 'on' ? `
    <section class="card">
      <h2>Notifications</h2>
      ${push === 'unsupported' ? '<p class="muted">This browser can\'t receive alerts. On Android use Chrome and "Add to Home screen"; on iPhone use Safari → Share → Add to Home Screen, then open it from there.</p>'
        : push === 'denied' ? '<p class="err">Notifications are blocked for this app. Allow them in the phone\'s settings for this site/app.</p>'
        : '<p class="muted">Get a notification with the picture whenever SAE sees a person.</p><button class="btn primary block" id="pushOn">Turn on alerts for this phone</button>'}
    </section>` : ''}
    <section class="card">
      <h2>Siren</h2>
      <div class="row"><div><div><b>Siren on SAE</b></div><div class="muted">${siren.muted ? 'Muted: a person alert will NOT sound the siren' : 'Sounds when a person is detected'}</div></div>
        <label class="toggle"><input type="checkbox" id="sirenT" ${siren.muted ? '' : 'checked'} ${online ? '' : 'disabled'}><span></span></label></div>
      <div class="row"><div><div><b>Camera audio on SAE's speakers</b></div><div class="muted">Sound detection keeps running either way</div></div>
        <label class="toggle"><input type="checkbox" id="camAudT" ${s.cameraAudio?.on ? 'checked' : ''} ${online ? '' : 'disabled'}><span></span></label></div>
      ${!alertActive ? `<div class="row"><span class="muted">Siren is ${siren.on ? 'sounding' : 'quiet'}</span><button class="btn small" data-cmd="ack" ${online ? '' : 'disabled'}>Stop siren</button></div>` : ''}
    </section>
    <section class="card">
      <h2>Cameras</h2>
      <div class="cams">${camLabels.length ? camLabels.map((l) => {
        const c = cams.find((x) => x.label === l) || {}, r = roseCams.get(l);
        // Grey = that detector has no feed configured for the camera (or is offline); red = configured but no picture.
        const dot = (on, x) => (!on || !x ? '' : x.live ? 'ok' : 'bad');
        const last = [c.lastPerson, r?.lastPerson].filter(Boolean).sort().pop();
        return `
        <div class="cam">
          <span class="name">${esc(l)}</span>
          ${c.alerting || r?.alerting ? '<span class="badge red">PERSON</span>' : ''}
          ${c.guard?.turned ? '<span class="badge amber">turned</span>' : ''}
          <span class="muted">${last ? `👤 ${esc(ago(last))}` : ''}</span>
          <span class="src" title="ROSEMONT (local RTSP)"><span class="dot sm ${dot(roseOn, r)}"></span>R</span>
          <span class="src" title="SAE (ezyKam+)"><span class="dot sm ${dot(online, c.label && c)}"></span>S</span>
        </div>`;
      }).join('') : '<p class="muted">No camera data yet.</p>'}</div>
      <p class="muted">R = ROSEMONT's local feed, S = SAE's ezyKam+ feed (green: picture, red: no picture, grey: not connected).</p>
      <div class="links mt">
        <a class="btn" href="intent://#Intent;action=android.intent.action.MAIN;category=android.intent.category.LAUNCHER;package=com.cpplusworld.ezykamp;S.browser_fallback_url=https%3A%2F%2Fplay.google.com%2Fstore%2Fapps%2Fdetails%3Fid%3Dcom.cpplusworld.ezykamp;end">📹 Open ezyKam+ for live view</a>
      </div>
    </section>
`;
  app.querySelectorAll('[data-cmd]').forEach((b) => b.addEventListener('click', () => command(b.dataset.cmd)));
  app.querySelectorAll('[data-mode]').forEach((b) => b.addEventListener('click', () => {
    const k = b.dataset.mode;
    if (D.mode?.mode !== k) setMode({ mode: k }, `${MODE_INFO[k].name} mode`);
  }));
  $('#sirenT')?.addEventListener('change', (e) => command(e.target.checked ? 'silent_off' : 'silent_on'));
  $('#camAudT')?.addEventListener('change', (e) => command(e.target.checked ? 'camaudio_on' : 'camaudio_off'));
  $('#pushOn')?.addEventListener('click', enablePush);
  app.querySelectorAll('[data-alert]').forEach((b) => b.addEventListener('click', () => openAlert(Number(b.dataset.alert))));
  $('#moreBtn')?.addEventListener('click', () => { D.showAll = !D.showAll; renderHome(true); });
}

function openAlert(id) {
  const a = D.alerts.find((x) => x.id === id);
  if (!a) return;
  if (id > D.seenId) { D.seenId = id; LS.set('seenId', id); }
  const u = a.snap && D.urls.get(a.snap)?.url;
  $('#viewerImg').src = u || '';
  $('#viewerImg').hidden = !u;
  $('#viewerCap').textContent = `${a.kind === 'TEST' ? 'Test alert' : 'Person'} · ${a.cam} · ${fmtTime(a.at)} · seen by ${srcLabel(a)}${a.ack_at ? ` · cleared by ${String(a.ack_by || '').split('@')[0]}` : ''}`;
  const v = $('#viewer');
  if (!v.open) v.showModal();
  renderHome(true);
}
$('#viewerClose').addEventListener('click', () => $('#viewer').close());
$('#viewer').addEventListener('click', (e) => { if (e.target.id === 'viewer') $('#viewer').close(); });

function renderSettings() {
  if (!SB.authed()) return renderSignIn();
  const a = LS.get('auth'), s = D.state || {}, push = pushState.cache, cams = s.cams || [];
  app.innerHTML = `
    <section class="card">
      <h2>Account</h2>
      <div class="row"><span>Signed in as <b>${esc(a.who)}</b></span><button class="btn small" id="signOut">Sign out</button></div>
    </section>
    ${D.mode ? (() => {
      const m = D.mode, chosen = new Set(sleepCams(m)), list = allCams();
      return `
    <section class="card">
      <h2>🌙 Sleep mode</h2>
      <p class="muted">In Sleep mode only these cameras alert, and only between these times. Other cameras and other hours are ignored.</p>
      <div class="row"><label for="slStart">From</label><input type="time" id="slStart" value="${esc(m.sleep_start)}"></div>
      <div class="row"><label for="slEnd">Until</label><input type="time" id="slEnd" value="${esc(m.sleep_end)}"></div>
      <div class="checks">${list.map((c) => `<label><input type="checkbox" data-slcam="${esc(c.label)}" ${chosen.has(c.label) ? 'checked' : ''}> ${esc(c.label)} <span class="muted">${esc(c.role)}</span></label>`).join('') || '<span class="muted">No camera data yet.</span>'}</div>
      <div class="row"><div><div><b>Siren in Sleep mode</b></div><div class="muted">Off: only the phones get the alert</div></div>
        <label class="toggle"><input type="checkbox" id="slSiren" ${m.siren_sleep ? 'checked' : ''}><span></span></label></div>
      <div class="row"><div><div><b>Arming delay</b></div><div class="muted">Away / Sleep start after this, so you can leave</div></div>
        <select id="armDelay">${[0, 30, 60, 120, 300].map((v) => `<option value="${v}" ${m.arm_delay_sec === v ? 'selected' : ''}>${v ? (v < 60 ? `${v} s` : `${v / 60} min`) : 'None'}</option>`).join('')}</select></div>
      <button class="btn primary block mt" id="slSave">Save</button>
      <h2 class="mt">Mode history</h2>
      <div id="modeLog" class="muted">Loading…</div>
    </section>
    <section class="card">
      <h2>💡 Outdoor light</h2>
      ${(() => {
        const L = lightInfo(), st = L?.state, on = !!st?.on;
        const label = !L ? 'not set up' : st && !st.online ? 'Relay offline' : !st ? 'State unknown'
          : on ? (st.countdownSec > 0 ? `ON · off in ${Math.max(1, Math.round(st.countdownSec / 60))} min` : 'ON (by hand)') : 'OFF';
        return `<div class="row"><div><div><b>Light is ${esc(label)}</b></div><div class="muted">Switched on by hand it stays on until you switch it off</div></div>
        <button class="btn small ${on ? '' : 'primary'}" data-cmd="${on ? 'light_off' : 'light_on'}" ${L && st?.online !== false ? '' : 'disabled'}>${on ? 'Switch off' : 'Switch on'}</button></div>`;
      })()}
      <p class="muted">In every mode (Home, Away and Sleep), when a chosen camera sees a person during the light hours, SAE switches on the outdoor light. It goes off by itself after the time below. A new person restarts the timer. A light switched on by hand is left alone.</p>
      <div class="row"><div><div><b>Light on when a person is seen</b></div></div>
        <label class="toggle"><input type="checkbox" id="lightT" ${m.light_on_person ? 'checked' : ''}><span></span></label></div>
      <div class="row"><div><div><b>Keep it on for</b></div><div class="muted">Then it switches off</div></div>
        <select id="lightMin">${[1, 2, 3, 5, 10, 15, 20, 30, 45, 60, 90, 120].map((v) => `<option value="${v}" ${(m.light_off_min || 5) === v ? 'selected' : ''}>${v} min</option>`).join('')}</select></div>
      <div class="row"><label for="lightStart">From</label><input type="time" id="lightStart" value="${esc(m.light_start || '18:00')}"></div>
      <div class="row"><label for="lightEnd">Until</label><input type="time" id="lightEnd" value="${esc(m.light_end || '06:00')}"></div>
      <div class="checks">${(() => { const lc = new Set(m.light_cams || list.filter((c) => c.role === 'outdoor').map((c) => c.label));
        return list.map((c) => `<label><input type="checkbox" data-lcam="${esc(c.label)}" ${lc.has(c.label) ? 'checked' : ''}> ${esc(c.label)} <span class="muted">${esc(c.role)}</span></label>`).join('') || '<span class="muted">No camera data yet.</span>'; })()}</div>
      <button class="btn primary block mt" id="lightSave">Save light hours and cameras</button>
      ${(() => { const L = lightInfo(); return L ? `<div class="row"><span class="muted">${L.error ? `⚠️ ${esc(L.error)}` : L.lastOn ? `Last on ${esc(ago(L.lastOn))} (${esc(L.lastWhy || '')})` : 'Not switched on yet'}</span></div>` : ''; })()}
      <div class="row"><span class="muted">Switch the light on for 10 seconds</span><button class="btn small" data-cmd="light_test">Test light</button></div>
    </section>`;
    })() : ''}
    <section class="card">
      <h2>Notifications on this phone</h2>
      <div class="row"><span>${push === 'on' ? '✅ On' : push === 'denied' ? '⛔ Blocked in phone settings' : push === 'unsupported' ? 'Not supported here' : 'Off'}</span>
        ${push === 'on' ? '<button class="btn small" id="pushOff">Turn off</button>' : push === 'off' ? '<button class="btn small primary" id="pushOn">Turn on</button>' : ''}</div>
      ${push === 'on' ? '<div class="row"><span class="muted">Ask SAE to send a test notification (no siren)</span><button class="btn small" data-cmd="test_push">Send test</button></div>' : ''}
    </section>
    <section class="card">
      <h2>Phone siren</h2>
      <div class="row"><div><div><b>Siren on this phone</b></div><div class="muted">Loud siren + vibration when a person is detected while the app is open. When it's closed you get the notification sound and vibration.</div></div>
        <label class="toggle"><input type="checkbox" id="phoneSirenT" ${LS.get('phoneSiren', true) ? 'checked' : ''}><span></span></label></div>
      <div class="row"><span class="muted">Play the phone siren now (only on this phone)</span><button class="btn small" id="sirenTest">Test siren</button></div>
      <div class="row"><span class="muted">Fake "person detected" from SAE with a real camera picture; SAE stays silent</span>
        <button class="btn small" id="phoneTestBtn" ${cams.length ? '' : 'disabled'}>Send fake alert</button></div>
      <div class="row"><span class="muted">Test with the app closed: tap, then close or minimise the app. The alert arrives in 20 s.</span>
        <button class="btn small" id="phoneTestLater" ${cams.length && push === 'on' ? '' : 'disabled'}>Send in 20 s</button></div>
    </section>
    <section class="card">
      <h2>No alert when the app is closed?</h2>
      <p class="muted">Alerts come through Chrome, so Android must let Chrome run in the background:</p>
      <ol class="help">
        <li>Notifications on this phone (above) must be <b>✅ On</b>.</li>
        <li>Settings → Apps → <b>Chrome</b> → Notifications: <b>allowed</b>, and "Home Security" not muted.</li>
        <li>Settings → Apps → <b>Chrome</b> → Battery: <b>Unrestricted</b> (or "Don't optimise").</li>
        <li>Xiaomi / Redmi / Oppo / Vivo / Realme / OnePlus: turn on <b>Autostart</b> for Chrome.</li>
        <li>Don't use "Clear all" or force-stop on Chrome from recent apps; closing the app normally is fine.</li>
        <li>Turn off <b>Do Not Disturb</b>, or allow Chrome in it.</li>
      </ol>
      <p class="muted">Then tap <b>Send in 20 s</b>, close the app and lock the phone.</p>
    </section>
    <section class="card">
      <h2>Test alert</h2>
      <p class="muted">Runs a full test on SAE: flash, picture, notification and the siren at low (15%) volume.</p>
      <div class="row"><select id="testCam">${cams.map((c) => `<option>${esc(c.label)}</option>`).join('')}</select>
        <button class="btn small" id="testBtn" ${cams.length ? '' : 'disabled'}>Run test</button></div>
    </section>
    <section class="card">
      <h2>App updates</h2>
      <div class="row"><div><div><b>Update automatically</b></div><div class="muted">Installs new versions when you open the app</div></div>
        <label class="toggle"><input type="checkbox" id="autoUpdT" ${LS.get('autoUpdate', true) ? 'checked' : ''}><span></span></label></div>
      <div class="row"><span class="muted">This phone: v${APP_VERSION}${UPD.latest ? ` · Latest: v${esc(UPD.latest)}` : ''}${UPD.checkedAt ? ` · checked ${esc(ago(UPD.checkedAt))}` : ''}</span>
        ${UPD.latest && newer(UPD.latest, APP_VERSION) ? '<button class="btn small primary" id="updNow2">Update now</button>' : '<button class="btn small" id="updCheck">Check now</button>'}</div>
      ${!isStandalone() ? `<div class="row"><span class="muted">Not installed on this phone yet</span>${installEvt ? '<button class="btn small primary" id="instNow2">Install</button>' : ''}</div>` : ''}
    </section>
    <section class="card">
      <h2>About</h2>
      <p class="muted">Home Security v${APP_VERSION} · SAE PersonWatch v${esc(s.version || '?')} · ROSEMONT v${esc(D.rose?.version || '?')}<br>Two PCs watch for people independently: ROSEMONT (primary, local Wi-Fi cameras, records and sends alerts) and SAE (standby, ezyKam feed, sounds the siren). The cloud merges their reports, so the same person gives one alert, and either PC alone keeps alerts coming. Live view is in the ezyKam+ app.</p>
      <button class="btn small" id="back">← Back</button>
    </section>`;
  $('#signOut').addEventListener('click', async () => { if (!confirm('Sign out? This phone will stop getting alerts.')) return; await disablePush(); LS.del('auth'); route(); });
  $('#slSave')?.addEventListener('click', async () => {
    const all = allCams(), picked = [...app.querySelectorAll('[data-slcam]')].filter((x) => x.checked).map((x) => x.dataset.slcam);
    const outdoor = all.filter((c) => c.role === 'outdoor').map((c) => c.label);
    const same = picked.length === outdoor.length && picked.every((l) => outdoor.includes(l));
    const patch = { sleep_start: $('#slStart').value, sleep_end: $('#slEnd').value, sleep_cams: same ? null : picked,
      siren_sleep: $('#slSiren').checked, arm_delay_sec: Number($('#armDelay').value) };
    if (!/^\d\d:\d\d$/.test(patch.sleep_start) || !/^\d\d:\d\d$/.test(patch.sleep_end)) return toast('⚠️ Pick both times');
    if (await setMode(patch, 'Sleep settings')) renderSettings();
  });
  $('#lightT')?.addEventListener('change', async (e) => { if (!(await setMode({ light_on_person: e.target.checked }, `Smart light ${e.target.checked ? 'on' : 'off'}`))) renderSettings(); });
  $('#lightSave')?.addEventListener('click', async () => {
    const all = allCams(), picked = [...app.querySelectorAll('[data-lcam]')].filter((x) => x.checked).map((x) => x.dataset.lcam);
    const outdoor = all.filter((c) => c.role === 'outdoor').map((c) => c.label);
    const same = picked.length === outdoor.length && picked.every((l) => outdoor.includes(l));
    const patch = { light_start: $('#lightStart').value, light_end: $('#lightEnd').value, light_cams: same ? null : picked };
    if (!/^\d\d:\d\d$/.test(patch.light_start) || !/^\d\d:\d\d$/.test(patch.light_end)) return toast('⚠️ Pick both times');
    if (!picked.length && !confirm('No camera chosen: the light will never switch on by itself. Save anyway?')) return;
    if (await setMode(patch, 'Light settings')) renderSettings();
  });
  $('#lightMin')?.addEventListener('change', async (e) => { if (!(await setMode({ light_off_min: Number(e.target.value) }, `Light timer ${e.target.value} min`))) renderSettings(); });
  const logEl = $('#modeLog');
  if (logEl) SB.rest('sec_mode_log?select=at,by,mode,prev&order=id.desc&limit=15').then((rows) => {
    logEl.innerHTML = rows.length ? rows.map((r) => `<div class="row"><span>${MODE_INFO[r.mode]?.icon || ''} ${r.mode === r.prev ? 'Settings changed' : `${esc(MODE_INFO[r.mode]?.name || r.mode)}`}</span>
      <span class="muted">${esc(String(r.by || '').split('@')[0])} · ${esc(fmtTime(r.at))}</span></div>`).join('') : 'No changes yet.';
  }).catch((e) => { logEl.textContent = `Can't load: ${e.message}`; });
  $('#pushOn')?.addEventListener('click', enablePush);
  $('#pushOff')?.addEventListener('click', async () => { await disablePush(); await updatePushCache(); renderSettings(); toast('Notifications off for this phone'); });
  app.querySelectorAll('[data-cmd]').forEach((b) => b.addEventListener('click', async () => {
    const c = b.dataset.cmd, ok = await command(c);
    // SAE pushes its state just after it marks the command done; re-read so the light button shows the new state.
    if (ok && /^light_(on|off|test)$/.test(c)) { await new Promise((r) => setTimeout(r, 2000)); await refresh(); if (location.hash === '#/settings') renderSettings(); }
  }));
  $('#testBtn').addEventListener('click', () => { if (confirm('Run a test alert? The siren on SAE plays at low volume.')) command('test_alert', $('#testCam').value); });
  $('#back').addEventListener('click', () => { location.hash = '#/'; });
  $('#phoneSirenT').addEventListener('change', (e) => { LS.set('phoneSiren', e.target.checked); toast(e.target.checked ? 'Phone siren on' : 'Phone siren off (notifications still come)'); });
  $('#sirenTest').addEventListener('click', () => phoneSirenStart(null, { test: true }));
  $('#phoneTestBtn').addEventListener('click', () => { try { audioCtx().resume(); } catch { /* no audio */ } command('test_phone', $('#testCam').value); });
  $('#phoneTestLater').addEventListener('click', () => command('test_phone', `${$('#testCam').value}|20`));
  $('#autoUpdT').addEventListener('change', (e) => { LS.set('autoUpdate', e.target.checked); toast(e.target.checked ? 'Automatic updates on' : 'Automatic updates off'); });
  $('#updCheck')?.addEventListener('click', () => checkUpdate({ manual: true }));
  $('#updNow2')?.addEventListener('click', applyUpdate);
  $('#instNow2')?.addEventListener('click', async () => { const e = installEvt; installEvt = null; e.prompt(); await e.userChoice.catch(() => {}); renderBars(); renderSettings(); });
}

/* ---------------- install + updates ---------------- */
const isStandalone = () => matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
const isIOS = () => /iphone|ipad|ipod/i.test(navigator.userAgent);
const newer = (a, b) => { const p = (v) => String(v).split('.').map((n) => parseInt(n, 10) || 0); const x = p(a), y = p(b);
  for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); } return false; };
const UPD = { latest: null, checkedAt: null, err: '' };
let installEvt = null;
window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installEvt = e; renderBars(); });
window.addEventListener('appinstalled', () => { installEvt = null; renderBars(); toast('✅ Installed. Open Home Security from your home screen.', 6000); });

function bar(id) {
  let el = document.getElementById(id);
  if (!el) { el = document.createElement('div'); el.id = id; el.className = 'topbar'; app.before(el); }
  return el;
}
function renderBars() {
  const up = bar('updBar'), ins = bar('instBar');
  const hasUpd = UPD.latest && newer(UPD.latest, APP_VERSION);
  up.hidden = !hasUpd;
  if (hasUpd) {
    up.innerHTML = `<span>⬆️ Update available: v${esc(UPD.latest)}</span><button class="btn small primary" id="updNow">Update now</button>`;
    $('#updNow').addEventListener('click', applyUpdate);
  }
  const showInstall = !isStandalone() && (installEvt || isIOS()) && !LS.get('installHide');
  ins.hidden = !showInstall;
  if (showInstall) {
    ins.innerHTML = installEvt
      ? `<span>📲 Install Home Security on this phone</span><span><button class="btn small primary" id="instNow">Install</button> <button class="btn small" id="instHide">✕</button></span>`
      : `<span>📲 To install: tap Share → <b>Add to Home Screen</b>, then open it from there.</span><button class="btn small" id="instHide">✕</button>`;
    $('#instNow')?.addEventListener('click', async () => { const e = installEvt; installEvt = null; e.prompt(); await e.userChoice.catch(() => {}); renderBars(); });
    $('#instHide').addEventListener('click', () => { LS.set('installHide', true); renderBars(); });
  }
}
async function checkUpdate({ manual = false } = {}) {
  try {
    const r = await fetch(`version.json?t=${Date.now()}`, { cache: 'no-store' });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    UPD.latest = (await r.json()).version; UPD.checkedAt = new Date().toISOString(); UPD.err = '';
  } catch (e) { UPD.err = e.message; if (manual) toast(`Could not check for updates: ${e.message}`); return; }
  const has = newer(UPD.latest, APP_VERSION);
  // Auto-update once per new version (no reload loop if the CDN is still serving the old files).
  if (has && LS.get('autoUpdate', true) && LS.get('autoTried') !== UPD.latest && !$('#viewer')?.open && !cmdBusy) {
    LS.set('autoTried', UPD.latest);
    return applyUpdate();
  }
  if (manual && !has) toast(`✅ You have the latest version (v${APP_VERSION})`);
  renderBars();
  if (location.hash === '#/settings') renderSettings();
}
async function applyUpdate() {
  toast('Updating…', 3000);
  try { const reg = await navigator.serviceWorker?.getRegistration(); await reg?.update(); } catch { /* reload still fetches fresh files */ }
  location.reload();
}

/* ---------------- routing ---------------- */
async function updatePushCache() { try { pushState.cache = await pushState(); } catch { pushState.cache = 'unsupported'; } }
async function renderCurrent() { await updatePushCache(); route(); }
function route() {
  const h = location.hash.replace(/^#\/?/, '');
  if (!SB.authed()) return renderSignIn();
  if (h === 'settings') return renderSettings();
  if (h.startsWith('do/')) {
    const cmd = h.slice(3);
    history.replaceState(null, '', '#/');
    renderHome(true);
    if (cmd === 'ack') command('ack');
    return;
  }
  if (h.startsWith('alert/')) {
    const id = Number(h.slice(6));
    history.replaceState(null, '', '#/');
    renderHome(true);
    refresh().then(() => {
      const a = D.alerts.find((x) => x.id === id);
      if (a && !a.ack_at && id !== PS.alertId && Date.now() - new Date(a.at) < SIREN_FRESH_MS && (a.kind === 'PERSON' || a.kind === 'TEST')) phoneSirenStart(a);
      else openAlert(id);
    });
    return;
  }
  renderHome(true);
}
window.addEventListener('hashchange', route);
$('#menuBtn').addEventListener('click', () => { location.hash = location.hash === '#/settings' ? '#/' : '#/settings'; });
async function shareApp() {
  const url = new URL('./', location.href).href;
  const text = 'Home Security app: get an alert with the picture when someone is at our doors, and stop the siren. Open the link in Chrome, tap Install, then sign in with your name and the code Himanshu gave you.';
  try {
    if (navigator.share) { await navigator.share({ title: 'Home Security', text, url }); return; }
    await navigator.clipboard.writeText(`${text}\n${url}`); toast('📋 Link copied. Paste it in WhatsApp to share.');
  } catch (e) { if (e.name !== 'AbortError') toast(`Share this link: ${url}`, 8000); }
}
$('#shareBtn').addEventListener('click', shareApp);

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('sw.js').catch(() => {});
  navigator.serviceWorker.addEventListener('message', (e) => {
    if (e.data?.t === 'alert') { refresh(); }
    if (e.data?.t === 'nav' && e.data.hash) { location.hash = e.data.hash; }
  });
}
document.addEventListener('visibilitychange', () => { if (!document.hidden) { refresh(); resyncPush(); checkUpdate(); } });
setInterval(() => { if (!document.hidden) refresh(); }, 4000);
setInterval(() => { if (!document.hidden) checkUpdate(); }, 30 * 60000);

(async () => {
  if (!CFG.supabaseUrl || !CFG.anonKey) { app.innerHTML = '<section class="card"><p class="err">config.js is missing the server settings.</p></section>'; return; }
  await updatePushCache();
  route();
  renderBars();
  if (SB.authed()) { refresh(); resyncPush(); }
  checkUpdate();
})();
