// Home Security phone app (no build step). Talks only to Supabase; SAE does detection and pushes alerts there.
const APP_VERSION = '0.1.0';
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
    const [st] = await SB.rest('sec_state?select=at,state&id=eq.1');
    D.state = st?.state || null; D.stateAt = st?.at || null;
    D.alerts = await SB.rest('sec_alert?select=id,at,kind,cam,detail,snap,ack_at,ack_by&order=id.desc&limit=24');
    await signUrls(D.alerts.map((a) => a.snap));
    D.err = ''; D.loaded = true;
  } catch (e) { D.err = e.message; }
  finally { refresh.busy = false; }
  if (location.hash.replace(/^#\/?/, '') === '' || location.hash === '#/') renderHome();
}

/* ---------------- commands ---------------- */
const CMD_LABEL = { ack: 'Stop siren', silent_on: 'Mute siren', silent_off: 'Enable siren', camaudio_on: 'Camera audio on',
  camaudio_off: 'Camera audio off', test_alert: 'Test alert', test_push: 'Test notification' };
async function command(cmd, arg = null) {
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
        <p class="muted">The code is kept in Himanshu's secrets folder. This sign-in is separate from the Family Gym app.</p>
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
  if (s.phase !== 'watching') return { cls: 'warn', text: `SAE: ${s.phase || 'starting'}`, sub: `Updated ${ago(D.stateAt)} · v${s.version || '?'}` };
  return { cls: 'ok', text: 'Watching', sub: `Updated ${ago(D.stateAt)} · PersonWatch v${s.version || '?'}` };
}

let lastKey = '';
function renderHome(force = false) {
  if (!SB.authed()) return renderSignIn();
  $('#menuBtn').hidden = false;
  const s = D.state || {}, h = saeHealth(), online = h.cls !== 'bad';
  const key = JSON.stringify([D.stateAt && Math.floor((Date.now() - new Date(D.stateAt)) / 10000), s, D.alerts.map((a) => [a.id, a.ack_at]), D.err, D.loaded, pushState.cache]);
  if (!force && key === lastKey) return;
  lastKey = key;
  const al = s.alert || {}, siren = s.siren || {}, latched = al.latched;
  const alertActive = online && (al.active || siren.on);
  const unacked = D.alerts.filter((a) => !a.ack_at && a.kind === 'PERSON' && Date.now() - new Date(a.at) < 3600000);
  const cams = s.cams || [];
  const push = pushState.cache;
  app.innerHTML = `
    ${alertActive ? `
    <section class="card alert">
      <div class="big">🚨 ${esc(al.title || (latched ? `${latched.kind === 'TEST' ? 'Test' : 'Person'} at ${latched.cam}` : 'Alert'))}</div>
      <p class="muted">${esc(al.sub || '')}${siren.on ? ' · Siren is sounding' : ''}</p>
      <button class="btn danger block" data-cmd="ack">Stop siren &amp; clear alert</button>
    </section>` : ''}
    <section class="card">
      <div class="status"><span class="dot ${h.cls}"></span><div><div class="big">${esc(h.text)}</div><div class="muted">${esc(h.sub)}</div></div></div>
      ${D.err ? `<p class="err">Can't reach the server: ${esc(D.err)}</p>` : ''}
      ${!alertActive && latched ? `<div class="row" style="margin-top:12px"><span class="muted">Last alert: ${esc(latched.cam)} · ${esc(fmtTime(latched.at))}</span>
        <button class="btn small" data-cmd="ack">Clear</button></div>` : ''}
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
      <div class="cams">${cams.length ? cams.map((c) => `
        <div class="cam"><span class="dot ${!online ? '' : c.live ? 'ok' : 'bad'}"></span>
          <span class="name">${esc(c.label)}</span>
          ${c.alerting ? '<span class="badge red">PERSON</span>' : ''}
          ${c.guard?.turned ? '<span class="badge amber">turned</span>' : ''}
          <span class="muted">${c.lastPerson ? `👤 ${esc(ago(c.lastPerson))}` : ''}</span>
        </div>`).join('') : '<p class="muted">No camera data yet.</p>'}</div>
      <div class="links" style="margin-top:12px">
        <a class="btn" href="intent://#Intent;action=android.intent.action.MAIN;category=android.intent.category.LAUNCHER;package=com.cpplusworld.ezykamp;S.browser_fallback_url=https%3A%2F%2Fplay.google.com%2Fstore%2Fapps%2Fdetails%3Fid%3Dcom.cpplusworld.ezykamp;end">📹 Open ezyKam+ for live view</a>
      </div>
    </section>
    <section class="card">
      <h2>Recent alerts${unacked.length ? ` · ${unacked.length} new` : ''}</h2>
      ${D.alerts.length ? `<div class="gallery">${D.alerts.map((a) => {
        const u = a.snap && D.urls.get(a.snap)?.url;
        return `<button class="shot ${!a.ack_at && a.id > D.seenId ? 'new' : ''}" data-alert="${a.id}">
          ${u ? `<img src="${esc(u)}" alt="" loading="lazy">` : '<img alt="">'}
          <div><span class="k">${a.kind === 'TEST' ? 'Test' : 'Person'}</span> · ${esc(a.cam)}<br><span class="muted">${esc(fmtTime(a.at))}</span></div></button>`;
      }).join('')}</div>` : `<p class="muted">${D.loaded ? 'No alerts in the last 7 days.' : 'Loading…'}</p>`}
      <p class="muted">Pictures are kept for 7 days.</p>
    </section>`;
  app.querySelectorAll('[data-cmd]').forEach((b) => b.addEventListener('click', () => command(b.dataset.cmd)));
  $('#sirenT')?.addEventListener('change', (e) => command(e.target.checked ? 'silent_off' : 'silent_on'));
  $('#camAudT')?.addEventListener('change', (e) => command(e.target.checked ? 'camaudio_on' : 'camaudio_off'));
  $('#pushOn')?.addEventListener('click', enablePush);
  app.querySelectorAll('[data-alert]').forEach((b) => b.addEventListener('click', () => openAlert(Number(b.dataset.alert))));
}

function openAlert(id) {
  const a = D.alerts.find((x) => x.id === id);
  if (!a) return;
  if (id > D.seenId) { D.seenId = id; LS.set('seenId', id); }
  const u = a.snap && D.urls.get(a.snap)?.url;
  $('#viewerImg').src = u || '';
  $('#viewerImg').hidden = !u;
  $('#viewerCap').textContent = `${a.kind === 'TEST' ? 'Test alert' : 'Person'} · ${a.cam} · ${fmtTime(a.at)}${a.ack_at ? ` · cleared by ${String(a.ack_by || '').split('@')[0]}` : ''}`;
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
    <section class="card">
      <h2>Notifications on this phone</h2>
      <div class="row"><span>${push === 'on' ? '✅ On' : push === 'denied' ? '⛔ Blocked in phone settings' : push === 'unsupported' ? 'Not supported here' : 'Off'}</span>
        ${push === 'on' ? '<button class="btn small" id="pushOff">Turn off</button>' : push === 'off' ? '<button class="btn small primary" id="pushOn">Turn on</button>' : ''}</div>
      ${push === 'on' ? '<div class="row"><span class="muted">Ask SAE to send a test notification (no siren)</span><button class="btn small" data-cmd="test_push">Send test</button></div>' : ''}
    </section>
    <section class="card">
      <h2>Test alert</h2>
      <p class="muted">Runs a full test on SAE: flash, picture, notification and the siren at low (15%) volume.</p>
      <div class="row"><select id="testCam">${cams.map((c) => `<option>${esc(c.label)}</option>`).join('')}</select>
        <button class="btn small" id="testBtn" ${cams.length ? '' : 'disabled'}>Run test</button></div>
    </section>
    <section class="card">
      <h2>About</h2>
      <p class="muted">Home Security v${APP_VERSION} · SAE PersonWatch v${esc(s.version || '?')}<br>Detection and fences run on SAE; this app gets alerts and controls the siren through the cloud. Live view is in the ezyKam+ app.</p>
      <button class="btn small" id="back">← Back</button>
    </section>`;
  $('#signOut').addEventListener('click', async () => { if (!confirm('Sign out? This phone will stop getting alerts.')) return; await disablePush(); LS.del('auth'); route(); });
  $('#pushOn')?.addEventListener('click', enablePush);
  $('#pushOff')?.addEventListener('click', async () => { await disablePush(); await updatePushCache(); renderSettings(); toast('Notifications off for this phone'); });
  app.querySelectorAll('[data-cmd]').forEach((b) => b.addEventListener('click', () => command(b.dataset.cmd)));
  $('#testBtn').addEventListener('click', () => { if (confirm('Run a test alert? The siren on SAE plays at low volume.')) command('test_alert', $('#testCam').value); });
  $('#back').addEventListener('click', () => { location.hash = '#/'; });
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
    refresh().then(() => openAlert(id));
    return;
  }
  renderHome(true);
}
window.addEventListener('hashchange', route);
$('#menuBtn').addEventListener('click', () => { location.hash = location.hash === '#/settings' ? '#/' : '#/settings'; });

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('sw.js').catch(() => {});
  navigator.serviceWorker.addEventListener('message', (e) => {
    if (e.data?.t === 'alert') { refresh(); }
    if (e.data?.t === 'nav' && e.data.hash) { location.hash = e.data.hash; }
  });
}
document.addEventListener('visibilitychange', () => { if (!document.hidden) { refresh(); resyncPush(); } });
setInterval(() => { if (!document.hidden) refresh(); }, 4000);

(async () => {
  if (!CFG.supabaseUrl || !CFG.anonKey) { app.innerHTML = '<section class="card"><p class="err">config.js is missing the server settings.</p></section>'; return; }
  await updatePushCache();
  route();
  if (SB.authed()) { refresh(); resyncPush(); }
})();
