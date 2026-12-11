/* © Sebastian Hansen 2026 – CertManager Frontend (ohne Build-Schritt) */
'use strict';

const MASK = '********';
const S = { meta: null, view: 'overview', certs: [], dns: [], systems: [], jobs: [], settings: null, timer: null };
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

// ------------------------------------------------------------------ Utils
function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function fmtDate(ts, withTime = true) {
  if (!ts) return '–';
  const d = new Date(ts * 1000);
  const o = { day: '2-digit', month: '2-digit', year: 'numeric' };
  if (withTime) Object.assign(o, { hour: '2-digit', minute: '2-digit' });
  return d.toLocaleString('de-DE', o);
}
function ago(ts) {
  if (!ts) return 'nie';
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 90) return 'gerade eben';
  if (s < 3600) return `vor ${Math.round(s / 60)} min`;
  if (s < 86400) return `vor ${Math.round(s / 3600)} h`;
  return `vor ${Math.round(s / 86400)} Tagen`;
}
function toast(msg, isErr = false) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast show' + (isErr ? ' err' : '');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.className = 'toast'; }, isErr ? 5000 : 2600);
}
async function api(method, path, body) {
  const opt = { method, headers: {}, credentials: 'same-origin' };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  if (r.status === 401 && path !== '/api/login') { showLogin(); throw new Error('Nicht angemeldet'); }
  const ct = r.headers.get('content-type') || '';
  const data = ct.includes('json') ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && data.detail) || `Fehler ${r.status}`);
  return data;
}
async function guarded(fn, okMsg) {
  try { const r = await fn(); if (okMsg) toast(okMsg); return r; }
  catch (e) { toast(e.message, true); throw e; }
}
function certState(c) {
  if (c.status === 'läuft') return ['info', 'läuft'];
  if (c.status === 'fehler' && (!c.days_left || c.days_left < 14)) return ['err', 'Fehler'];
  if (c.days_left == null) return c.status === 'fehler' ? ['err', 'Fehler'] : ['', 'neu'];
  if (c.days_left < 0) return ['err', 'abgelaufen'];
  if (c.days_left < 14) return ['err', `${Math.floor(c.days_left)} Tage`];
  if (c.days_left < 30) return ['warn', `${Math.floor(c.days_left)} Tage`];
  if (c.status === 'fehler') return ['warn', `${Math.floor(c.days_left)} Tage · Fehler`];
  return ['ok', `${Math.floor(c.days_left)} Tage`];
}
function depState(d) {
  if (!d.enabled) return ['', 'aus'];
  if (d.last_status === 'läuft') return ['info', 'läuft'];
  if (d.current && d.last_status !== 'fehler') return d.usage?.uncovered?.length ? ['warn', 'Hostname prüfen'] : ['ok', 'aktuell'];
  if (d.last_status === 'fehler') return ['err', 'Fehler'];
  if (d.pull) return ['warn', 'wartet auf Agent'];
  return ['warn', 'ausstehend'];
}
// Sophos: Übersicht, wo das Zertifikat verwendet wird (WAF-Regeln mit Hostnamen, Portale, Mail, VPN)
const USAGE_ENTITY = { FirewallRule: 'WAF-Regel', AdminSettings: 'Admin-/User-Portal', EmailConfiguration: 'Mail (SMTP-TLS)',
  SSLTunnelAccessSettings: 'SSL-VPN' };
const USAGE_STATE = { ok: ['ok', 'korrekt'], hostname: ['warn', 'nicht abgedeckt'], alt: ['err', 'altes Zertifikat'],
  fremd: ['', 'anderes Zertifikat'] };
function usageBlock(u, live) {
  if (!u) return '';
  const rows = u.usages.filter(x => x.status !== 'fremd');
  const other = u.usages.filter(x => x.status === 'fremd');
  const row = x => `<tr class="u-${x.status}">
      <td>${badge(USAGE_STATE[x.status] || ['', x.status])}</td>
      <td>${x.object === x.entity ? `<b>${esc(USAGE_ENTITY[x.entity] || x.entity)}</b>`
        : `<b>${esc(x.object)}</b><div class="muted">${esc(USAGE_ENTITY[x.entity] || x.entity)}</div>`}</td>
      <td>${x.hostnames.length ? x.hostnames.map(h => `<span class="chip mono ${h.ok ? '' : 'bad'}" title="${h.ok ? 'vom Zertifikat abgedeckt' : 'NICHT vom Zertifikat abgedeckt'}">${esc(h.name)}</span>`).join(' ') : '<span class="muted">–</span>'}</td>
      <td class="mono">${x.before?.length ? `<span class="muted">${x.before.map(esc).join(', ')} →</span><br>` : ''}${esc(x.cert)}</td>
    </tr>`;
  return `<div class="usage">
    <div class="usage-head">${live ? 'Live von der Firewall' : 'Stand letzter Deploy'}${u.checked ? ' · ' + ago(u.checked) : ''}
      ${u.current ? ` · aktiv: <span class="mono">${esc(u.current)}</span>` : ''} · ${helpLink('sophos#uebersicht', 'Erklärung')}</div>
    ${u.uncovered?.length ? `<div class="warnbox">Vom Zertifikat nicht abgedeckt: ${u.uncovered.map(esc).join(', ')} – Wildcards gelten nur für eine Ebene (z. B. deckt *.example.de weder example.de noch a.b.example.de ab).</div>` : ''}
    ${u.pending_remove?.length ? `<div class="warnbox">Alte Zertifikate noch vorhanden: ${u.pending_remove.map(esc).join(', ')}</div>` : ''}
    ${rows.length ? `<table class="utable"><thead><tr><th>Status</th><th>Verwendet in</th><th>Hostnamen</th><th>Zertifikat</th></tr></thead>
      <tbody>${rows.map(row).join('')}</tbody></table>` : '<div class="muted">Keine Verwendung auf der Firewall gefunden.</div>'}
    ${other.length ? `<details class="more"><summary>${other.length} weitere WAF-Regel(n) mit anderem Zertifikat, deren Hostnamen dieses Zertifikat abdeckt</summary>
      <table class="utable"><tbody>${other.map(row).join('')}</tbody></table></details>` : ''}
  </div>`;
}
const badge = ([cls, txt]) => `<span class="badge ${cls}"><span class="dot"></span>${esc(txt)}</span>`;
// TXT-Name für die DNS-01-Challenge: Wildcard und Basisdomain teilen sich denselben Namen
function txtTarget(domain) {
  const fqdn = '_acme-challenge.' + String(domain).trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  const zone = fqdn.split('.').slice(-2).join('.');
  return { fqdn, zone, host: fqdn.slice(0, -(zone.length + 1)) };
}
async function copyText(text, el) {
  try { await navigator.clipboard.writeText(text); }
  catch (_) { el.select(); document.execCommand('copy'); }  // Fallback ohne HTTPS
  toast('Kopiert');
}
function copyField(label, value) {
  return `<div class="field"><label>${esc(label)}<div class="row" style="flex-wrap:nowrap">
    <input class="mono" readonly value="${esc(value)}" style="flex:1;min-width:0">
    <button type="button" class="btn small" data-copy>Kopieren</button></div></label></div>`;
}
function bindCopy(root) {
  $$('[data-copy]', root).forEach(b => b.addEventListener('click', () => {
    const inp = b.parentElement.querySelector('input');
    copyText(inp.value, inp);
  }));
}
function manualGuide(domains) {
  const seen = new Map();
  domains.forEach(d => { const t = txtTarget(d); if (!seen.has(t.fqdn)) seen.set(t.fqdn, { ...t, names: [] }); seen.get(t.fqdn).names.push(d); });
  const rows = [...seen.values()].map(t => `<tr><td class="mono">${esc(t.host)}</td><td class="mono" style="word-break:normal;white-space:nowrap">${esc(t.zone)}</td>
      <td class="small muted">${t.names.map(esc).join(', ')}</td></tr>`).join('');
  return `<div class="hint"><b>Anleitung: manueller DNS-Eintrag</b>
    <ol style="padding-left:18px;margin:8px 0">
      <li><b>Jetzt einmalig vorbereiten</b> (optional, beschleunigt später): beim DNS-Anbieter (z. B. Host Europe KIS ›
        Domainservices › Namensserver-/DNS-Einträge) je Zeile unten einen <b>TXT-Record</b> mit beliebigem Wert anlegen,
        TTL so niedrig wie möglich (z. B. 300).</li>
      <li><b>Bei jeder Ausstellung/Erneuerung</b> zeigt CertManager hier im Zertifikat und per Mail den neuen Wert an –
        diesen beim jeweiligen Namen eintragen (alten Wert überschreiben).</li>
      <li>CertManager prüft minütlich und macht von selbst weiter. Bei mehreren Namen kommt der nächste Wert,
        sobald der vorige bestätigt ist.</li>
      <li>Erneuert wird ca. 30 Tage vor Ablauf – Mails also nicht liegen lassen. SMTP unter Einstellungen einrichten.</li>
    </ol>
    ${rows ? `<div style="overflow-x:auto"><table class="small" style="width:100%;border-collapse:collapse;text-align:left">
      <tr><th>Name (TXT)</th><th>Zone</th><th>für</th></tr>${rows}</table></div>`
      : '<span class="small muted">Domains eintragen, dann erscheinen hier die benötigten TXT-Namen.</span>'}
  </div>`;
}
// Handlungsaufforderung für einen offenen manuellen TXT-Eintrag (Übersicht + Zertifikat)
function manualActionBox(c, inOverview) {
  const p = c.manual_txt;
  const t = txtTarget(p.fqdn.replace(/^_acme-challenge\./, ''));
  const total = p.total || 1, step = p.step || 1;
  const bar = total > 1 ? `<div class="steps">${Array.from({ length: total }, (_, i) =>
    `<span class="${i + 1 < step ? 'done' : i + 1 === step ? 'now' : ''}"></span>`).join('')}</div>` : '';
  return `<div class="action">
    <div class="spread"><div class="action-title">TXT-Record setzen${inOverview ? ` · ${esc(c.name)}` : ''}</div>
      <span class="small">Eintrag ${step}/${total}</span></div>
    ${bar}
    <div class="small" style="margin:2px 0 8px">Zone <b class="mono" style="word-break:normal">${esc(t.zone)}</b> ·
      vorhandenen Wert überschreiben · CertManager prüft minütlich und macht selbst weiter</div>
    <div class="copy-grid">${copyField('Name', t.host)}${copyField('Wert (TXT)', p.value)}</div>
    <div class="spread" style="margin-top:6px">
      <details><summary>Details</summary>
        <dl class="kv small" style="margin-top:6px">
          <dt>Vollständig</dt><dd class="mono">${esc(p.fqdn)}</dd>
          <dt>Wartet seit</dt><dd>${fmtDate(p.since)} (${ago(p.since)})</dd>
          <dt>Spätestens</dt><dd>${fmtDate(p.deadline)}</dd>
          <dt>Hinweis</dt><dd>Nach dem Eintragen meist 1–10 Min. (DNS-Cache). Nur diesen aktuellen Wert verwenden –
            Werte aus früheren Mails sind ungültig.${total > 1 ? ' Weitere Werte folgen nacheinander.' : ''}</dd>
        </dl></details>
      ${inOverview ? `<button class="btn small" data-act="openCert" data-id="${c.id}">Öffnen</button>` : ''}
    </div>
  </div>`;
}
// Dauerhafter Hinweis bei Zertifikaten mit manuellem DNS-Konto
function manualInfo(c) {
  const n = c.domains.length;
  const next = c.renew_at
    ? (c.renew_at * 1000 <= Date.now() ? '<b>jetzt fällig</b>'
      : `ab <b>${fmtDate(c.renew_at, false)}</b> (in ${Math.ceil((c.renew_at * 1000 - Date.now()) / 86400000)} Tagen)`)
    : 'nach der ersten Ausstellung';
  return `<div class="hint" style="margin-bottom:10px">
    <b>Manuelles DNS</b> · nächste Erneuerung ${next} · ${n} TXT-${n === 1 ? 'Eintrag' : 'Einträge'} je Erneuerung, jedes Mal neuer Wert
    <details style="margin-top:4px"><summary>So läuft es ab</summary>
      <div style="margin:6px 0">Der Wert erscheint hier, in der Übersicht und per Mail → beim DNS-Anbieter überschreiben →
        CertManager erkennt ihn und verteilt das Zertifikat automatisch.</div>${manualGuide(c.domains)}</details>
  </div>`;
}
function updateAttention() {
  const n = S.certs.filter(c => c.manual_txt).length;
  ['overview', 'certs'].forEach(v => $$(`[data-nav="${v}"]`).forEach(b => {  // Seitenleiste + Tab-Leiste
    let dot = $('.nav-dot', b);
    if (n && !dot) { dot = document.createElement('b'); dot.className = 'nav-dot'; b.appendChild(dot); }
    if (dot) { if (n) dot.textContent = n; else dot.remove(); }
  }));
  document.title = (n ? `(${n}) TXT setzen – ` : '') + (S.brand?.title || 'CertManager');
}
function typeLabel(t) { return S.meta?.system_types[t]?.label || t; }
function dnsLabel(p) { return S.meta?.dns_types[p]?.label || p; }

// ------------------------------------------------------------------ Branding
const DEFAULT_COLOR = '#0f766e';
const shieldIcon = color => 'data:image/svg+xml,' + encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="${color}" d="M12 1 3 5v6c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V5l-9-4Zm-1.4 15.2-3.8-3.8 1.4-1.4 2.4 2.4 5.6-5.6 1.4 1.4-7 7Z"/></svg>`);
function brandFromSettings(s) {
  return { title: s.brand_title, name: s.brand_name, color: s.brand_color, logo: s.brand_logo, favicon: s.brand_favicon, support: s.brand_support };
}
// persist=false: nur Vorschau (Einstellungen), wird beim Verlassen ohne Speichern zurückgesetzt
function applyBranding(b, persist = true) {
  b = b || {};
  if (persist) S.brand = b;
  const color = /^#[0-9a-f]{6}$/i.test(b.color || '') ? b.color : DEFAULT_COLOR;
  const n = parseInt(color.slice(1), 16);
  const lum = (0.299 * (n >> 16 & 255) + 0.587 * (n >> 8 & 255) + 0.114 * (n & 255)) / 255;
  const root = document.documentElement.style;
  root.setProperty('--brand', color);
  root.setProperty('--brand-ink', lum > 0.62 ? '#0b1120' : '#ffffff');  // lesbare Schrift auf der Akzentfarbe
  const title = b.title || 'CertManager';
  $$('[data-brand-title]').forEach(e => { e.textContent = title; });
  $$('[data-brand-name]').forEach(e => { e.textContent = b.name || ''; });
  $$('[data-brand-support]').forEach(e => { e.textContent = b.support || ''; });
  $$('[data-brand-logo]').forEach(e => {
    e.classList.toggle('has-logo', !!b.logo);
    e.innerHTML = b.logo ? `<img alt="${esc(title)}" src="${esc(b.logo)}">` : '';
  });
  // Favicon: eigenes Favicon > Logo > Standard-Symbol in Akzentfarbe
  const fav = b.favicon || b.logo || shieldIcon(color);
  $('#favicon').href = fav;
  $('#touchicon').href = b.favicon || b.logo || shieldIcon(color);
  $$('[data-brand-icon]').forEach(e => { e.innerHTML = b.favicon ? `<img alt="" src="${esc(b.favicon)}">` : ''; });
  $$('.side-brand').forEach(e => e.classList.toggle('has-icon', !!b.favicon));
  $('meta[name=theme-color]').content = color;
  if (S.certs) updateAttention(); else document.title = title;
}

// ------------------------------------------------------------------ Login
function showLogin() {
  clearInterval(S.timer);  // keine Aktualisierung mehr ohne Sitzung
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  closeSheet();
}
$('#loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  const f = new FormData(e.target);
  $('#loginErr').textContent = '';
  try {
    await api('POST', '/api/login', { username: f.get('username'), password: f.get('password') });
    e.target.reset();
    await boot();
  } catch (err) { $('#loginErr').textContent = err.message; }
});
async function logout() { await api('POST', '/api/logout'); showLogin(); }
$$('[data-logout]').forEach(b => b.addEventListener('click', logout));

// ------------------------------------------------------------------ Navigation
$$('[data-nav]').forEach(b => b.addEventListener('click', () => go(b.dataset.nav)));
$('[data-more]').addEventListener('click', openMoreMenu);
// Handy/Tablet: Konfiguration und Konto hinter „Mehr"
function openMoreMenu() {
  const item = (nav, label, sub, path) => `<div class="li tap cols-simple" data-m="${nav}">
    <span class="li-ico">${icon(nav)}</span>
    <div class="li-main"><div class="li-title">${label}</div><div class="li-sub">${sub}</div></div><span></span>${icon('chev', 'chev')}</div>`;
  const el = document.createElement('div');
  el.innerHTML = `<div class="sec" style="margin-top:0">Konfiguration</div><div class="lg">
      ${item('dns', 'DNS-Konten', 'Zugänge für die DNS-Challenge')}
      ${item('settings', 'Einstellungen', 'ACME, Zeitplan, E-Mail, Branding')}
      ${item('system', 'System & Updates', 'Update, Backup, Wiederherstellung')}</div>
    <div class="sec">Hilfe</div><div class="lg">
      ${item('help', 'Hilfe & Anleitungen', 'Alle Funktionen, Einrichtung, Fehlersuche')}</div>
    <div class="sec">Konto</div><div class="lg">
      <div class="li tap cols-simple" data-m="logout"><span class="li-ico" style="color:var(--err)">${icon('logout')}</span>
        <div class="li-main"><div class="li-title" style="color:var(--err)">Abmelden</div></div><span></span><span></span></div></div>
    <p class="small muted" style="text-align:center;margin-top:16px">${esc(S.brand?.title || 'CertManager')} ·
      CertManager ${esc(S.meta?.version || '')}${S.brand?.support ? '<br>' + esc(S.brand.support) : ''}</p>`;
  $$('[data-m]', el).forEach(r => r.addEventListener('click', () => {
    closeSheet();
    if (r.dataset.m === 'logout') logout(); else go(r.dataset.m);
  }));
  openSheet('Mehr', el, []);
}
function go(view) {
  if (S.view === 'settings' && S.brand) applyBranding(S.brand);
  S.view = view;
  $$('[data-nav]').forEach(b => b.classList.toggle('active', b.dataset.nav === view));
  $('[data-more]').classList.toggle('active', ['dns', 'settings', 'system', 'help'].includes(view));
  const hash = view === 'help' && S.helpRef ? 'help/' + S.helpRef.replace('#', '/') : view;
  try { history.replaceState(null, '', '#' + hash); } catch (_) { /* ignorieren */ }
  render();
}
async function loadAll() {
  const [certs, dns, systems] = await Promise.all([api('GET', '/api/certs'), api('GET', '/api/dns'), api('GET', '/api/systems')]);
  Object.assign(S, { certs, dns, systems });
}
async function render() {
  const v = $('#view');
  try {
    if (S.view === 'overview') { await loadAll(); S.recentJobs = await api('GET', '/api/jobs?limit=5'); v.innerHTML = viewOverview(); }
    else if (S.view === 'certs') { await loadAll(); v.innerHTML = viewCerts(); }
    else if (S.view === 'dns') { await loadAll(); v.innerHTML = viewDns(); }
    else if (S.view === 'systems') { await loadAll(); v.innerHTML = viewSystems(); }
    else if (S.view === 'jobs') { S.jobs = await api('GET', '/api/jobs?limit=100'); v.innerHTML = viewJobs(); }
    else if (S.view === 'settings') { S.settings = await api('GET', '/api/settings'); v.innerHTML = ''; v.appendChild(viewSettings()); }
    else if (S.view === 'help') { v.innerHTML = viewHelp(); bindHelp(v); }
    else if (S.view === 'system') { if (!(await loadSystem())) return; v.innerHTML = viewSystem(); const l = $('#sysLog', v); if (l) l.scrollTop = l.scrollHeight; }
    if (!['jobs', 'settings', 'system'].includes(S.view)) updateAttention();
    bindView();
    bindCopy(v);
  } catch (e) { if (e.message !== 'Nicht angemeldet') v.innerHTML = `<div class="errbox">${esc(e.message)}</div>`; }
}
function bindView() {
  $$('#view [data-act]').forEach(el => el.addEventListener('click', ev => {
    ev.stopPropagation();
    const { act, id } = el.dataset;
    ACTIONS[act] && ACTIONS[act](id ? Number(id) : undefined, el);
  }));
}
function startPolling() {
  clearInterval(S.timer);
  S.timer = setInterval(() => {
    if (document.hidden || !$('#sheet').classList.contains('hidden')) return;
    if ($('#view').contains(document.activeElement) && document.activeElement.matches('input, textarea, select')) return;
    if ($('#view details[open]')) return;
    if (['overview', 'certs', 'jobs'].includes(S.view)) render();
  }, 10000);
}

// ------------------------------------------------------------------ Views
const ICONS = {
  plus: 'M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6v2Z',
  refresh: 'M17.7 6.3A8 8 0 1 0 19.7 14h-2.1a6 6 0 1 1-1.3-6.3L13 11h7V4l-2.3 2.3Z',
  chev: 'M9.3 6.7 10.7 5.3 17.4 12l-6.7 6.7-1.4-1.4 5.3-5.3-5.3-5.3Z',
  dns: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm-1 17.9A8 8 0 0 1 4.1 13H8a15 15 0 0 0 3 6.9Zm0-8.9H4.1A8 8 0 0 1 11 4.1 15 15 0 0 0 8 11h3Zm2 8.9V13h3.9a15 15 0 0 1-3.9 6.9ZM13 11V4.1A15 15 0 0 1 16.9 11H13Zm2.8 8.2A17 17 0 0 0 18.9 13h1a8 8 0 0 1-4.1 6.2ZM18.9 11a17 17 0 0 0-3.1-6.2A8 8 0 0 1 19.9 11h-1Z',
  settings: 'M19.4 13a7.5 7.5 0 0 0 0-2l2.1-1.6-2-3.5-2.5 1a7.3 7.3 0 0 0-1.7-1L15 3.3h-4l-.4 2.6a7.3 7.3 0 0 0-1.7 1l-2.5-1-2 3.5L6.6 11a7.5 7.5 0 0 0 0 2l-2.1 1.6 2 3.5 2.5-1c.5.4 1.1.7 1.7 1l.4 2.6h4l.4-2.6c.6-.3 1.2-.6 1.7-1l2.5 1 2-3.5L19.4 13ZM12 15.5a3.5 3.5 0 1 1 0-7 3.5 3.5 0 0 1 0 7Z',
  logout: 'M10 17l1.4-1.4L8.8 13H20v-2H8.8l2.6-2.6L10 7l-5 5 5 5ZM4 5h8V3H4a2 2 0 0 0-2 2v14c0 1.1.9 2 2 2h8v-2H4V5Z',
  system: 'M12 4V1L8 5l4 4V6a6 6 0 0 1 5.7 7.9l1.5 1.5A8 8 0 0 0 12 4Zm0 14a6 6 0 0 1-5.7-7.9L4.8 8.6A8 8 0 0 0 12 20v3l4-4-4-4v3Z',
  help: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm1 17h-2v-2h2v2Zm2.1-7.8-.9.9c-.7.7-1.2 1.4-1.2 2.9h-2v-.5c0-1.1.4-2.1 1.2-2.8l1.2-1.3a2 2 0 1 0-3.4-1.4H8a4 4 0 1 1 8 0c0 .9-.4 1.7-.9 2.2Z',
};
const icon = (name, cls = '') => `<svg class="${cls}" viewBox="0 0 24 24"><path d="${ICONS[name]}"/></svg>`;
const VIEW_HELP = { overview: 'uebersicht', certs: 'zertifikate', dns: 'dns', systems: 'systeme', jobs: 'jobs', settings: 'einstellungen', system: 'update' };
function pageHead(title, actions = '', sub = '') {
  const h = VIEW_HELP[S.view] ? `<button class="btn small ghost icon-only" data-help="${VIEW_HELP[S.view]}" title="Hilfe zu dieser Seite">${icon('help')}</button>` : '';
  return `<div class="page-head"><div><h1>${esc(title)}</h1>${sub ? `<div class="page-sub">${sub}</div>` : ''}</div>
    <div class="row">${h}${actions}</div></div>`;
}
const addBtn = (act, label) => `<button class="btn small primary" data-act="${act}">${icon('plus')}<span>${esc(label)}</span></button>`;
const emptyRow = text => `<div class="li empty-row">${text}</div>`;
function certRow(c) {
  const [st, label] = certState(c);
  const pips = c.deployments.map(d => `<span class="pip ${depState(d)[0]}" title="${esc(d.system_name + ': ' + depState(d)[1])}"></span>`).join('');
  const end = c.manual_txt ? badge(['warn', `TXT setzen ${c.manual_txt.step || 1}/${c.manual_txt.total || 1}`]) : badge([st, label]);
  return `<div class="li tap cols-cert" data-act="openCert" data-id="${c.id}">
    <span class="st ${c.manual_txt ? 'warn' : st}"></span>
    <div class="li-main"><div class="li-title">${esc(c.name)}${c.manual ? '<span class="tag">manuell</span>' : ''}${c.enabled ? '' : '<span class="tag">aus</span>'}</div>
      <div class="li-sub">${esc(c.domains.join(', '))}</div></div>
    <div class="li-col show-xl">${esc(S.dns.find(d => d.id === c.dns_account_id)?.name || '–')}</div>
    <div class="li-col hide-sm">${c.not_after ? fmtDate(c.not_after, false) : '–'}</div>
    <div class="li-col hide-sm pips">${pips || '<span class="muted">–</span>'}</div>
    <div class="li-end">${end}</div>${icon('chev', 'chev')}
  </div>`;
}
function certList(certs) {
  return `<div class="lg">
    <div class="lg-head cols-cert hide-sm"><span></span><span>Zertifikat</span><span class="show-xl">DNS</span><span>Gültig bis</span><span>Ziele</span><span>Status</span><span></span></div>
    ${certs.map(certRow).join('') || emptyRow('Noch keine Zertifikate')}</div>`;
}
const JOB_CLS = { ok: 'ok', fehler: 'err', 'läuft': 'info', wartend: 'warn', abgebrochen: 'err' };
function jobRow(j) {
  return `<div class="li tap cols-simple" data-act="openJob" data-id="${j.id}">
    <span class="st ${JOB_CLS[j.status] || ''}"></span>
    <div class="li-main"><div class="li-title">${esc(j.title || j.kind)}</div>
      <div class="li-sub">#${j.id} · ${j.kind === 'issue' ? 'Ausstellung' : 'Deploy'} · ${esc(j.trigger || '')} · ${ago(j.created)}</div></div>
    <div class="li-end">${badge([JOB_CLS[j.status] || '', j.status])}</div>${icon('chev', 'chev')}
  </div>`;
}
function viewOverview() {
  const certs = [...S.certs].sort((a, b) => (a.days_left ?? -999) - (b.days_left ?? -999));
  const cnt = { ok: 0, warn: 0, err: 0 };
  certs.forEach(c => { const s = certState(c)[0]; if (s in cnt) cnt[s]++; });
  const deps = certs.flatMap(c => c.deployments).filter(d => d.enabled);
  const depErr = deps.filter(d => d.last_status === 'fehler').length;
  const actions = certs.filter(c => c.manual_txt);
  return `${pageHead('Übersicht', `<button class="btn small" data-act="checkNow" title="Fälligkeiten jetzt prüfen">${icon('refresh')}<span class="hide-xs">Prüfen</span></button>${addBtn('newCert', 'Zertifikat')}`)}
    <div class="ov">
      <div class="ov-kpis kpis">
        <div class="kpi"><b class="ok">${cnt.ok}</b><span>gültig</span></div>
        <div class="kpi"><b class="${cnt.warn ? 'warn' : ''}">${cnt.warn}</b><span>bald fällig</span></div>
        <div class="kpi"><b class="${cnt.err ? 'err' : ''}">${cnt.err}</b><span>kritisch</span></div>
        <div class="kpi"><b class="${depErr ? 'err' : ''}">${depErr}<small>/${deps.length}</small></b><span>Ziel-Fehler</span></div>
      </div>
      ${actions.length ? `<div class="ov-actions">${actions.map(c => manualActionBox(c, true)).join('')}</div>` : ''}
      <div class="ov-certs">${certs.length ? `<div class="sec">Zertifikate <span class="muted">nach Dringlichkeit</span></div>${certList(certs)}`
        : `<div class="lg">${emptyRow(`Noch keine Zertifikate – ${S.dns.length ? '' : '1. DNS-Konto anlegen · '}2. Zertifikat anlegen · 3. Ziele zuordnen
            <br><br><button class="btn small primary" data-act="${S.dns.length ? 'newCert' : 'goDns'}">${S.dns.length ? 'Zertifikat anlegen' : 'DNS-Konto anlegen'}</button>`)}</div>`}</div>
      ${S.recentJobs?.length ? `<div class="ov-jobs"><div class="sec">Letzte Jobs <button class="btn small ghost" data-act="goJobs">alle</button></div>
        <div class="lg">${S.recentJobs.map(jobRow).join('')}</div></div>` : ''}
    </div>`;
}
function viewCerts() {
  return `${pageHead('Zertifikate', addBtn('newCert', 'Neu'), `${S.certs.length} insgesamt`)}${certList(S.certs)}`;
}
function viewDns() {
  return `${pageHead('DNS-Konten', addBtn('newDns', 'Neu'))}
    <div class="lg">${S.dns.map(d => `<div class="li tap cols-simple" data-act="editDns" data-id="${d.id}">
      <span class="st ${d.used ? 'ok' : ''}"></span>
      <div class="li-main"><div class="li-title">${esc(d.name)}</div>
        <div class="li-sub">${esc(dnsLabel(d.provider))}${d.provider === 'lego' ? ' · ' + esc(d.config.provider_code) : ''}</div></div>
      <div class="li-end"><span class="badge">${d.used} Zert.</span></div>${icon('chev', 'chev')}
    </div>`).join('') || emptyRow('Noch kein DNS-Konto')}</div>`;
}
function viewSystems() {
  return `${pageHead('Zielsysteme', addBtn('newSystem', 'Neu'))}
    <div class="lg">${S.systems.map(s => `<div class="li tap cols-simple" data-act="editSystem" data-id="${s.id}">
      <span class="st ${s.used ? 'ok' : ''}"></span>
      <div class="li-main"><div class="li-title">${esc(s.name)}</div>
        <div class="li-sub">${esc(typeLabel(s.type))}${s.config.host ? ' · ' + esc(s.config.host) : ''}</div></div>
      <div class="li-end"><span class="badge">${s.used} Zuordn.</span></div>${icon('chev', 'chev')}
    </div>`).join('') || emptyRow('Noch keine Zielsysteme')}</div>`;
}
function viewJobs() {
  return `${pageHead('Jobs', '', 'letzte 100')}<div class="lg">${S.jobs.map(jobRow).join('') || emptyRow('Noch keine Jobs')}</div>`;
}

// ------------------------------------------------------------------ System & Updates (ausgeführt vom Updater-Container)
const SYS_ACTION = { check: 'Suche nach Updates', backup: 'Backup', update: 'Update', restore: 'Wiederherstellung', delete: 'Backup löschen' };
const fmtSize = b => b >= 1e9 ? (b / 1e9).toFixed(1).replace('.', ',') + ' GB' : b >= 1e6 ? Math.round(b / 1e6) + ' MB' : Math.round((b || 0) / 1e3) + ' kB';
const shortSha = c => (c || '').slice(0, 7);
// Lädt den Stand; während eines Updates ist der CertManager kurz weg – dann alten Stand behalten und weiter abfragen
async function loadSystem() {
  try {
    const sys = await api('GET', '/api/system');
    // nach einem Neustart (Update, Wiederherstellung) Oberfläche neu laden – ggf. ist es eine andere Version
    if (S.sysDown || (sys.commit || '') !== (S.meta.commit || '') || sys.version !== S.meta.version) { location.reload(); return false; }
    S.sys = sys; S.sysDown = false;
  } catch (e) {
    if (e.message === 'Nicht angemeldet' || !S.sys) throw e;
    S.sysDown = true;
  }
  const u = S.sys.updater;
  clearTimeout(S.sysTimer);
  S.sysTimer = setTimeout(sysTick, S.sysDown || u.busy || u.pending ? 2500 : 15000);
  return true;
}
function sysTick() {
  if (S.view !== 'system') return;
  const busy = $('#view').contains(document.activeElement) && document.activeElement.matches('input, textarea, select');
  if (document.hidden || busy || !$('#sheet').classList.contains('hidden') || $('#view details[open]:not(.syslog)')) {
    clearTimeout(S.sysTimer); S.sysTimer = setTimeout(sysTick, 2500); return;
  }
  render();
}
function viewSystem() {
  const { version, commit, updater: u, check: ch, backups: bk, log } = S.sys;
  const running = u.busy || u.pending;
  let out = pageHead('System & Updates', `<button class="btn small" data-act="sysRefresh">${icon('refresh')}<span>Aktualisieren</span></button>`,
    `CertManager ${esc(version)}${commit ? ' · Stand ' + esc(commit) : ''}`);
  if (S.sysDown) out += `<div class="hint">Verbindung unterbrochen – der CertManager ist während Backup, Update oder Wiederherstellung kurz angehalten. Die Seite lädt automatisch neu, sobald er wieder erreichbar ist.</div>`;
  if (!u.alive) out += `<div class="warnbox"><b>Der Updater-Container läuft nicht.</b> Update, Backup und Wiederherstellung aus der Oberfläche
    brauchen ihn. Auf dem Docker-Host im Projektordner starten:<pre class="log">docker compose up -d --build updater</pre>
    Ohne Updater gehen dieselben Aktionen über die Konsole: <code>./cm.sh update</code>, <code>./cm.sh backup</code>, <code>./cm.sh restore &lt;Backup&gt;</code>.
    ${helpLink('update#einrichtung', 'Einrichtung')}</div>`;

  // Version und Updates
  let upd;
  if (!ch) upd = `<p class="muted small">Noch nicht nach Updates gesucht.</p>`;
  else if (!ch.ok) upd = `<div class="errbox">Repository nicht erreichbar: ${esc(ch.error || 'unbekannter Fehler')}</div>
    <p class="small muted">Zugang einrichten: ${helpLink('update#repository', 'Repository-Zugang')}</p>`;
  else if (ch.behind > 0) upd = `<div class="row" style="margin-bottom:8px">${badge(['warn', ch.behind === 1 ? '1 Änderung verfügbar' : `${ch.behind} Änderungen verfügbar`])}
      <span class="small muted">${esc(shortSha(ch.current))} → ${esc(shortSha(ch.remote))}</span></div>
    <div class="lg">${ch.commits.map(c => `<div class="li cols-simple"><span></span><div class="li-main"><div class="li-title">${esc(c.subject)}</div>
      <div class="li-sub">${esc(c.sha)} · ${fmtDate(Date.parse(c.date) / 1000)}</div></div><span></span><span></span></div>`).join('')}</div>`;
  else upd = `<div class="row">${badge(['ok', 'aktuell'])}<span class="small muted">keine neuen Änderungen im Repository</span></div>`;
  out += `<div class="sec">Version</div><div class="card">
    <dl class="kv">
      <dt>Version</dt><dd>${esc(version)}</dd>
      <dt>Code-Stand</dt><dd>${ch?.current ? `<code>${esc(shortSha(ch.current))}</code> ${esc(ch.current_subject || '')} <span class="muted small">${fmtDate(Date.parse(ch.current_date) / 1000, false)}</span>` : esc(commit || 'unbekannt')}</dd>
      ${ch?.branch ? `<dt>Branch</dt><dd>${esc(ch.branch)}</dd>` : ''}
      <dt>Zuletzt geprüft</dt><dd>${ch?.checked ? ago(ch.checked) : 'nie'}</dd>
    </dl>
    <div style="margin-top:12px">${upd}</div>
    <div class="row" style="margin-top:12px">
      <button class="btn small" data-act="sysCheck" ${!u.alive || running ? 'disabled' : ''}>${icon('refresh')}<span>Auf Updates prüfen</span></button>
      ${ch?.ok && ch.behind > 0 ? `<button class="btn small primary" data-act="sysUpdate" ${!u.alive || running ? 'disabled' : ''}>${icon('system')}<span>Update installieren</span></button>` : ''}
    </div>
    <p class="small muted" style="margin-top:10px">Vor jedem Update wird automatisch ein komplettes Backup erstellt. Startet die neue Version nicht,
      kehrt der Updater selbstständig zum Stand davor zurück. ${helpLink('update#ablauf', 'Ablauf')}</p></div>`;

  // Laufende / letzte Aktion
  if (u.action || running) {
    const name = SYS_ACTION[(u.action || '').split(' ')[0]] || u.action || 'Auftrag';
    const st = running ? badge(['info', u.pending && !u.busy ? 'wartet' : 'läuft']) : badge(u.result === 'ok' ? ['ok', 'erfolgreich'] : ['err', 'fehlgeschlagen']);
    out += `<div class="sec">${running ? 'Laufende Aktion' : 'Letzte Aktion'}</div><div class="card" data-state="${running ? 'info' : u.result === 'ok' ? 'ok' : 'err'}">
      <div class="row" style="justify-content:space-between"><div class="card-title">${esc(name)}${u.action?.includes(' ') ? ' <span class="muted small">' + esc(u.action.split(' ').slice(1).join(' ')) + '</span>' : ''}</div>${st}</div>
      <div class="card-sub">${running ? 'gestartet ' + ago(u.started) : 'beendet ' + fmtDate(u.finished)}${!running && u.message ? ' · ' + esc(u.message) : ''}</div>
      ${log ? (running ? `<pre class="log" id="sysLog" style="margin-top:10px;max-height:340px;overflow:auto">${esc(log)}</pre>`
        : `<details class="syslog" style="margin-top:8px"><summary class="small">Protokoll anzeigen</summary><pre class="log" id="sysLog" style="max-height:340px;overflow:auto">${esc(log)}</pre></details>`) : ''}
    </div>`;
  }

  // Backups
  const list = bk?.backups || [];
  out += `<div class="sec">Backups <span class="row">
      <button class="btn small" data-act="sysBackup" ${!u.alive || running ? 'disabled' : ''}>${icon('plus')}<span>Backup erstellen</span></button></span></div>
    <div class="lg">${list.map(b => `<div class="li bkrow">
      <div class="li-main"><div class="li-title">${esc(b.note || b.file)}</div>
        <div class="li-sub">${fmtDate(b.mtime)} · ${fmtSize(b.size)} · Stand ${esc(shortSha(b.commit) || '?')}${b.has_image ? ' · mit Image' : ' · ohne Image'} · <span title="${esc(b.file)}">${esc(b.file)}</span></div></div>
      <div class="row">
        <button class="btn small" data-act="sysRestore" data-name="${esc(b.file)}" ${!u.alive || running ? 'disabled' : ''}>Wiederherstellen</button>
        <button class="btn small danger" data-act="sysDelete" data-name="${esc(b.file)}" ${!u.alive || running ? 'disabled' : ''}>Löschen</button>
      </div></div>`).join('') || emptyRow(u.alive ? 'Noch keine Backups' : 'Backups werden angezeigt, sobald der Updater läuft')}</div>
    ${bk ? `<p class="small muted" style="margin-top:6px">Ablage <code>${esc(bk.dir)}</code> auf dem Docker-Host · frei ${fmtSize(bk.free)} ·
      ${bk.keep > 0 ? `die letzten ${bk.keep} werden aufbewahrt` : 'unbegrenzt aufbewahrt'} (CM_BACKUP_KEEP) · ${helpLink('update#backup', 'Was wird gesichert?')}</p>` : ''}`;
  return out;
}
async function sysAction(body, okMsg) {
  try {
    await api('POST', '/api/system/action', body);
  } catch (e) {
    if (e.message.includes('laufen gerade Aufträge') && confirm(e.message + '\n\nTrotzdem fortfahren?')) return sysAction({ ...body, force: true }, okMsg);
    return toast(e.message, true);
  }
  toast(okMsg);
  render();
}
const SYS_ACTIONS = {
  sysRefresh: () => render(),
  sysCheck: () => sysAction({ action: 'check' }, 'Suche nach Updates gestartet'),
  sysUpdate: () => {
    const ch = S.sys.check;
    if (!confirm(`Update auf ${shortSha(ch.remote)} installieren (${ch.behind} Änderung${ch.behind === 1 ? '' : 'en'})?\n\n`
      + 'Ablauf: komplettes Backup → neue Version holen und bauen → Neustart → Kontrolle. '
      + 'Der CertManager ist dabei ca. 1–3 Minuten nicht erreichbar. Startet die neue Version nicht, wird das Backup automatisch eingespielt.')) return;
    sysAction({ action: 'update' }, 'Update gestartet');
  },
  sysBackup: () => {
    const note = prompt('Notiz zum Backup (optional), z. B. „vor Umbau Sophos“:', '');
    if (note === null) return;
    sysAction({ action: 'backup', note }, 'Backup gestartet');
  },
  sysRestore: (_, el) => {
    const b = (S.sys.backups?.backups || []).find(x => x.file === el.dataset.name) || { file: el.dataset.name };
    if (!confirm(`Backup „${b.note || b.file}“ vom ${fmtDate(b.mtime)} einspielen?\n\n`
      + 'Daten (Zertifikate, Zielsysteme, DNS-Konten, Jobs, Einstellungen), die .env und der Programmstand werden auf den Stand des Backups gesetzt. '
      + 'Alles, was danach geändert wurde, geht verloren.\n\nVorher wird automatisch ein Sicherheits-Backup des aktuellen Stands erstellt. '
      + 'Der CertManager ist dabei kurz nicht erreichbar.')) return;
    sysAction({ action: 'restore', name: b.file }, 'Wiederherstellung gestartet');
  },
  sysDelete: (_, el) => {
    if (!confirm(`Backup ${el.dataset.name} endgültig löschen?`)) return;
    sysAction({ action: 'delete', name: el.dataset.name }, 'Wird gelöscht');
  },
};

// ------------------------------------------------------------------ Hilfe (Inhalte in help.js)
const SYS_HELP = { sophos: 'sophos', windows_ssh: 'windows', windows_pull: 'windows-pull', linux_sftp: 'linux', windows_smb: 'smb' };
const DNS_HELP = { cloudflare: 'dns-cloudflare', manual: 'dns-manuell', strato: 'dns-weitere#strato', hosteurope: 'dns-weitere#hosteurope',
  lego: 'dns-weitere#lego' };
const helpLink = (ref, label = 'Hilfe') => `<a class="help-link" href="#help/${esc(ref.replace('#', '/'))}" data-help="${esc(ref)}">${icon('help')}${esc(label)}</a>`;
const HELP_TEXT = new Map();  // Volltext je Thema für die Suche (einmalig aufgebaut)
function helpText(t) {
  if (!HELP_TEXT.has(t.id)) {
    const d = document.createElement('div');
    d.innerHTML = t.body.replace(/</g, ' <');  // Leerzeichen zwischen Zellen/Absätzen für Suche und Ausschnitt
    HELP_TEXT.set(t.id, (t.title + ' ' + d.textContent).replace(/\s+/g, ' '));
  }
  return HELP_TEXT.get(t.id);
}
function openHelp(ref) {
  S.helpRef = ref;
  S.helpQuery = '';
  if (!$('#sheet').classList.contains('hidden')) closeSheet();
  go('help');
}
// Klick auf einen Hilfe-Verweis irgendwo in der App (Seiten, Dialoge, Hilfetexte)
document.addEventListener('click', e => {
  const a = e.target.closest('[data-help]');
  if (!a) return;
  e.preventDefault();
  e.stopPropagation();
  openHelp(a.dataset.help);
});
function helpSearch(q) {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  const hits = HELP.map(t => ({ t, text: helpText(t) })).filter(({ text }) => words.every(w => text.toLowerCase().includes(w)));
  const mark = s => words.reduce((acc, w) => acc.replace(new RegExp(`(${w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`, 'gi'), '\u0001$1\u0002'), s);
  const out = s => esc(mark(s)).replace(/\u0001/g, '<mark>').replace(/\u0002/g, '</mark>');
  if (!hits.length) return `<p class="muted">Keine Treffer für „${esc(q)}“.</p>`;
  return `<p class="muted">${hits.length} Treffer für „${esc(q)}“</p>` + hits.map(({ t, text }) => {
    const i = Math.max(0, text.toLowerCase().indexOf(words[0]) - 70);
    const snip = (i ? '…' : '') + text.slice(i, i + 220) + (i + 220 < text.length ? '…' : '');
    return `<a class="help-hit" data-help="${t.id}"><b>${out(t.title)}</b><span class="muted"> · ${esc(t.group)}</span><br>
      <span class="small">${out(snip)}</span></a>`;
  }).join('');
}
function viewHelp() {
  const [id, sec] = (S.helpRef || 'start').split('#');
  const topic = HELP.find(t => t.id === id) || HELP[0];
  const idx = HELP.indexOf(topic);
  const prev = HELP[idx - 1], next = HELP[idx + 1];
  const secs = [...topic.body.matchAll(/<h3 id="([^"]+)">(.*?)<\/h3>/g)];
  const toc = HELP_GROUPS.map(g => `<div class="help-grp">${esc(g)}</div>` + HELP.filter(t => t.group === g).map(t => `
      <a data-help="${t.id}" class="${t === topic ? 'active' : ''}">${esc(t.title)}</a>
      ${t === topic && secs.length ? `<div class="help-secs">${secs.map(m => `<a data-help="${t.id}#${m[1]}">${m[2]}</a>`).join('')}</div>` : ''}`).join('')).join('');
  const q = S.helpQuery || '';
  return `${pageHead('Hilfe & Anleitungen', '', 'Bedienung, Einrichtung der Zielsysteme, Fehlersuche')}
    <div class="help">
      <aside class="help-side">
        <input type="search" class="help-q" placeholder="Hilfe durchsuchen …" value="${esc(q)}" aria-label="Hilfe durchsuchen">
        <select class="help-pick" aria-label="Thema wählen">${HELP_GROUPS.map(g => `<optgroup label="${esc(g)}">${HELP.filter(t => t.group === g)
          .map(t => `<option value="${t.id}" ${t === topic ? 'selected' : ''}>${esc(t.title)}</option>`).join('')}</optgroup>`).join('')}</select>
        <nav class="help-toc">${toc}</nav>
      </aside>
      <article class="help-doc card">
        <div class="help-results" ${q ? '' : 'hidden'}>${q ? helpSearch(q) : ''}</div>
        <div class="help-body" ${q ? 'hidden' : ''} data-sec="${esc(sec || '')}">
          <div class="help-crumb">${esc(topic.group)}</div>
          <h2>${esc(topic.title)}</h2>
          ${topic.body}
          <div class="help-pager">
            ${prev ? `<a data-help="${prev.id}">← ${esc(prev.title)}</a>` : '<span></span>'}
            ${next ? `<a data-help="${next.id}">${esc(next.title)} →</a>` : '<span></span>'}
          </div>
        </div>
      </article>
    </div>`;
}
function bindHelp(v) {
  const q = $('.help-q', v), res = $('.help-results', v), body = $('.help-body', v);
  q.addEventListener('input', () => {
    S.helpQuery = q.value.trim();
    res.hidden = !S.helpQuery;
    body.hidden = !!S.helpQuery;
    res.innerHTML = S.helpQuery ? helpSearch(S.helpQuery) : '';
  });
  $('.help-pick', v).addEventListener('change', e => openHelp(e.target.value));
  const sec = body.dataset.sec;
  const target = sec && $(`.help-body [id="${CSS.escape(sec)}"]`, v);
  if (target) { target.classList.add('flash'); target.scrollIntoView({ block: 'start' }); }
  else window.scrollTo(0, 0);
  if (S.helpQuery) q.focus();
}

// ------------------------------------------------------------------ Sheet
function openSheet(title, bodyEl, buttons = []) {
  $('#sheetTitle').textContent = title;
  const body = $('#sheetBody');
  body.innerHTML = '';
  if (typeof bodyEl === 'string') body.innerHTML = bodyEl; else body.appendChild(bodyEl);
  const foot = $('#sheetFoot');
  foot.innerHTML = '';
  buttons.forEach(b => {
    const btn = document.createElement('button');
    btn.className = 'btn ' + (b.cls || '');
    btn.textContent = b.label;
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try { await b.onClick(); } catch (_) { /* Meldung bereits angezeigt */ } finally { btn.disabled = false; }
    });
    foot.appendChild(btn);
  });
  $('#sheet').classList.remove('hidden');
  document.body.style.overflow = 'hidden';
  body.scrollTop = 0;
}
function closeSheet() {
  $('#sheet').classList.add('hidden');
  document.body.style.overflow = '';
  clearInterval(S.sheetTimer);
}
$('#sheetClose').addEventListener('click', () => { closeSheet(); render(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('#sheet').classList.contains('hidden')) { closeSheet(); render(); } });

// ------------------------------------------------------------------ Form-Builder
function fieldVisible(f, get) {
  if (!f.show_if) return true;
  return Object.entries(f.show_if).every(([k, v]) => (Array.isArray(v) ? v.includes(get(k)) : get(k) === v));
}
function buildForm(fields, values = {}) {
  const form = document.createElement('div');
  form.className = 'form';
  const inputs = {};
  const get = k => {
    const i = inputs[k];
    if (!i) return values[k] ?? (fields.find(f => f.key === k) || {}).default;
    return i.value();
  };
  fields.forEach(f => {
    const wrap = document.createElement('div');
    wrap.className = 'field';
    wrap.dataset.key = f.key;
    const val = values[f.key] ?? f.default ?? (f.type === 'bool' ? false : '');
    const help = f.help ? `<span class="help">${esc(f.help)}</span>` : '';
    if (f.type === 'bool') {
      wrap.innerHTML = `<label class="switch"><span>${esc(f.label)}${help ? '<br>' + help : ''}</span><input type="checkbox"></label>`;
      const el = $('input', wrap); el.checked = !!val;
      inputs[f.key] = { value: () => el.checked, el };
    } else if (f.type === 'select') {
      wrap.innerHTML = `<label>${esc(f.label)}<select>${f.options.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('')}</select>${help}</label>`;
      const el = $('select', wrap); el.value = val;
      inputs[f.key] = { value: () => el.value, el };
    } else if (f.type === 'textarea') {
      wrap.innerHTML = `<label>${esc(f.label)}<textarea spellcheck="false"></textarea>${help}</label>`;
      const el = $('textarea', wrap); el.value = val;
      if (f.secret && val === MASK) el.placeholder = 'gespeichert – leer lassen = unverändert';
      inputs[f.key] = { value: () => (f.secret && el.value === '' && val === MASK) ? MASK : el.value, el };
    } else if (f.type === 'lego_provider') {
      wrap.innerHTML = `<label>${esc(f.label)}<input list="legoList" autocomplete="off" placeholder="Name oder Code suchen …">
        <datalist id="legoList">${S.meta.lego_providers.map(p => `<option value="${esc(p.code)}">${esc(p.name)}</option>`).join('')}</datalist>
        <span class="help" data-role="lname"></span></label>`;
      const el = $('input', wrap); el.value = val;
      inputs[f.key] = { value: () => el.value.trim(), el };
    } else if (f.type === 'env') {
      wrap.innerHTML = `<div class="help">${esc(f.label)}</div><div class="list" data-role="env"></div>
        <button type="button" class="btn small ghost" data-role="addEnv">+ Variable hinzufügen</button>`;
      const box = $('[data-role=env]', wrap);
      const cur = { ...(val || {}) };
      const addRow = (k = '', v = '', desc = '', fixed = false) => {
        const row = document.createElement('div');
        row.className = 'env-row';
        row.innerHTML = `<label><span class="k">${fixed ? esc(k) : 'Variable'}</span>${fixed ? '' : '<input class="ek" placeholder="NAME">'}
          ${desc ? `<span class="d">${esc(desc)}</span>` : ''}</label>
          <label><span class="d">Wert</span><input class="ev" autocomplete="off"></label>`;
        if (!fixed) $('.ek', row).value = k;
        row.dataset.key = k;
        row.dataset.fixed = fixed ? '1' : '';
        const ev = $('.ev', row);
        ev.value = v === MASK ? '' : v;
        ev.type = /PASS|SECRET|TOKEN|KEY/i.test(k) ? 'password' : 'text';
        if (v === MASK) { ev.placeholder = 'gespeichert – leer = unverändert'; row.dataset.masked = '1'; }
        box.appendChild(row);
      };
      const renderKnown = async code => {
        box.innerHTML = '';
        const nameEl = $('[data-role=lname]', form);
        let p = null;
        if (code && S.meta.lego_providers.some(x => x.code === code)) {
          try { p = await api('GET', '/api/lego/' + encodeURIComponent(code)); } catch (_) { p = null; }
        }
        if (nameEl) nameEl.innerHTML = p ? `${esc(p.name)} – <a href="https://go-acme.github.io/lego${esc(p.url)}" target="_blank" rel="noopener">Doku</a>` : '';
        const used = new Set();
        if (p) {
          Object.entries(p.credentials).forEach(([k, d]) => { addRow(k, cur[k] ?? '', d, true); used.add(k); });
          Object.entries(p.additional).forEach(([k, d]) => { if (k in cur) { addRow(k, cur[k], d, true); used.add(k); } });
        }
        Object.entries(cur).forEach(([k, v]) => { if (!used.has(k)) addRow(k, v, '', false); });
        if (p && Object.keys(p.additional).length) {
          const det = document.createElement('details');
          det.innerHTML = `<summary>Weitere Optionen (${Object.keys(p.additional).length})</summary>
            <div class="small muted">${Object.entries(p.additional).map(([k, d]) => `<div><span class="mono">${esc(k)}</span> – ${esc(d)}</div>`).join('')}</div>`;
          box.appendChild(det);
        }
      };
      form._renderEnv = renderKnown;
      $('[data-role=addEnv]', wrap).addEventListener('click', () => addRow('', '', '', false));
      inputs[f.key] = {
        value: () => {
          const out = {};
          $$('.env-row', box).forEach(r => {
            const k = r.dataset.fixed ? r.dataset.key : $('.ek', r).value.trim();
            let v = $('.ev', r).value;
            if (v === '' && r.dataset.masked) v = MASK;
            if (k && v !== '') out[k] = v;
          });
          return out;
        }, el: box,
      };
    } else {
      const type = ['password', 'number', 'color'].includes(f.type) ? f.type : 'text';
      wrap.innerHTML = `<label>${esc(f.label)}${f.required ? ' *' : ''}<input type="${type}" autocomplete="off" spellcheck="false"${type === 'number' ? ' inputmode="numeric"' : ''}>${help}</label>`;
      const el = $('input', wrap);
      if (f.secret && val === MASK) { el.value = ''; el.placeholder = 'gespeichert – leer lassen = unverändert'; }
      else el.value = val;
      inputs[f.key] = {
        value: () => {
          if (f.secret && el.value === '' && val === MASK) return MASK;
          if (type === 'number') return el.value === '' ? '' : Number(el.value);
          return el.value.trim();
        }, el,
      };
    }
    form.appendChild(wrap);
  });
  const refresh = () => fields.forEach(f => {
    const w = $(`.field[data-key="${f.key}"]`, form);
    if (w) w.classList.toggle('hidden', !fieldVisible(f, get));
  });
  form.addEventListener('change', refresh);
  refresh();
  const lp = fields.find(f => f.type === 'lego_provider');
  if (lp && form._renderEnv) {
    const el = inputs[lp.key].el;
    form._renderEnv(el.value.trim());
    el.addEventListener('change', () => form._renderEnv(el.value.trim()));
  }
  form.collect = () => {
    const out = {};
    fields.forEach(f => { if (fieldVisible(f, get)) out[f.key] = inputs[f.key].value(); else if (values[f.key] !== undefined) out[f.key] = values[f.key]; });
    return out;
  };
  return form;
}
function nameField(label, value) {
  const d = document.createElement('div');
  d.className = 'field';
  d.innerHTML = `<label>${esc(label)} *<input data-role="name" autocomplete="off"></label>`;
  $('input', d).value = value || '';
  return d;
}

// ------------------------------------------------------------------ DNS
function dnsEditor(acc) {
  const wrap = document.createElement('div');
  wrap.className = 'form';
  wrap.appendChild(nameField('Bezeichnung', acc?.name));
  const sel = document.createElement('div');
  sel.className = 'field';
  sel.innerHTML = `<label>Typ<select data-role="type">${Object.entries(S.meta.dns_types).map(([k, v]) => `<option value="${k}">${esc(v.label)}</option>`).join('')}</select></label>`;
  wrap.appendChild(sel);
  const slot = document.createElement('div');
  wrap.appendChild(slot);
  const typeSel = $('select', sel);
  typeSel.value = acc?.provider || 'cloudflare';
  if (acc) typeSel.disabled = acc.used > 0;
  let form;
  const draw = () => {
    const t = S.meta.dns_types[typeSel.value];
    slot.innerHTML = `<div class="hint">${esc(t.hint)} ${helpLink(DNS_HELP[typeSel.value] || 'dns', 'Anleitung')}</div><br>`;
    form = buildForm(t.fields, acc && acc.provider === typeSel.value ? acc.config : {});
    slot.appendChild(form);
  };
  typeSel.addEventListener('change', draw);
  draw();
  const save = async () => {
    const body = { name: $('[data-role=name]', wrap).value.trim(), provider: typeSel.value, config: form.collect() };
    await guarded(() => acc ? api('PUT', `/api/dns/${acc.id}`, body) : api('POST', '/api/dns', body), 'Gespeichert');
    closeSheet(); render();
  };
  const btns = [{ label: 'Speichern', cls: 'primary', onClick: save }];
  if (acc) btns.unshift({ label: 'Löschen', cls: 'danger', onClick: async () => {
    if (!confirm(`DNS-Konto "${acc.name}" löschen?`)) return;
    await guarded(() => api('DELETE', `/api/dns/${acc.id}`), 'Gelöscht'); closeSheet(); render();
  } });
  openSheet(acc ? 'DNS-Konto bearbeiten' : 'Neues DNS-Konto', wrap, btns);
}

// ------------------------------------------------------------------ Systeme
function systemEditor(sys) {
  const wrap = document.createElement('div');
  wrap.className = 'form';
  wrap.appendChild(nameField('Bezeichnung', sys?.name));
  const sel = document.createElement('div');
  sel.className = 'field';
  sel.innerHTML = `<label>Typ<select data-role="type">${Object.entries(S.meta.system_types).map(([k, v]) => `<option value="${k}">${esc(v.label)}</option>`).join('')}</select></label>`;
  wrap.appendChild(sel);
  const slot = document.createElement('div');
  wrap.appendChild(slot);
  const out = document.createElement('div');
  wrap.appendChild(out);
  const typeSel = $('select', sel);
  typeSel.value = sys?.type || 'sophos';
  if (sys) typeSel.disabled = sys.used > 0;
  let form;
  const draw = () => {
    const t = S.meta.system_types[typeSel.value];
    slot.innerHTML = `<div class="hint">${esc(t.hint)} ${helpLink(SYS_HELP[typeSel.value] || 'systeme', 'Anleitung')}</div><br>`;
    form = buildForm(t.fields, sys && sys.type === typeSel.value ? sys.config : {});
    slot.appendChild(form);
  };
  typeSel.addEventListener('change', draw);
  draw();
  // Pull-Agent: Zuordnungen mit Installationsanleitung direkt am System anzeigen
  if (sys && sys.type === 'windows_pull') {
    const box = document.createElement('div');
    const rows = S.certs.map(c => ({ c, d: c.deployments.find(x => x.system_id === sys.id) }));
    box.innerHTML = `<h3>Agent-Installation</h3>
      <div class="hint">Der Agent wird <b>je Zertifikat</b> installiert: Zertifikat zuordnen, dann „Installation" öffnen –
        dort stehen alle Schritte und Befehle für den Server.</div><br>
      <div class="list">${rows.map(({ c, d }) => `<div class="card">
        <div class="spread"><div class="card-title">${esc(c.name)}</div>${d ? badge(depState(d)) : badge(['', 'nicht zugeordnet'])}</div>
        <div class="card-sub">${esc(c.domains.join(', '))}${d ? ` · Agent zuletzt: ${ago(d.last_seen)}` : ''}</div>
        <div class="row" style="margin-top:10px">${d
          ? `<button type="button" class="btn small primary" data-g="${c.id}">Installation</button>`
          : `<button type="button" class="btn small" data-z="${c.id}">Diesem Server zuordnen</button>`}</div>
      </div>`).join('') || '<div class="card empty">Noch keine Zertifikate</div>'}</div>`;
    $$('[data-g]', box).forEach(b => b.addEventListener('click', () => {
      const r = rows.find(x => x.c.id === Number(b.dataset.g)); agentGuide(r.c, r.d);
    }));
    $$('[data-z]', box).forEach(b => b.addEventListener('click', () => depEditor(rows.find(x => x.c.id === Number(b.dataset.z)).c, null, sys.id)));
    wrap.appendChild(box);
  }
  const body = () => ({ name: $('[data-role=name]', wrap).value.trim(), type: typeSel.value, config: form.collect() });
  let current = sys;
  const save = async (quiet) => {
    current = await guarded(() => current ? api('PUT', `/api/systems/${current.id}`, body()) : api('POST', '/api/systems', body()), quiet ? null : 'Gespeichert');
    return current;
  };
  const btns = [
    { label: 'Speichern & testen', onClick: async () => {
      const s = await save(true);
      out.innerHTML = '<p class="muted">Teste Verbindung …</p>';
      const r = await api('POST', `/api/systems/${s.id}/test`);
      out.innerHTML = `<div class="${r.ok ? 'hint' : 'errbox'}">${esc(r.message)}${r.log?.length ? '<br>' + r.log.map(esc).join('<br>') : ''}</div>`;
      const fresh = (await api('GET', '/api/systems')).find(x => x.id === s.id);
      if (fresh?.config?.host_key) { const hk = $('.field[data-key="host_key"] input', wrap); if (hk) hk.value = fresh.config.host_key; }
    } },
    { label: 'Speichern', cls: 'primary', onClick: async () => {
      const s = await save(false);
      if (s.type === 'windows_pull') { await loadAll(); return systemEditor(S.systems.find(x => x.id === s.id) || s); }  // weiter zur Agent-Installation
      closeSheet(); render();
    } },
  ];
  if (sys) btns.unshift({ label: 'Löschen', cls: 'danger', onClick: async () => {
    if (!confirm(`System "${sys.name}" löschen?`)) return;
    await guarded(() => api('DELETE', `/api/systems/${sys.id}`), 'Gelöscht'); closeSheet(); render();
  } });
  openSheet(sys ? 'System bearbeiten' : 'Neues System', wrap, btns);
}

// ------------------------------------------------------------------ Zertifikate
function certEditor(c) {
  if (!S.dns.length) { toast('Zuerst ein DNS-Konto anlegen', true); go('dns'); return; }
  const wrap = document.createElement('div');
  wrap.className = 'form';
  wrap.appendChild(nameField('Bezeichnung', c?.name));
  const f = document.createElement('div');
  f.innerHTML = `
    <div class="field"><label>Domains * <textarea data-role="domains" placeholder="example.de&#10;*.example.de"></textarea>
      <span class="help">Eine Domain je Zeile, Wildcards mit *.  Alle Namen müssen über das gewählte DNS-Konto (oder per CNAME-Delegation) erreichbar sein. ${helpLink('wildcard', 'Wildcards')}</span></label></div><br>
    <div class="field"><label>DNS-Konto<select data-role="dns">${S.dns.map(d => `<option value="${d.id}">${esc(d.name)} (${esc(dnsLabel(d.provider))})</option>`).join('')}</select></label></div>
    <div data-role="manualHelp" style="margin-top:12px"></div><br>
    <div class="field"><label>Schlüsseltyp<select data-role="key">${S.meta.key_types.map(k => `<option>${k}</option>`).join('')}</select>
      <span class="help">RSA2048 ist am kompatibelsten (Sophos, ältere Windows-Server). ${helpLink('zertifikate#anlegen', 'Hilfe')}</span></label></div><br>
    <label class="switch"><span>Aktiv (automatisch erneuern)</span><input type="checkbox" data-role="enabled"></label>`;
  wrap.appendChild(f);
  $('[data-role=domains]', f).value = (c?.domains || []).join('\n');
  $('[data-role=dns]', f).value = c?.dns_account_id || S.dns[0].id;
  $('[data-role=key]', f).value = c?.key_type || 'RSA2048';
  $('[data-role=enabled]', f).checked = c ? c.enabled : true;
  const domainList = () => $('[data-role=domains]', f).value.split(/[\s,;]+/).filter(Boolean);
  const updateHelp = () => {
    const acc = S.dns.find(d => d.id === Number($('[data-role=dns]', f).value));
    $('[data-role=manualHelp]', f).innerHTML = acc?.provider === 'manual' ? manualGuide(domainList()) : '';
  };
  $('[data-role=domains]', f).addEventListener('input', updateHelp);
  $('[data-role=dns]', f).addEventListener('change', updateHelp);
  updateHelp();
  const save = async (issue) => {
    const body = {
      name: $('[data-role=name]', wrap).value.trim(),
      domains: domainList(),
      dns_account_id: Number($('[data-role=dns]', f).value),
      key_type: $('[data-role=key]', f).value,
      enabled: $('[data-role=enabled]', f).checked,
    };
    const saved = await guarded(() => c ? api('PUT', `/api/certs/${c.id}`, body) : api('POST', '/api/certs', body), 'Gespeichert');
    if (issue) await guarded(() => api('POST', `/api/certs/${saved.id}/issue`), 'Ausstellung eingeplant');
    await loadAll();
    openCert(saved.id);
  };
  const btns = c
    ? [{ label: 'Abbrechen', onClick: () => openCert(c.id) }, { label: 'Speichern', cls: 'primary', onClick: () => save(false) }]
    : [{ label: 'Speichern', onClick: () => save(false) }, { label: 'Speichern & ausstellen', cls: 'primary', onClick: () => save(true) }];
  openSheet(c ? 'Zertifikat bearbeiten' : 'Neues Zertifikat', wrap, btns);
}

async function openCert(id) {
  const c = await api('GET', `/api/certs/${id}`);
  const dns = S.dns.find(d => d.id === c.dns_account_id);
  const el = document.createElement('div');
  const days = c.days_left != null ? Math.floor(c.days_left) : null;
  const target = d => d.system_type === 'sophos' ? (d.usage?.current || d.options.cert_name) : d.system_type === 'linux_sftp' ? d.options.remote_dir
    : d.system_type === 'windows_smb' ? `${smbFormatLabel(d.options.format)} · ${d.options.filename || 'Standardname'}` : '';
  el.innerHTML = `
    <div class="summary">
      <div><span class="lbl">Status</span>${badge(certState(c))}</div>
      <div><span class="lbl">Restlaufzeit</span><b>${days != null ? `${days} Tage` : '–'}</b></div>
      <div><span class="lbl">Gültig bis</span><b>${fmtDate(c.not_after, false)}</b></div>
      <div><span class="lbl">DNS</span><b>${esc(dns ? dns.name : '–')}</b></div>
    </div>
    <div class="toolbar">
      <button class="btn small primary" data-a="issue">${icon('refresh')}${c.serial ? 'Erneuern' : 'Ausstellen'}</button>
      <button class="btn small" data-a="deployAll" ${c.serial ? '' : 'disabled'}>Alle deployen</button>
      <button class="btn small" data-a="edit">Bearbeiten</button>
      <button class="btn small" data-a="download" ${c.serial ? '' : 'disabled'}>PEM-ZIP</button>
    </div>
    ${c.last_error ? `<div class="errbox" style="margin-bottom:10px">${esc(c.last_error)}</div>` : ''}
    ${c.manual_txt ? manualActionBox(c, false) : c.manual ? manualInfo(c) : ''}
    <div class="chips" style="margin:2px 0 4px">${c.domains.map(d => `<span class="chip mono">${esc(d)}</span>`).join('')}</div>
    <div class="sec"><span>Ziele ${helpLink('ziele', 'Hilfe')}</span><button class="btn small ghost" data-a="addDep">${icon('plus')}Ziel</button></div>
    <div class="lg">${c.deployments.map(d => `
      <div class="li cols-simple">
        <span class="st ${depState(d)[0]}"></span>
        <div class="li-main"><div class="li-title">${esc(d.system_name)}</div>
          <div class="li-sub">${esc(typeLabel(d.system_type))}${target(d) ? ' · ' + esc(target(d)) : ''} ·
            ${d.pull ? `Agent ${ago(d.last_seen)}` : `Erfolg ${d.last_ok ? ago(d.last_ok) : 'nie'}`}</div></div>
        <div class="li-end">${badge(depState(d))}</div><span></span>
        ${d.last_error ? `<div class="li-full errbox">${esc(d.last_error)}</div>` : ''}
        ${d.system_type === 'sophos' ? `<div class="li-full" data-usage="${d.id}">${usageBlock(d.usage, false)}</div>` : ''}
        <div class="li-full li-actions">
          ${d.pull ? `<button class="btn small primary" data-a="guide" data-d="${d.id}">Installation</button>
                      <a class="btn small" href="/api/deployments/${d.id}/agent.ps1">Skript</a>
                      <button class="btn small" data-a="token" data-d="${d.id}">Token neu</button>`
                   : `<button class="btn small" data-a="deploy" data-d="${d.id}" ${c.serial ? '' : 'disabled'}>Deployen</button>`}
          ${d.system_type === 'sophos' ? `<button class="btn small" data-a="inspect" data-d="${d.id}">Firewall prüfen</button>` : ''}
          <button class="btn small" data-a="editDep" data-d="${d.id}">Bearbeiten</button>
          <button class="btn small ghost danger" data-a="delDep" data-d="${d.id}">Entfernen</button>
        </div>
      </div>`).join('') || emptyRow('Noch keine Ziele – über „+ Ziel" zuordnen')}</div>
    <details class="more"><summary>Weitere Details</summary>
      <dl class="kv small" style="margin-top:6px">
        <dt>Schlüssel</dt><dd>${esc(c.key_type)}${c.enabled ? '' : ' · automatische Erneuerung aus'}</dd>
        <dt>Ausgestellt</dt><dd>${fmtDate(c.last_issue_ok)}</dd>
        <dt>Letzter Versuch</dt><dd>${fmtDate(c.last_issue_try)}</dd>
        <dt>Serial</dt><dd class="mono">${esc(c.serial || '–')}</dd>
      </dl>
      <button class="btn small ghost danger" data-a="delete" style="margin-top:10px">Zertifikat löschen</button>
    </details>`;
  const A = {
    issue: async () => { await guarded(() => api('POST', `/api/certs/${c.id}/issue`), 'Ausstellung eingeplant – siehe Jobs'); openCert(c.id); },
    deployAll: async () => { const r = await guarded(() => api('POST', `/api/certs/${c.id}/deploy`)); toast(`${r.job_ids.length} Deploy-Job(s) eingeplant`); openCert(c.id); },
    edit: () => certEditor(c),
    download: () => { location.href = `/api/certs/${c.id}/download`; },
    addDep: () => depEditor(c, null),
    deploy: async d => { await guarded(() => api('POST', `/api/deployments/${d}/deploy`), 'Deploy eingeplant'); openCert(c.id); },
    editDep: d => depEditor(c, c.deployments.find(x => x.id === d)),
    inspect: async d => {
      const box = $(`[data-usage="${d}"]`, el);
      box.innerHTML = '<div class="muted">Lese Firewall …</div>';
      clearInterval(S.sheetTimer);  // Auto-Aktualisierung würde das Live-Ergebnis überschreiben
      try { box.innerHTML = usageBlock(await api('POST', `/api/deployments/${d}/inspect`), true); }
      catch (e) { box.innerHTML = `<div class="errbox">${esc(e.message || e)}</div>`; }
    },
    guide: d => agentGuide(c, c.deployments.find(x => x.id === d)),
    delDep: async d => { if (!confirm('Zuordnung entfernen?')) return; await guarded(() => api('DELETE', `/api/deployments/${d}`), 'Entfernt'); openCert(c.id); },
    token: async d => { if (!confirm('Neues Token erzeugen? Der installierte Agent muss danach neu installiert werden.')) return;
      await guarded(() => api('POST', `/api/deployments/${d}/token`), 'Token erneuert'); },
    delete: async () => { if (!confirm(`Zertifikat "${c.name}" inkl. Zuordnungen löschen?`)) return;
      await guarded(() => api('DELETE', `/api/certs/${c.id}`), 'Gelöscht'); closeSheet(); render(); },
  };
  $$('[data-a]', el).forEach(b => b.addEventListener('click', () => A[b.dataset.a](b.dataset.d ? Number(b.dataset.d) : undefined)));
  bindCopy(el);
  const scroll = $('#sheetBody').scrollTop;
  const same = !$('#sheet').classList.contains('hidden') && $('#sheetTitle').textContent === c.name;
  openSheet(c.name, el, []);
  if (same) $('#sheetBody').scrollTop = scroll;  // Auto-Aktualisierung: Position halten
  clearInterval(S.sheetTimer);
  if (c.status === 'läuft' || c.deployments.some(d => d.last_status === 'läuft')) {
    // Beim Warten auf einen manuellen Eintrag seltener aktualisieren (Kopieren nicht stören)
    S.sheetTimer = setInterval(() => { if (!$('#sheet').classList.contains('hidden') && $('#sheetTitle').textContent === c.name) openCert(c.id); },
      c.manual_txt ? 30000 : 5000);
  }
}

function depEditor(c, dep, presetSystemId) {
  if (!S.systems.length) { toast('Zuerst ein Zielsystem anlegen', true); closeSheet(); go('systems'); return; }
  const wrap = document.createElement('div');
  wrap.className = 'form';
  const sel = document.createElement('div');
  sel.className = 'field';
  sel.innerHTML = `<label>Zielsystem<select>${S.systems.map(s => `<option value="${s.id}">${esc(s.name)} – ${esc(typeLabel(s.type))}</option>`).join('')}</select></label>`;
  wrap.appendChild(sel);
  const sysSel = $('select', sel);
  if (dep) { sysSel.value = dep.system_id; sysSel.disabled = true; }
  else if (presetSystemId) sysSel.value = presetSystemId;
  const slot = document.createElement('div');
  wrap.appendChild(slot);
  const en = document.createElement('label');
  en.className = 'switch';
  en.innerHTML = '<span>Aktiv</span><input type="checkbox">';
  $('input', en).checked = dep ? dep.enabled : true;
  wrap.appendChild(en);
  let form;
  const draw = () => {
    const s = S.systems.find(x => x.id === Number(sysSel.value));
    const t = S.meta.system_types[s.type];
    const vals = dep ? dep.options : {};
    if (!dep && s.type === 'sophos') vals.cert_name = ('LE_' + (c.domains[0] || c.name)).replace('*', 'wildcard').replace(/[^A-Za-z0-9_@.-]/g, '_').slice(0, 36);
    slot.innerHTML = s.type === 'windows_pull' ? '<div class="hint">Nach dem Speichern öffnet sich die <b>Installationsanleitung</b> für den Agent (später jederzeit über „Installation" am Ziel).</div><br>' : '';
    form = buildForm(t.deploy_fields, vals);
    slot.appendChild(form);
    if (s.type === 'linux_sftp' || s.type === 'windows_smb') {
      const pv = document.createElement('div');
      pv.style.marginTop = '12px';
      const upd = () => { pv.innerHTML = s.type === 'linux_sftp' ? linuxPreview(c, form.collect()) : smbPreview(c, s, form.collect()); };
      form.addEventListener('input', upd);
      form.addEventListener('change', upd);
      slot.appendChild(pv);
      upd();
    }
  };
  sysSel.addEventListener('change', draw);
  draw();
  openSheet(dep ? 'Ziel bearbeiten' : 'Ziel hinzufügen', wrap, [
    { label: 'Abbrechen', onClick: () => openCert(c.id) },
    { label: 'Speichern', cls: 'primary', onClick: async () => {
      const body = { cert_id: c.id, system_id: Number(sysSel.value), enabled: $('input', en).checked, options: form.collect() };
      const saved = await guarded(() => dep ? api('PUT', `/api/deployments/${dep.id}`, body) : api('POST', '/api/deployments', body), 'Gespeichert');
      if (!dep && saved.pull) return agentGuide(c, saved);  // neuer Pull-Agent: direkt zur Anleitung
      openCert(c.id);
    } },
  ]);
}

// SMB-Ziel: vollständiger UNC-Pfad (gleiche Regeln wie deployers/smb.py)
const SMB_DEFAULT_NAMES = { pem_fullchain: 'fullchain.pem', pem_cert: 'cert.pem', pem_chain: 'chain.pem', pem_key: 'privkey.pem',
  pem_combined: 'combined.pem', pfx: 'certificate.pfx', jks: 'keystore.jks' };
function smbFormatLabel(fmt) {
  const f = S.meta.system_types.windows_smb?.deploy_fields.find(x => x.key === 'format');
  return (f?.options.find(o => o[0] === (fmt || 'pem_fullchain')) || [, fmt])[1];
}
function smbPreview(c, sys, o) {
  const clean = v => String(v).replace(/[^A-Za-z0-9._-]/g, '_');
  const ph = { '{name}': clean(c.name), '{domain}': clean((c.domains[0] || c.name).replace('*', 'wildcard')) };
  const expand = v => Object.entries(ph).reduce((s, [k, r]) => s.split(k).join(r), String(v ?? '').trim());
  const fmt = o.format || 'pem_fullchain';
  const name = expand(o.filename) || SMB_DEFAULT_NAMES[fmt];
  const segs = [sys.config.host, sys.config.share, ...expand(o.remote_dir).split(/[\\/]+/), name]
    .map(x => String(x || '').replace(/^[\\/]+|[\\/]+$/g, '')).filter(x => x && x !== '.');
  const bad = /[\\/:*?"<>|]/.test(name) || segs.includes('..');
  const alias = fmt === 'jks' ? (expand(o.alias) || ph['{domain}']).toLowerCase() : '';
  const keyWarn = ['pem_key', 'pem_combined', 'pfx', 'jks'].includes(fmt);
  return `<div class="hint"><b>Vorschau – diese Datei wird geschrieben</b>
    <div class="mono" style="margin-top:6px;${bad ? 'color:var(--err);font-weight:700' : ''}">\\\\${esc(segs.join('\\'))}</div>
    <div class="small" style="margin-top:4px">${esc(smbFormatLabel(fmt))}${alias ? ` · Alias <span class="mono">${esc(alias)}</span>` : ''}</div>
    ${bad ? '<div class="errbox" style="margin-top:6px">Ungültiger Dateiname (nicht erlaubt: \\ / : * ? " < > | und ..)</div>' : ''}
    ${keyWarn ? '<div class="small" style="margin-top:6px">Enthält den <b>privaten Schlüssel</b> – Freigabe-/NTFS-Rechte entsprechend einschränken.</div>' : ''}
    <div class="small" style="margin-top:6px">Wird atomar ersetzt und nach dem Schreiben zurückgelesen und geprüft.</div>
  </div>`;
}

// Linux-Ziel: Vorschau der Zielpfade (gleiche Regeln wie deployers/linux.py)
function linuxPreview(c, o) {
  const clean = v => String(v).replace(/[^A-Za-z0-9._-]/g, '_');
  const ph = { '{name}': clean(c.name), '{domain}': clean((c.domains[0] || c.name).replace('*', 'wildcard')) };
  const expand = v => Object.entries(ph).reduce((s, [k, r]) => s.split(k).join(r), String(v ?? '').trim());
  const norm = p => {
    const out = [];
    p.split('/').forEach(seg => { if (seg === '..') out.pop(); else if (seg && seg !== '.') out.push(seg); });
    return (p.startsWith('/') ? '/' : '') + out.join('/');
  };
  const dir = expand(o.remote_dir).replace(/\/+$/, '');
  const fm = o.file_mode || '0644', km = o.key_mode || '0600';
  const files = [
    ['Fullchain', o.name_fullchain, fm], ['Zertifikat', o.name_cert, fm], ['Kette', o.name_chain, fm],
    ['Private Key', o.name_key, km], ['Key+Fullchain', o.name_combined, km], ['PFX', o.name_pfx, km],
  ].filter(([, n]) => String(n ?? '').trim());
  if (!dir) return '<div class="errbox">Zielpfad fehlt</div>';
  const rows = files.map(([label, n, m]) => {
    const e = expand(n);
    return [label, norm(e.startsWith('/') ? e : dir + '/' + e), m];
  });
  const paths = rows.map(r => r[1]);
  const dup = paths.filter((p, i) => paths.indexOf(p) !== i);
  return `<div class="hint"><b>Vorschau – diese Dateien werden geschrieben</b>
    <div style="overflow-x:auto;margin-top:6px"><table class="small" style="width:100%;border-collapse:collapse;text-align:left">
      ${rows.map(([l, p, m]) => `<tr><td style="padding:2px 8px 2px 0;white-space:nowrap">${esc(l)}</td>
        <td class="mono" style="${dup.includes(p) ? 'color:var(--err);font-weight:700' : ''}">${esc(p)}</td>
        <td class="mono" style="padding-left:8px;white-space:nowrap;word-break:normal">${esc(m)}</td></tr>`).join('') || '<tr><td>keine Datei ausgewählt</td></tr>'}
    </table></div>
    ${dup.length ? '<div class="errbox" style="margin-top:6px">Mehrere Dateien zeigen auf denselben Pfad</div>' : ''}
    <div class="small" style="margin-top:6px">Fehlende Verzeichnisse werden angelegt. Dateien werden atomar ersetzt (temporäre Datei + Umbenennen).</div>
  </div>`;
}

// ------------------------------------------------------------------ Pull-Agent: Installationsanleitung
async function agentGuide(c, d) {
  const s = await api('GET', '/api/settings');
  const url = (s.public_url || '').trim().replace(/\/+$/, '') || location.origin;
  const fname = 'certmanager-agent-' + c.name.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 40) + '.ps1';
  // wie windows.agent_script(): Buchstaben/Ziffern (inkl. Umlaute) sowie Leerzeichen - _ .
  const safe = ([...c.name].filter(ch => /[\p{L}\p{N} _.-]/u.test(ch)).join('').slice(0, 40)) || 'Zertifikat';
  const task = 'CertManager Agent ' + safe;
  const mode = d.options.bind_mode || 'auto';
  const el = document.createElement('div');
  el.innerHTML = `
    <div class="card" data-role="status"></div><br>
    ${!s.public_url ? `<div class="errbox">In den Einstellungen ist keine <b>Öffentliche URL</b> gesetzt – das Skript verwendet
      <span class="mono">${esc(url)}</span>. Diese Adresse muss vom Windows-Server erreichbar sein, sonst zuerst die URL setzen.</div><br>` : ''}
    ${s.acme_server === 'staging' && mode !== 'none' ? `<div class="action"><div class="action-title">Achtung: CA steht auf Staging</div>
      Staging-Zertifikate sind nicht vertrauenswürdig. Im Modus „${mode === 'auto' ? 'Automatisch' : 'Explizit'}" würden passende IIS-Bindings
      umgestellt und Webseiten Zertifikatsfehler zeigen. Für Tests das Ziel auf <b>„Nur importieren"</b> stellen.</div><br>` : ''}
    <div class="hint"><b>Voraussetzungen</b> ${helpLink('windows-pull', 'Ausführliche Anleitung')}<ul style="padding-left:18px;margin:6px 0 0">
      <li>Windows Server 2016 – 2025 (PowerShell 5.1 ist vorhanden)</li>
      <li>Anmeldung als <b>lokaler Administrator</b></li>
      <li>Der Server erreicht <span class="mono">${esc(url)}</span> (HTTPS, Port 443)</li></ul></div>

    <h3>1. Verbindung prüfen</h3>
    <p class="small">Auf dem Server PowerShell öffnen und ausführen – erwartet wird <span class="mono">ok : True</span>:</p>
    ${copyField('PowerShell', `Invoke-RestMethod ${url}/healthz`)}

    <h3>2. Agent-Skript herunterladen</h3>
    <p class="small">Das Skript ist für <b>diese Zuordnung</b> erzeugt und enthält einen persönlichen Zugangsschlüssel –
      wie ein Passwort behandeln, nicht per Mail verschicken.</p>
    <a class="btn primary block" href="/api/deployments/${d.id}/agent.ps1">${esc(fname)} herunterladen</a>

    <h3>3. Auf den Server kopieren</h3>
    <p class="small">z. B. per RDP in den Ordner <span class="mono">C:\\Install</span>.</p>

    <h3>4. Als Administrator installieren</h3>
    <p class="small">Startmenü › „Windows PowerShell" › Rechtsklick › <b>Als Administrator ausführen</b>, dann:</p>
    ${copyField('Ordner wechseln', 'cd C:\\Install')}
    ${copyField('Installieren', `powershell -ExecutionPolicy Bypass -File .\\${fname} -Install`)}
    <p class="small">Erwartete Ausgabe u. a.: <span class="mono">Geplante Aufgabe … registriert</span> und am Ende
      <span class="mono">Fertig.</span> Danach kann die Datei in <span class="mono">C:\\Install</span> gelöscht werden.</p>

    <h3>5. Kontrolle</h3>
    <p class="small">Oben auf dieser Seite springt der Status innerhalb weniger Sekunden auf „Agent hat sich gemeldet".
      Zusätzlich auf dem Server:</p>
    <dl class="kv small">
      <dt>Zertifikat</dt><dd><span class="mono">certlm.msc</span> › Eigene Zertifikate › Zertifikate</dd>
      <dt>Log</dt><dd class="mono">C:\\ProgramData\\CertManager\\agent-*.log</dd>
      <dt>Aufgabe</dt><dd>Aufgabenplanung › <span class="mono">${esc(task)}</span></dd>
    </dl>

    <h3>Danach</h3>
    <p class="small">Der Agent läuft als geplante Aufgabe (SYSTEM) <b>alle 6 Stunden und beim Systemstart</b>, holt neue
      Zertifikate selbst ab, prüft die Bindings und meldet das Ergebnis hierher. Nichts weiter zu tun.</p>
    <details><summary>Weitere Befehle</summary><br>
      ${copyField('Sofort ausführen (statt auf den nächsten Lauf zu warten)', `Start-ScheduledTask -TaskName '${task}'`)}
      ${copyField('Neu importieren erzwingen (im Ordner des Skripts)', `powershell -ExecutionPolicy Bypass -File .\\${fname} -Force`)}
      ${copyField('Deinstallieren (im Ordner des Skripts)', `powershell -ExecutionPolicy Bypass -File .\\${fname} -Uninstall`)}
      <p class="small muted">„Token neu" am Ziel macht das installierte Skript ungültig – danach neu herunterladen und erneut mit
        <span class="mono">-Install</span> ausführen. Für mehrere Zertifikate auf einem Server je Zertifikat ein Ziel anlegen und
        jeweils dessen Skript installieren.</p>
    </details>`;
  const status = $('[data-role=status]', el);
  const drawStatus = dep => {
    const seen = dep.last_seen;
    status.innerHTML = `<div class="spread"><div class="card-title">${esc(dep.system_name)}</div>${badge(depState(dep))}</div>
      <div class="card-sub">${seen ? `Agent hat sich gemeldet: ${fmtDate(seen)} (${ago(seen)})` : 'Agent hat sich noch nicht gemeldet – Installation ausstehend'}</div>
      ${dep.last_error ? `<div class="errbox" style="margin-top:8px">${esc(dep.last_error)}</div>` : ''}`;
  };
  drawStatus(d);
  bindCopy(el);
  const title = `Agent installieren – ${d.system_name}`;
  openSheet(title, el, [{ label: 'Zurück zum Zertifikat', onClick: () => openCert(c.id) }]);
  clearInterval(S.sheetTimer);
  S.sheetTimer = setInterval(async () => {
    if ($('#sheet').classList.contains('hidden') || $('#sheetTitle').textContent !== title) return clearInterval(S.sheetTimer);
    const fresh = (await api('GET', `/api/certs/${c.id}`)).deployments.find(x => x.id === d.id);
    if (fresh) drawStatus(fresh);
  }, 10000);
}

// ------------------------------------------------------------------ Jobs
async function openJob(id) {
  const j = await api('GET', `/api/jobs/${id}`);
  const el = document.createElement('div');
  el.innerHTML = `<dl class="kv"><dt>Status</dt><dd>${esc(j.status)}</dd><dt>Auslöser</dt><dd>${esc(j.trigger || '')}</dd>
    <dt>Start</dt><dd>${fmtDate(j.started)}</dd><dt>Ende</dt><dd>${fmtDate(j.finished)}</dd></dl><br>
    <pre class="log">${esc(j.log || '(noch keine Ausgabe)')}</pre>`;
  openSheet(`Job #${j.id} – ${j.title || j.kind}`, el, []);
  const pre = $('pre', el);
  pre.scrollTop = pre.scrollHeight;
  clearInterval(S.sheetTimer);
  if (['wartend', 'läuft'].includes(j.status)) {
    S.sheetTimer = setInterval(async () => {
      if ($('#sheet').classList.contains('hidden')) return clearInterval(S.sheetTimer);
      const n = await api('GET', `/api/jobs/${id}`);
      pre.textContent = n.log || '';
      pre.scrollTop = pre.scrollHeight;
      if (!['wartend', 'läuft'].includes(n.status)) { clearInterval(S.sheetTimer); openJob(id); }
    }, 2000);
  }
}

// ------------------------------------------------------------------ Einstellungen
// Bild-Upload (Branding): Vorschau, Hochladen, Entfernen – Wert als data:-URL
function imagePicker({ label, value, maxKB, accept, help, empty, square, onChange }) {
  let val = value || '';
  const el = document.createElement('div');
  el.className = 'field';
  el.innerHTML = `<label>${esc(label)}
    <div class="logo-drop"><div class="preview${square ? ' square' : ''}"></div>
      <div class="row"><label class="btn small" style="display:inline-flex">Hochladen
        <input type="file" accept="${accept}" hidden></label>
        <button type="button" class="btn small ghost">Entfernen</button></div></div>
    <span class="help">${esc(help)}</span></label>`;
  const pv = $('.preview', el);
  const draw = () => { pv.style.backgroundImage = val ? `url("${val}")` : ''; pv.textContent = val ? '' : empty; };
  $('input[type=file]', el).addEventListener('change', e => {
    const file = e.target.files[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > maxKB * 1024) { toast(`${label} ist größer als ${maxKB} KB`, true); return; }
    const r = new FileReader();
    r.onload = () => {
      let url = String(r.result);
      // .ico ohne erkannten Typ (je nach Betriebssystem) korrekt kennzeichnen
      if (/\.ico$/i.test(file.name) && !/^data:image\//.test(url)) url = url.replace(/^data:[^;]*;/, 'data:image/x-icon;');
      val = url; draw(); onChange();
    };
    r.readAsDataURL(file);
  });
  $('button', el).addEventListener('click', () => { val = ''; draw(); onChange(); });
  draw();
  return { el, get: () => val };
}

function viewSettings() {
  const s = S.settings;
  const el = document.createElement('div');
  el.innerHTML = pageHead('Einstellungen', '', `CertManager ${esc(S.meta.version)} · ${esc(S.meta.lego)}`);
  const groups = [
    ['ACME / Let\'s Encrypt', [
      { key: 'acme_email', label: 'E-Mail für Let\'s Encrypt', type: 'text', required: true },
      { key: 'acme_server', label: 'CA', type: 'select', options: [['production', 'Let\'s Encrypt (Produktion)'], ['staging', 'Let\'s Encrypt Staging (Test)'], ['custom', 'Eigene ACME-URL']] },
      { key: 'acme_server_custom', label: 'ACME-Directory-URL', type: 'text', show_if: { acme_server: 'custom' } },
      { key: 'renew_days', label: 'Erneuern, wenn weniger als X Tage gültig', type: 'number' },
      { key: 'dns_resolvers', label: 'DNS-Resolver für Prüfungen', type: 'text', help: 'host:port, kommagetrennt' },
    ]],
    ['Zeitplan', [
      { key: 'check_interval_min', label: 'Prüfintervall (Minuten)', type: 'number' },
      { key: 'issue_retry_hours', label: 'Neuversuch Ausstellung nach Fehler (Stunden)', type: 'number' },
      { key: 'deploy_retry_min', label: 'Neuversuch Deploy nach Fehler (Minuten)', type: 'number' },
    ]],
    ['Pull-Agent', [
      { key: 'public_url', label: 'Öffentliche URL des CertManagers', type: 'text', help: 'z. B. https://certs.example.de – wird in das Agent-Skript eingetragen.' },
      { key: 'agent_stale_days', label: 'Warnung, wenn Agent X Tage still ist', type: 'number' },
    ]],
    ['Benachrichtigung (E-Mail)', [
      { key: 'smtp_host', label: 'SMTP-Server', type: 'text' },
      { key: 'smtp_port', label: 'Port', type: 'number' },
      { key: 'smtp_security', label: 'Verschlüsselung', type: 'select', options: [['starttls', 'STARTTLS'], ['ssl', 'SSL/TLS'], ['none', 'keine']] },
      { key: 'smtp_user', label: 'Benutzer', type: 'text' },
      { key: 'smtp_password', label: 'Passwort', type: 'password', secret: true },
      { key: 'smtp_from', label: 'Absender', type: 'text' },
      { key: 'smtp_to', label: 'Empfänger', type: 'text' },
      { key: 'notify_success', label: 'Auch bei erfolgreicher Erneuerung benachrichtigen', type: 'bool' },
    ]],
  ];
  const forms = [];
  // Branding: eigene Karte mit Logo-/Favicon-Upload und Live-Vorschau
  const bcard = document.createElement('details');
  bcard.className = 'card setgroup';
  bcard.innerHTML = `<summary>Branding <span class="muted">Logo, Favicon, Name, Farbe</span></summary><div class="img-pickers"></div>`;
  let preview = () => {};
  const pickers = $('.img-pickers', bcard);
  const logoPick = imagePicker({ label: 'Logo', value: s.brand_logo, maxKB: 500, empty: 'kein Logo',
    accept: 'image/png,image/jpeg,image/webp,image/svg+xml',
    help: 'PNG, SVG, JPEG oder WebP bis 500 KB. Kopfzeile, Seitenleiste, Login-Seite. Schriftzug oder Symbol.',
    onChange: () => preview() });
  const favPick = imagePicker({ label: 'Favicon', value: s.brand_favicon, maxKB: 100, empty: 'Standard', square: true,
    accept: 'image/png,image/svg+xml,image/x-icon,image/vnd.microsoft.icon,image/webp,.ico',
    help: 'Quadratisch, ideal 512×512 PNG oder SVG (ICO geht auch), bis 100 KB. Browser-Tab, Lesezeichen, Homescreen, schmale Seitenleiste. Leer = Logo.',
    onChange: () => preview() });
  pickers.append(logoPick.el, favPick.el);
  const bform = buildForm([
    { key: 'brand_title', label: 'App-Name', type: 'text', help: 'Titel in Kopfzeile, Browser-Tab und E-Mail-Betreff, z. B. „Zertifikate Musterfirma".' },
    { key: 'brand_name', label: 'Firmenname', type: 'text', help: 'Unter dem App-Namen und in der E-Mail-Signatur.' },
    { key: 'brand_color', label: 'Akzentfarbe', type: 'color', help: 'Buttons, Navigation, Hervorhebungen. Schriftfarbe darauf wird automatisch gewählt.' },
    { key: 'brand_support', label: 'Support-Kontakt (optional)', type: 'text', help: 'z. B. „IT-Support: 02636 123-0 · it@firma.de" – auf der Login-Seite, in der Seitenleiste und in E-Mails.' },
  ], s);
  bcard.appendChild(bform);
  preview = () => applyBranding({ ...brandFromSettings(bform.collect()), logo: logoPick.get(), favicon: favPick.get() }, false);
  bform.addEventListener('input', preview);
  preview();
  el.appendChild(bcard);
  forms.push({ collect: () => ({ ...bform.collect(), brand_logo: logoPick.get(), brand_favicon: favPick.get() }) });
  groups.forEach(([title, fields]) => {
    const card = document.createElement('details');
    card.className = 'card setgroup';
    if (title.startsWith('ACME')) card.open = true;  // wichtigster Bereich offen
    card.innerHTML = `<summary>${esc(title)}</summary>`;
    const f = buildForm(fields, s);
    forms.push(f);
    card.appendChild(f);
    el.appendChild(card);
  });
  const row = document.createElement('div');
  row.className = 'btn-grid';
  row.innerHTML = '<button class="btn" data-x="mail">Testmail senden</button><button class="btn primary" data-x="save">Speichern</button>';
  el.appendChild(row);
  const collect = () => Object.assign({}, ...forms.map(f => f.collect()));
  const save = async msg => {
    S.settings = await guarded(() => api('PUT', '/api/settings', collect()), msg);
    applyBranding(brandFromSettings(S.settings));
  };
  $('[data-x=save]', row).addEventListener('click', () => save('Gespeichert'));
  $('[data-x=mail]', row).addEventListener('click', async () => {
    await save(null);
    await guarded(() => api('POST', '/api/settings/testmail'), 'Testmail gesendet');
  });
  return el;
}

// ------------------------------------------------------------------ Aktionen
const ACTIONS = {
  ...SYS_ACTIONS,
  openCert: id => openCert(id),
  newCert: () => certEditor(null),
  goDns: () => go('dns'),
  goJobs: () => go('jobs'),
  newDns: () => dnsEditor(null),
  editDns: id => dnsEditor(S.dns.find(d => d.id === id)),
  newSystem: () => systemEditor(null),
  editSystem: id => systemEditor(S.systems.find(s => s.id === id)),
  openJob: id => openJob(id),
  checkNow: async () => { const r = await guarded(() => api('POST', '/api/check')); toast(`${r.issue} Ausstellung(en), ${r.deploy} Deploy(s) eingeplant`); render(); },
};

// ------------------------------------------------------------------ Start
async function boot() {
  S.meta = await api('GET', '/api/meta');
  $('#login').classList.add('hidden');
  $('#app').classList.remove('hidden');
  const h = decodeURIComponent((location.hash || '').slice(1));
  if (h.startsWith('help')) S.helpRef = h.slice(5).replace('/', '#') || null;
  const view = h.split('/')[0];
  go(['overview', 'certs', 'dns', 'systems', 'jobs', 'settings', 'system', 'help'].includes(view) ? view : 'overview');
  startPolling();
}
(async () => {
  try { applyBranding(await api('GET', '/api/branding')); } catch (_) { /* Standard-Branding */ }
  try {
    const s = await api('GET', '/api/session');
    if (s.user) await boot(); else showLogin();
  } catch (_) { showLogin(); }
})();
