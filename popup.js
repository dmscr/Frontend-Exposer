import { safeFetch, findMap, LIMITS } from './lib.js';
import { zip, safePath } from './zip.js';

const ALL = { origins: ['http://*/*', 'https://*/*'] };
const $ = id => document.getElementById(id);
// textContent only: every finding is attacker-controlled input.
const el = (tag, text = '', cls = '') => Object.assign(document.createElement(tag), { textContent: text, className: cls });
const button = (label, onclick) => $('actions').append(Object.assign(el('button', label), { onclick }));
const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
const origin = /^https?:/.test(tab?.url ?? '') ? new URL(tab.url).origin : null;
const key = `tab:${tab?.id}`;
let data;

function save(name, content, type) {
  const a = Object.assign(el('a'), { href: URL.createObjectURL(new Blob([content], { type })), download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
const all = k => Object.values(data?.scripts ?? {}).flatMap(s => s[k].map(f => ({ script: s.url, ...f })));

async function exportSources() {
  const files = new Map();
  let failed = 0, total = 0;
  for (const s of Object.values(data.scripts).filter(s => s.map && !s.map.external)) {
    $('status').textContent = `Rebuilding ${s.url.split('/').pop()}…`;
    try {
      const { text, headers } = await safeFetch(s.url, LIMITS.script);
      const map = await findMap(s.url, text, headers);
      for (const f of map.files) {
        if (f.content == null || total > 50e6 || files.size >= 5000) continue;
        const base = safePath(`${new URL(s.url).host}/${safePath(f.path)}`);
        let path = base;
        for (let i = 2; files.has(path) && files.get(path) !== f.content; i++) path = `${i}/${base}`;
        files.set(path, f.content);
        total += f.content.length;
      }
    } catch { failed++; }
  }
  if (files.size) save('sources.zip', zip(files), 'application/zip');
  $('status').textContent = `${files.size} source files exported${failed ? `, ${failed} scripts failed` : ''}.`;
}

function section(title, rows) {
  const box = el('section');
  box.append(el('h2', `${title} (${rows.length})`));
  const groups = Map.groupBy(rows, r => r.script);
  for (const [script, items] of groups) {
    const d = el('details');
    d.open = groups.size < 4;
    d.append(el('summary', `${script} (${items.length})`));
    for (const i of items) d.append(el('div', i.text, `item ${i.cls}`));
    box.append(d);
  }
  if (!rows.length) box.append(el('p', 'Nothing found yet.'));
  return box;
}

async function render() {
  data = (await chrome.storage.session.get(key))[key];
  const scripts = Object.values(data?.scripts ?? {});
  const pending = scripts.filter(s => s.pending).length, failed = scripts.filter(s => s.error).length;
  $('status').textContent = `${origin}: ${scripts.length} scripts, ${pending} scanning, ${failed} unreadable.` +
    (scripts.length ? '' : ' Reload the page to start.');
  const maps = scripts.filter(s => s.map);
  const out = [
    section('Live source maps', maps.filter(s => !s.map.external).map(s => ({ script: s.url, cls: 'map', text: `${s.map.url}: ${s.map.count} sources` }))),
    section('Hardcoded secrets', all('secrets').map(f => ({ script: f.script, cls: f.severity, text: `${f.severity}: ${f.type}. ${f.preview} at ${f.at}${f.file !== f.script ? ` in ${f.file}` : ''}` }))),
    section('Endpoints', all('endpoints').map(f => ({ script: f.script, cls: '', text: `${f.kind}: ${f.value}` }))),
  ];
  const external = maps.filter(s => s.map.external);
  if (external.length) out.push(section('External maps, not fetched', external.map(s => ({ script: s.url, cls: '', text: s.map.url }))));
  $('out').replaceChildren(...out);
}

const enabled = origin && ((await chrome.storage.local.get('allow')).allow ?? []).includes(origin) && await chrome.permissions.contains(ALL);
if (!origin) $('status').textContent = 'Open an http or https page to scan it.';
else if (!enabled) {
  $('status').textContent = `Scanning is off for ${origin}. Enable it only for sites you own or are authorized to test.`;
  button('Enable and reload', async () => {
    chrome.storage.session.set({ pending: origin });
    if (!await chrome.permissions.request(ALL)) return;
    await chrome.runtime.sendMessage({ type: 'enable', origin });
    await chrome.tabs.reload(tab.id);
    location.reload();
  });
} else {
  button('Rescan', () => chrome.tabs.reload(tab.id));
  button('Export source tree', exportSources);
  button('Export endpoints', () => save('endpoints.txt', [...new Set(all('endpoints').map(e => e.value))].join('\n'), 'text/plain'));
  button('Export report', () => save('report.json', JSON.stringify(data ?? {}, null, 2), 'application/json'));
  button('Disable site', async () => {
    await chrome.runtime.sendMessage({ type: 'disable', origin, tabId: tab.id });
    location.reload();
  });
  chrome.storage.onChanged.addListener((c, area) => area === 'session' && c[key] && render());
  render();
}
