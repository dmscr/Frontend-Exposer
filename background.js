import { scan, safeFetch, findMap, LIMITS } from './lib.js';

const ALL = { origins: ['http://*/*', 'https://*/*'] };
let chain = Promise.resolve();
// Serialise storage updates so parallel scans cannot overwrite each other.
const locked = fn => (chain = chain.then(fn).catch(console.warn));
const read = async (key, fallback) => (await chrome.storage.session.get(key))[key] ?? fallback;
const allowed = async () => (await chrome.storage.local.get('allow')).allow ?? [];

const queue = [];
let active = 0;
function pump() {
  while (active < 3 && queue.length) {
    active++;
    queue.shift()().catch(console.warn).finally(() => { active--; pump(); });
  }
}

async function analyse(tabId, url, gen) {
  const result = { url, secrets: [], endpoints: [], map: null };
  try {
    const { text, headers } = await safeFetch(url, LIMITS.script);
    Object.assign(result, scan(text, url));
    const map = await findMap(url, text, headers);
    if (map) {
      result.map = { url: map.url, external: !!map.external, count: map.files?.length ?? 0 };
      // Original sources often keep comments and strings the bundle dropped.
      for (const f of (map.files ?? []).slice(0, 300)) {
        if (!f.content || f.path.includes('node_modules') || f.content.length > 500000) continue;
        const r = scan(f.content, f.path);
        for (const k of ['secrets', 'endpoints'])
          for (const item of r[k]) {
            const same = x => k === 'secrets' ? x.preview === item.preview : x.value === item.value;
            if (result[k].length < LIMITS.findings && !result[k].some(same)) result[k].push(item);
          }
      }
    }
  } catch (e) {
    result.error = e.message;
  }
  await locked(async () => {
    const tab = await read(`tab:${tabId}`);
    if (!tab || tab.gen !== gen) return; // page navigated away
    tab.scripts[url] = result;
    await chrome.storage.session.set({ [`tab:${tabId}`]: tab });
  });
}

function onRequest({ tabId, url, type }) {
  if (tabId < 0) return;
  locked(async () => {
    const key = `tab:${tabId}`;
    if (type === 'main_frame') {
      await chrome.storage.session.set({ [key]: { gen: crypto.randomUUID(), origin: new URL(url).origin, scripts: {} } });
      return;
    }
    const tab = await read(key);
    if (!tab || tab.scripts[url] || Object.keys(tab.scripts).length >= 300) return;
    if (!(await allowed()).includes(tab.origin)) return;
    tab.scripts[url] = { url, pending: true, secrets: [], endpoints: [] };
    await chrome.storage.session.set({ [key]: tab });
    queue.push(() => analyse(tabId, url, tab.gen));
    pump();
  });
}

// Listeners only exist once host permission is granted.
function listen() {
  if (!chrome.webRequest || chrome.webRequest.onBeforeRequest.hasListener(onRequest)) return;
  chrome.webRequest.onBeforeRequest.addListener(onRequest, { urls: ALL.origins, types: ['main_frame', 'script'] });
}
listen();
chrome.permissions.onAdded.addListener(async () => {
  listen();
  const origin = await read('pending');
  if (origin) await enable(origin);
});
const enable = origin => locked(async () => {
  await chrome.storage.local.set({ allow: [...new Set([...await allowed(), origin])] });
  await chrome.storage.session.remove('pending');
});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return;
  (async () => {
    if (msg.type === 'enable') { listen(); await enable(msg.origin); }
    if (msg.type === 'disable') {
      await locked(async () => {
        const allow = (await allowed()).filter(o => o !== msg.origin);
        await chrome.storage.local.set({ allow });
        await chrome.storage.session.remove(`tab:${msg.tabId}`);
        if (!allow.length) await chrome.permissions.remove(ALL);
      });
    }
    reply(true);
  })();
  return true;
});
chrome.tabs.onRemoved.addListener(id => chrome.storage.session.remove(`tab:${id}`));
