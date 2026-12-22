import * as acorn from './vendor/acorn.mjs';

const MB = 1024 * 1024;
export const LIMITS = { script: 8 * MB, map: 20 * MB, findings: 100 };

// [label, severity, regex]
const RULES = [
  ['AWS access key ID', 'high', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ['Private key block', 'high', /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g],
  ['GitHub token', 'high', /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_\w{60,255})\b/g],
  ['Stripe secret key', 'high', /\b[sr]k_live_[A-Za-z0-9]{20,200}\b/g],
  ['Anthropic API key', 'high', /\bsk-ant-[\w-]{30,200}/g],
  ['OpenAI API key', 'high', /\bsk-(?:proj-)?(?!ant-)[\w-]{40,200}/g],
  ['SendGrid key', 'high', /\bSG\.[\w-]{22}\.[\w-]{43}/g],
  ['Slack token', 'high', /\bxox[abprs]-[\w-]{20,200}/g],
  ['Slack webhook', 'high', /https:\/\/hooks\.slack\.com\/services\/[\w/]{20,100}/g],
  ['Discord webhook', 'high', /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]+/g],
  ['Teams webhook', 'high', /https:\/\/[\w-]+\.webhook\.office\.com\/webhookb2\/[\w@\/-]{30,250}/g],
  ['Database URL with password', 'high', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:'"`\/@]{1,64}:[^\s'"`\/@]{1,128}@[\w.-]+/g],
  ['JSON Web Token', 'medium', /\beyJ[\w-]{10,2000}\.eyJ[\w-]{10,4000}\.[\w-]{10,1000}/g],
  ['Google API key (often public, check restrictions)', 'low', /\bAIza[\w-]{35}/g],
];
const SECRET_NAME = /secret|token|passw(or)?d|api_?key|client_?key|auth_?key|private_?key|credential/i;
const ROUTE = /^\/(?:api|graphql|gql|rest|internal|admin|private|v\d+)(?:[\/?#]|$)/i;
const INTERNAL_URL = /^(?:https?|wss?):\/\/(?:[^\/]*\b(?:staging|stage|dev|qa|uat|internal|corp|sandbox|preprod)\b[^\/]*|localhost|127\.\d+\.\d+\.\d+|10(?:\.\d+){3}|192\.168(?:\.\d+){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d+){2}|[^\/]+\.(?:local|lan))(?::\d+)?(?:[\/?#]|$)/i;
const API_URL = /^(?:https?|wss?):\/\/[^\s]+\/(?:api|graphql|rest|v\d+)(?:[\/?#]|$)/i;
const GQL = /^\s*(query|mutation|subscription)\s+([A-Za-z_]\w*)\s*[({]/;

export function entropy(s) {
  const n = {};
  for (const c of s) n[c] = (n[c] || 0) + 1;
  return Object.values(n).reduce((h, v) => h - (v / s.length) * Math.log2(v / s.length), 0);
}
// Raw secrets are never stored or exported.
const redact = v => v.length < 12 ? '••••' : `${v.slice(0, 4)}…${v.slice(-4)} (${v.length} chars)`;
const position = (text, i) => {
  const before = text.slice(0, i).split('\n');
  return `${before.length}:${before.at(-1).length + 1}`;
};

export function scan(code, file = '') {
  const secrets = new Map(), endpoints = new Map();
  const addSecret = (type, severity, value, index) => {
    if (secrets.size < LIMITS.findings && !secrets.has(value))
      secrets.set(value, { type, severity, preview: redact(value), at: position(code, index), file });
  };
  const addEndpoint = (raw) => {
    if (raw.length > 2000 || endpoints.size >= LIMITS.findings) return;
    const gql = raw.match(GQL);
    let value = gql ? `${gql[1]} ${gql[2]}` : raw;
    const kind = gql ? 'GraphQL' : INTERNAL_URL.test(value) ? 'Internal host' : ROUTE.test(value) || API_URL.test(value) ? 'API route' : null;
    if (!kind) return;
    value = value.replace(/\/\/[^\/@\s]+@/, '//***@').replace(/([?&][^=&#]*(?:key|token|secret|sig|auth|passw)[^=&#]*=)[^&#]+/gi, '$1***');
    for (const [, , re] of RULES) value = value.replace(re, '***');
    endpoints.set(value, { kind, value, file });
  };

  for (const [type, severity, re] of RULES)
    for (const m of code.matchAll(re)) addSecret(type, severity, m[0], m.index);

  const named = (name, node) => {
    const v = node?.type === 'Literal' && node.value;
    if (typeof name === 'string' && SECRET_NAME.test(name) && typeof v === 'string' &&
        v.length >= 16 && v.length <= 512 && !/\s|^https?:|^\//.test(v) && entropy(v) >= 3.5)
      addSecret(`High-entropy value in "${name.slice(0, 40)}"`, 'medium', v, node.start);
  };

  let parsed = true;
  try {
    let ast;
    const opts = { ecmaVersion: 'latest', allowHashBang: true };
    try { ast = acorn.parse(code, { ...opts, sourceType: 'module' }); }
    catch { ast = acorn.parse(code, { ...opts, sourceType: 'script' }); }
    const stack = [ast];
    while (stack.length) {
      const n = stack.pop();
      if (n.type === 'Literal' && typeof n.value === 'string') addEndpoint(n.value);
      else if (n.type === 'TemplateLiteral') addEndpoint(n.quasis.map(q => q.value.cooked ?? '').join('{…}'));
      else if (n.type === 'Property') named(n.key.name ?? n.key.value, n.value);
      else if (n.type === 'VariableDeclarator') named(n.id.name, n.init);
      else if (n.type === 'AssignmentExpression') named(n.left.name ?? n.left.property?.name, n.right);
      for (const child of Object.values(n))
        for (const c of Array.isArray(child) ? child : [child])
          if (c && typeof c.type === 'string') stack.push(c);
    }
  } catch {
    parsed = false; // TypeScript, JSX etc: fall back to quoted strings
    for (const m of code.matchAll(/(["'`])((?:\/|https?:|wss?:)[^"'`\s]{2,500})\1/g)) addEndpoint(m[2]);
  }
  return { secrets: [...secrets.values()], endpoints: [...endpoints.values()], parsed };
}

// No cookies, no redirects, hard size cap.
export async function safeFetch(url, limit) {
  const res = await fetch(url, { credentials: 'omit', redirect: 'error', cache: 'force-cache', signal: AbortSignal.timeout(15000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const reader = res.body.getReader(), chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if ((size += value.length) > limit) { await reader.cancel(); throw new Error('Too large'); }
    chunks.push(value);
  }
  return { text: await new Blob(chunks).text(), headers: res.headers };
}

function parseMap(text) {
  const map = JSON.parse(text.replace(/^\)\]\}'[^\n]*\n/, ''));
  if (map.version !== 3 || !(Array.isArray(map.sources) || Array.isArray(map.sections))) throw new Error('Not a source map');
  const parts = map.sections ? map.sections.map(s => s.map).filter(Boolean) : [map];
  return parts.flatMap(p => (p.sources || []).map((path, i) => ({ path: String(path), content: p.sourcesContent?.[i] ?? null })));
}

export async function findMap(scriptUrl, code, headers) {
  const comment = [...code.matchAll(/^\/\/[#@][ \t]*sourceMappingURL=(\S+)[ \t]*$/gm)].at(-1)?.[1];
  const ref = comment || headers?.get('SourceMap') || headers?.get('X-SourceMap');
  try {
    if (ref?.startsWith('data:')) {
      const bytes = await (await fetch(ref)).arrayBuffer();
      return { url: '(inline)', files: parseMap(new TextDecoder().decode(bytes)) };
    }
    const guess = new URL(scriptUrl);
    guess.pathname += '.map';
    const target = ref ? new URL(ref, scriptUrl) : guess;
    // Same origin only, so a hostile page cannot steer requests to other hosts.
    if (target.origin !== new URL(scriptUrl).origin) return { url: target.href, external: true };
    return { url: target.href, files: parseMap((await safeFetch(target.href, LIMITS.map)).text) };
  } catch {
    return null;
  }
}
