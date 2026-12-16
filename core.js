// Shared by the side panel (taskpane.js) and the Quick check button (commands.js).
import { createClassifier, analyze, senderTrust } from './engine/classifier.js';
import { FREE } from './engine/rules.js';
import { CATEGORY_COLORS } from './engine/categories.js';

export const promisify = fn => new Promise((resolve, reject) => fn(r => r.status === Office.AsyncResultStatus.Succeeded ? resolve(r.value) : reject(r.error)));

async function fetchWithProgress(url, onProgress) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: ${res.status}`);
  const total = +res.headers.get('Content-Length') || 0, reader = res.body.getReader(), parts = [];
  let got = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value); got += value.length; onProgress(got, total);
  }
  const out = new Uint8Array(got);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export async function loadModel(status = () => {}) {
  ort.env.wasm.numThreads = 1;
  ort.env.wasm.wasmPaths = new URL('ort/', location.href).href;
  const [vocabText, head] = await Promise.all([
    fetch('model/vocab.txt').then(r => r.text()),
    fetch('model/head.json').then(r => r.json()),
  ]);
  const modelBytes = await fetchWithProgress('model/model.onnx', (g, t) =>
    status(`Loading the AI model (first time only): ${Math.round((t ? g / t : g / 23e6) * 100)}%`, t ? g / t * 100 : Math.min(95, g / 23e6 * 100)));
  status('Starting the AI model…', 100);
  return createClassifier({ ort, modelBytes, vocabText, head });
}

// Parse the raw internet headers into [{ name, value }], joining folded lines.
function parseHeaders(raw) {
  const out = [];
  for (const line of String(raw || '').split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && out.length) out[out.length - 1].value += ' ' + line.trim();
    else { const i = line.indexOf(':'); if (i > 0) out.push({ name: line.slice(0, i).trim(), value: line.slice(i + 1).trim() }); }
  }
  return out;
}

export async function readCurrentEmail(item) {
  let headersAvailable = true;
  const [body, rawHeaders, categories] = await Promise.all([
    promisify(cb => item.body.getAsync(Office.CoercionType.Text, cb)),
    promisify(cb => item.getAllInternetHeadersAsync(cb)).catch(() => { headersAvailable = false; return ''; }),
    promisify(cb => item.categories.getAsync(cb)).catch(() => []),
  ]);
  const headers = parseHeaders(rawHeaders);
  const reply = headers.find(h => /^reply-to$/i.test(h.name))?.value || '';
  const from = item.from ? `${item.from.displayName || ''} <${item.from.emailAddress || ''}>` : '';
  return {
    email: {
      from, reply, subj: item.subject || '', body: String(body || '').slice(0, 20000), headers, headersAvailable,
      myDomains: [myDomain()].filter(Boolean),
      att: (item.attachments || []).filter(a => !a.isInline).map(a => a.name).join(', '),
    },
    categories: (categories || []).map(c => c.displayName),
  };
}

// Your organization's domain, from your own address (logan@company.com -> company.com).
const myDomain = () => (Office.context.mailbox.userProfile?.emailAddress || '').split('@')[1]?.toLowerCase() || '';

// Senders you've said you trust, saved privately in your mailbox's add-in settings (they follow you between computers).
const settings = () => Office.context.roamingSettings;
const trustedList = () => settings().get('trustedSenders') || [];
// Entries are addresses (jane@acme.com) or whole domains (@acme.com).
const trustedEntryFor = (addr, verified) => {
  const a = (addr || '').toLowerCase(), dom = a.split('@')[1] || '';
  const list = trustedList();
  if (a && list.includes(a)) return a;
  // A whole domain only counts when the mail server confirmed the email really came from it.
  if (verified && dom && list.includes('@' + dom)) return '@' + dom;
  return null;
};
export async function setTrusted(addr, on) {
  const list = trustedList().filter(a => a !== addr.toLowerCase());
  if (on) list.push(addr.toLowerCase());
  settings().set('trustedSenders', list);
  await promisify(cb => settings().saveAsync(cb));
}

// Make sure our category exists in the mailbox's category list (Outlook requires this before tagging).
export async function ensureCategory(name) {
  const master = await promisify(cb => Office.context.mailbox.masterCategories.getAsync(cb)).catch(() => []);
  if ((master || []).some(c => c.displayName === name)) return;
  await promisify(cb => Office.context.mailbox.masterCategories.addAsync(
    [{ displayName: name, color: Office.MailboxEnums.CategoryColor[CATEGORY_COLORS[name]] }], cb))
    .catch(e => { if (e?.name !== 'DuplicateCategory') throw e; });
}


// Check the email open in Outlook. Senders you trust are skipped (unless the email fails sender verification).
export async function checkItem(classifier, item) {
  const { email, categories } = await readCurrentEmail(item);
  const sender = (item.from?.emailAddress || '').toLowerCase();
  let v;
  const trust = senderTrust(email);
  const dom = sender.split('@')[1] || '';
  const entry = /dmarc=fail|compauth=fail/i.test(email.headers.map(h => h.value).join(' ')) ? null : trustedEntryFor(sender, !!trust);
  if (entry)
    v = { level: 0, ai: 0, worst: null, trustedByYou: entry, trust,
      reasons: [{ sev: 0, good: true, t: entry.startsWith('@')
        ? `You trust everyone at ${dom}, and the mail server confirmed this email really came from there, so Phish Guard doesn't check it.`
        : `You marked ${sender} as a sender you trust, so Phish Guard doesn't check their emails.` }] };
  else v = await analyze(classifier, email);
  // Offer "trust the whole domain" only for a confirmed, non-free-mail domain from outside the organization.
  const domainTrustable = !!dom && !FREE.includes(dom) && (trust === 'authenticated' || trust === 'verified');
  return { v, categories, sender, domain: domainTrustable ? dom : null };
}
