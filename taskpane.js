// Phish Guard Outlook add-in: checks the open email on this computer and shows the verdict.
import { createClassifier, analyze } from './engine/classifier.js';
import { CAT_HELD, CAT_CAUTION, CAT_RELEASE, CAT_HOLD, CATEGORY_COLORS } from './engine/categories.js';

const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const promisify = fn => new Promise((resolve, reject) => fn(r => r.status === Office.AsyncResultStatus.Succeeded ? resolve(r.value) : reject(r.error)));

let classifier = null;
let runId = 0;

function status(text, pct) {
  $('status').hidden = false;
  $('statusText').textContent = text;
  if (pct != null) $('bar').style.width = pct + '%';
}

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

async function loadModel() {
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

async function readCurrentEmail(item) {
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
const isTrusted = addr => !!addr && trustedList().includes(addr.toLowerCase());
async function setTrusted(addr, on) {
  const list = trustedList().filter(a => a !== addr.toLowerCase());
  if (on) list.push(addr.toLowerCase());
  settings().set('trustedSenders', list);
  await promisify(cb => settings().saveAsync(cb));
}

// Make sure our category exists in the mailbox's category list (Outlook requires this before tagging).
async function ensureCategory(name) {
  const master = await promisify(cb => Office.context.mailbox.masterCategories.getAsync(cb)).catch(() => []);
  if ((master || []).some(c => c.displayName === name)) return;
  await promisify(cb => Office.context.mailbox.masterCategories.addAsync(
    [{ displayName: name, color: Office.MailboxEnums.CategoryColor[CATEGORY_COLORS[name]] }], cb))
    .catch(e => { if (e?.name !== 'DuplicateCategory') throw e; });
}

async function tag(item, name, doneText, buttons) {
  buttons.forEach(b => { b.disabled = true; });
  $('actionMsg').textContent = 'Saving…';
  try {
    await ensureCategory(name);
    await promisify(cb => item.categories.addAsync([name], cb));
    $('actionMsg').textContent = doneText;
  } catch (e) {
    buttons.forEach(b => { b.disabled = false; });
    $('actionMsg').textContent = 'Could not save that: ' + (e?.message || e);
  }
}

function render(item, v, categories, sender) {
  const inHeld = categories.includes(CAT_HELD);
  const pending = categories.includes(CAT_RELEASE) ? 'release' : categories.includes(CAT_HOLD) ? 'hold' : null;
  const colors = ['var(--ok)', 'var(--warn)', 'var(--bad)'];
  const titles = ['Looks safe', 'Be careful with this email', 'Likely phishing or a scam'];
  const summaries = [
    'No warning signs found.',
    'Some warning signs. Check the reasons before you click links, open attachments or reply.',
    "Don't click links, open attachments or reply. If it claims to be from someone you know, check with them another way.",
  ];
  document.documentElement.style.setProperty('--v', colors[v.level]);
  $('where').textContent = inHeld ? 'Phish Guard held this email' : categories.includes(CAT_CAUTION) ? 'Phish Guard tagged this email' : '';
  $('title').textContent = titles[v.level];
  $('summary').textContent = summaries[v.level];
  $('aiBar').style.width = Math.round(v.ai * 100) + '%';
  $('aiPct').textContent = Math.round(v.ai * 100) + '%';
  $('reasons').innerHTML = v.reasons.length
    ? v.reasons.map(r => `<li><i class="s${r.sev}"></i><span>${esc(r.t)}</span></li>`).join('')
    : '<li><i class="s0"></i><span>No warning signs found by the rule checks.</span></li>';
  $('reasons').querySelectorAll('li').forEach((li, i) => { if (v.reasons[i]?.good) li.classList.add('good'); });
  $('aiLabel').textContent = v.trust ? 'AI suspicion (counts less: verified sender)' : 'AI suspicion';
  $('worstBox').hidden = !v.worst || v.level === 0;
  $('worst').textContent = v.worst || '';

  const box = $('actions');
  box.innerHTML = '';
  $('actionMsg').textContent = '';
  if (pending === 'release') { $('actionMsg').textContent = 'Release requested. Phish Guard on your computer will move it to your Inbox shortly.'; return; }
  if (pending === 'hold') { $('actionMsg').textContent = 'Hold requested. Phish Guard on your computer will move it to the Held folder shortly.'; return; }

  if (inHeld) {
    const rel = Object.assign(document.createElement('button'), { className: 'danger', type: 'button', textContent: 'I understand the risk – release to Inbox' });
    const keep = Object.assign(document.createElement('button'), { type: 'button', textContent: 'Keep it held' });
    rel.onclick = () => {
      rel.hidden = keep.hidden = true;
      $('actionMsg').textContent = 'Are you sure? Only release it if you trust the sender and expected this email.';
      const yes = Object.assign(document.createElement('button'), { className: 'danger', type: 'button', textContent: 'Yes, release it' });
      const no = Object.assign(document.createElement('button'), { type: 'button', textContent: 'Cancel' });
      no.onclick = () => render(item, v, categories, sender);
      yes.onclick = () => tag(item, CAT_RELEASE,
        'Done. Phish Guard on your computer will move it to your Inbox within a minute. (If Phish Guard isn\'t running, drag the email to your Inbox.)', [yes, no]);
      box.append(yes, no);
    };
    keep.onclick = () => { $('actionMsg').textContent = 'OK, it stays in the Held folder.'; };
    box.append(rel, keep);
  } else {
    const hold = Object.assign(document.createElement('button'), {
      className: v.level === 2 ? 'primary' : '', type: 'button',
      textContent: v.level === 0 ? 'This looks suspicious to me – hold it' : 'Move to the Held folder',
    });
    hold.onclick = () => tag(item, CAT_HOLD,
      'Done. Phish Guard on your computer will move it to the Held folder within a minute.', [hold]);
    box.append(hold);
  }
  // Trusting a sender: offered unless the email is held or its sender failed verification.
  const forged = v.reasons.some(r => /failed DMARC|looks like your own organization/.test(r.t));
  if (sender && !inHeld && !forged) {
    const t = Object.assign(document.createElement('button'), { type: 'button', className: 'link',
      textContent: v.trustedByYou ? `Stop trusting ${sender}` : `I know this sender – always trust ${sender}` });
    t.onclick = async () => {
      t.disabled = true;
      try { await setTrusted(sender, !v.trustedByYou); check(); }
      catch (e) { t.disabled = false; $('actionMsg').textContent = 'Could not save that: ' + (e?.message || e); }
    };
    box.append(t);
  }
}

async function check() {
  const id = ++runId;
  const item = Office.context.mailbox.item;
  if (!item) { status('Select an email to check it.'); $('result').hidden = true; return; }
  try {
    if (!classifier) classifier = await loadModel();
    status('Checking this email…');
    const { email, categories } = await readCurrentEmail(item);
    const sender = (item.from?.emailAddress || '').toLowerCase();
    let v;
    if (isTrusted(sender) && !/dmarc=fail|compauth=fail/i.test(email.headers.map(h => h.value).join(' ')))
      v = { level: 0, ai: 0, worst: null, trustedByYou: true,
        reasons: [{ sev: 0, good: true, t: `You marked ${sender} as a sender you trust, so Phish Guard doesn't check their emails.` }] };
    else v = await analyze(classifier, email);
    if (id !== runId) return; // the user moved on to another email
    $('status').hidden = true;
    $('result').hidden = false;
    render(item, v, categories, sender);
  } catch (e) {
    if (id === runId) status('Something went wrong: ' + (e?.message || e));
    console.error(e);
  }
}

Office.onReady(info => {
  if (info.host !== Office.HostType.Outlook) { status('Open Phish Guard from Outlook.'); return; }
  // Re-check when the user selects a different email while the pane is pinned.
  Office.context.mailbox.addHandlerAsync(Office.EventType.ItemChanged, () => check());
  // Give Phish Guard's tags their colours (red = held, yellow = be careful) in this mailbox's category list.
  Promise.all([CAT_HELD, CAT_CAUTION].map(ensureCategory)).catch(() => {});
  check();
});
