// Phish Guard Outlook add-in: checks the open email on this computer and shows the verdict.
import { CAT_HELD, CAT_CAUTION, CAT_RELEASE, CAT_HOLD } from './engine/categories.js';
import { promisify, loadModel, checkItem, ensureCategory, setTrusted } from './core.js';

const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

let classifier = null;
let runId = 0;

function status(text, pct) {
  $('status').hidden = false;
  $('statusText').textContent = text;
  if (pct != null) $('bar').style.width = pct + '%';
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

function render(item, v, categories, sender, domain) {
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
  $('aiNote').hidden = !v.trust;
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
      no.onclick = () => render(item, v, categories, sender, domain);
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
  const link = (text, entry, on) => {
    const t = Object.assign(document.createElement('button'), { type: 'button', className: 'link', textContent: text });
    t.onclick = async () => {
      t.disabled = true;
      try { await setTrusted(entry, on); check(); }
      catch (e) { t.disabled = false; $('actionMsg').textContent = 'Could not save that: ' + (e?.message || e); }
    };
    box.append(t);
  };
  if (sender && !inHeld && !forged) {
    if (v.trustedByYou) link(`Stop trusting ${v.trustedByYou.startsWith('@') ? 'everyone at ' + v.trustedByYou.slice(1) : sender}`, v.trustedByYou, false);
    else {
      link(`I know this sender – always trust ${sender}`, sender, true);
      if (domain) link(`Always trust emails from ${domain} (when verified)`, '@' + domain, true);
    }
  }
}

async function check() {
  const id = ++runId;
  const item = Office.context.mailbox.item;
  if (!item) { status('Select an email to check it.'); $('result').hidden = true; return; }
  try {
    if (!classifier) classifier = await loadModel(status);
    status('Checking this email…');
    const { v, categories, sender, domain } = await checkItem(classifier, item);
    if (id !== runId) return; // the user moved on to another email
    $('status').hidden = true;
    $('result').hidden = false;
    render(item, v, categories, sender, domain);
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
