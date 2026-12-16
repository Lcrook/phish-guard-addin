// Phish Guard "Quick check" button: checks the open email and shows the result as a one-line bar
// at the top of the email (no side panel). Outlook limits that bar to 150 characters, so it shows the
// verdict and the main reason; the "Check for phishing" button opens the panel with every detail.
import { loadModel, checkItem, promisify } from './core.js';

const KEY = 'phishGuardResult';
let classifier = null;

// The first sentence of a reason, shortened to fit.
const short = t => t.split(/(?<=\.)\s/)[0].replace(/\.$/, '');

export function bannerFor(v) {
  // Specific reasons first; the AI's general "this looks like phishing" only if nothing more specific was found.
  const isAI = r => /^The AI /.test(r.t);
  const warnings = v.reasons.filter(r => !r.good && r.sev >= 2).sort((a, b) => (isAI(a) - isAI(b)) || (b.sev - a.sev));
  let text;
  if (v.level === 0) {
    text = v.trustedByYou ? 'Phish Guard: you trust this sender, so it was not checked.'
      : v.trust === 'internal' ? 'Phish Guard: looks safe. Sent by a verified colleague.'
      : v.trust === 'verified' ? 'Phish Guard: looks safe. The sender is verified.'
      : 'Phish Guard: looks safe. No warning signs found.';
  } else {
    const head = v.level === 2 ? 'Phish Guard: LIKELY PHISHING. ' : 'Phish Guard: be careful. ';
    const more = warnings.length > 1 ? ` (+${warnings.length - 1} more)` : '';
    const room = 150 - head.length - more.length - 1;
    let why = warnings[0] ? short(warnings[0].t) : 'Some warning signs';
    const main = why.split(/,\s|:\s/)[0]; // drop the explanation part first
    if (why.length > room && main.length >= 30) why = main;
    if (why.length > room) why = why.slice(0, room - 1).replace(/\s+\S*$/, '') + '…';
    text = head + why + (why.endsWith('…') ? '' : '.') + more;
  }
  return {
    type: v.level === 2 ? Office.MailboxEnums.ItemNotificationMessageType.ErrorMessage
      : Office.MailboxEnums.ItemNotificationMessageType.InformationalMessage,
    message: text.slice(0, 150),
    ...(v.level === 2 ? {} : { icon: 'Icon.16', persistent: true }),
  };
}

const show = (item, details) => promisify(cb => item.notificationMessages.replaceAsync(KEY, details, cb));

async function quickCheck(event) {
  const item = Office.context.mailbox.item;
  try {
    await show(item, { type: Office.MailboxEnums.ItemNotificationMessageType.ProgressIndicator,
      message: classifier ? 'Phish Guard is checking this email…' : 'Phish Guard is loading its AI model (a few seconds the first time)…' });
    if (!classifier) classifier = await loadModel();
    const { v } = await checkItem(classifier, item);
    await show(item, bannerFor(v));
  } catch (e) {
    await show(item, { type: Office.MailboxEnums.ItemNotificationMessageType.ErrorMessage,
      message: ('Phish Guard could not check this email: ' + (e?.message || e)).slice(0, 150) }).catch(() => {});
  } finally {
    event.completed();
  }
}

window.quickCheck = quickCheck;
Office.onReady(() => { Office.actions?.associate?.('quickCheck', quickCheck); });
