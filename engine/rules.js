// Deterministic warning-sign checks. Each finding has a severity:
// 3 = strong sign of phishing, 2 = warning sign, 1 = minor.
// Input email: { from, reply, subj, att, body, headers? }
//   from / reply: "Display Name <addr@domain>" or a bare address
//   att: attachment file names separated by commas
//   headers: optional array of { name, value } internet headers

export const FREE = ['gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.ca', 'outlook.com', 'hotmail.com',
  'live.com', 'msn.com', 'aol.com', 'icloud.com', 'me.com', 'proton.me', 'protonmail.com', 'gmx.com',
  'mail.com', 'yandex.com', 'zoho.com'];

const BRANDS = {
  microsoft: ['microsoft.com', 'office.com', 'microsoftonline.com', 'live.com', 'outlook.com', 'sharepoint.com', 'onedrive.com', 'office365.com'],
  office365: ['office.com', 'office365.com', 'microsoft.com'],
  outlook: ['outlook.com', 'microsoft.com', 'office.com'],
  onedrive: ['onedrive.com', 'live.com', 'microsoft.com'],
  sharepoint: ['sharepoint.com', 'microsoft.com'],
  teams: ['microsoft.com', 'teams.microsoft.com', 'office.com'],
  apple: ['apple.com', 'icloud.com'], appleid: ['apple.com'], icloud: ['icloud.com', 'apple.com'],
  paypal: ['paypal.com'], amazon: ['amazon.com', 'amazon.ca'], netflix: ['netflix.com'],
  docusign: ['docusign.com', 'docusign.net'], adobe: ['adobe.com'], dropbox: ['dropbox.com'],
  google: ['google.com', 'gmail.com'], fedex: ['fedex.com'], purolator: ['purolator.com'],
  canadapost: ['canadapost.ca', 'canadapost-postescanada.ca'], interac: ['interac.ca'],
  linkedin: ['linkedin.com'], zoom: ['zoom.us'], wellsfargo: ['wellsfargo.com'],
  scotiabank: ['scotiabank.com'], chase: ['chase.com'], rbc: ['rbc.com', 'rbcroyalbank.com'],
  bmo: ['bmo.com'], bankofamerica: ['bankofamerica.com'],
};
const NICE = { office365: 'Microsoft 365', teams: 'Microsoft Teams', onedrive: 'OneDrive', sharepoint: 'SharePoint',
  appleid: 'Apple', icloud: 'Apple', canadapost: 'Canada Post', docusign: 'DocuSign', paypal: 'PayPal',
  linkedin: 'LinkedIn', wellsfargo: 'Wells Fargo', bankofamerica: 'Bank of America', rbc: 'RBC', bmo: 'BMO' };
const nice = b => NICE[b] || b[0].toUpperCase() + b.slice(1);

const BADTLD = ['top', 'xyz', 'info', 'online', 'live', 'cc', 'biz', 'club', 'site', 'icu', 'buzz', 'shop', 'click',
  'link', 'work', 'rest', 'support', 'tk', 'ml', 'ga', 'cf', 'gq', 'cam', 'loan', 'win'];
const SHORT = ['bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'rb.gy', 'cutt.ly', 'ow.ly', 'shorturl.at', 'tiny.cc'];

// Is this a real domain of one of the well-known services above?
// Free email providers (gmail.com, outlook.com...) are excluded: anyone can get an address there.
export const isOfficialSender = dom => !FREE.includes(dom) && Object.values(BRANDS).some(offs => isOfficial(dom, offs));

const regDomain = d => d.split('.').slice(-2).join('.');
const isOfficial = (dom, offs) => offs.some(o => dom === o || dom.endsWith('.' + o));
const unlook = (s, one) => s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/1/g, one)
  .replace(/3/g, 'e').replace(/5/g, 's').replace(/\$/g, 's');

// Does this domain use a brand's name without belonging to that brand?
function brandCheck(dom) {
  const plain = dom.replace(/[-.]/g, '');
  const un = unlook(plain, 'l') + ' ' + unlook(plain, 'i');
  for (const [b, offs] of Object.entries(BRANDS)) {
    if (isOfficial(dom, offs)) continue;
    if (b.length < 4 && !dom.split(/[-.]/).includes(b)) continue;
    if (plain.includes(b)) return { brand: b, look: false };
    if (un.includes(b)) return { brand: b, look: true };
  }
  return null;
}

export function parseAddr(s) {
  s = (s || '').trim();
  const m = s.match(/^(.*?)<\s*([^>]+)\s*>/);
  const addr = (m ? m[2] : s).trim().toLowerCase();
  return { name: (m ? m[1] : '').replace(/"/g, '').trim(), addr,
    dom: (addr.split('@')[1] || '').replace(/[^a-z0-9.-]/g, '') };
}

// How many single-letter edits turn a into b (capped, for short strings).
function editDistance(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 3;
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[b.length];
}

// Does this domain imitate one of your own organization's domains (northwlndsoft.com vs northwindsoft.com)?
function imitatesMine(dom, myDomains) {
  const name = d => d.split('.').slice(-2)[0];
  for (const mine of myDomains || []) {
    const m = String(mine).toLowerCase().replace(/^@/, '');
    if (!m || dom === m || dom.endsWith('.' + m)) continue;
    const a = name(dom), b = name(m);
    if (b.length < 5) continue;
    if (a !== b && (editDistance(a, b) <= 2 || unlook(a, 'l') === b || unlook(a, 'i') === b || a.replace(/-/g, '') === b)) return m;
    if (a === b && regDomain(dom) !== regDomain(m)) return m; // same name, different ending (.co instead of .com)
  }
  return null;
}

export function rules(f) {
  const R = [];
  const add = (sev, t) => { if (!R.some(r => r.t === t)) R.push({ sev, t }); };
  const fr = parseAddr(f.from), rp = parseAddr(f.reply);
  const body = f.body || '', subj = f.subj || '', att = f.att || '';
  const text = subj + '\n' + body, low = text.toLowerCase();

  // --- sender ---
  if (fr.dom) {
    const im = imitatesMine(fr.dom, (f.myDomains || []).filter(d => !FREE.includes(String(d).toLowerCase())));
    if (im) add(3, `The sender's address (${fr.dom}) looks like your own organization's (${im}) but isn't. This is a common trick in invoice and payment scams.`);
    const bc = brandCheck(fr.dom);
    if (bc) add(3, bc.look
      ? `The sender's address (${fr.dom}) imitates ${nice(bc.brand)} using look-alike characters, such as a 1 or 0 in place of a letter.`
      : `The sender claims to be ${nice(bc.brand)}, but the address (${fr.dom}) is not one of ${nice(bc.brand)}'s real domains.`);
    else {
      const nb = Object.keys(BRANDS).find(b => b.length > 3 && fr.name.toLowerCase().replace(/\s/g, '').includes(b));
      if (nb && !isOfficial(fr.dom, BRANDS[nb])) add(3, `The display name says ${nice(nb)}, but the email came from ${fr.dom}.`);
    }
    const em = fr.name.match(/[\w.+-]+@[\w.-]+/);
    if (em && em[0].toLowerCase() !== fr.addr)
      add(3, `The display name shows a different email address (${em[0]}) from the real sender (${fr.addr}).`);
    if (FREE.includes(fr.dom) && /\b(ceo|cfo|president|director|manager|accounts?|payroll|hr|billing|it|help ?desk|support)\b/i
      .test(fr.name + ' ' + fr.addr + ' ' + body.slice(-200)))
      add(2, `It's signed as a business or executive contact but sent from a personal ${fr.dom} account.`);
  }
  if (rp.dom && fr.dom && regDomain(rp.dom) !== regDomain(fr.dom))
    add(3, `Replies would go to a different address (${rp.addr}) than the sender (${fr.addr}). Scammers do this so your answer reaches them.`);

  // --- sender authentication results stamped by the mail server (only when headers are available) ---
  const authRes = (f.headers || []).filter(h => /^(authentication-results|arc-authentication-results)$/i.test(h.name))
    .map(h => h.value.toLowerCase()).join(' ');
  if (authRes) {
    if (/dmarc=fail/.test(authRes) || /compauth=fail/.test(authRes))
      add(3, "The mail server couldn't confirm this email really came from the sender's domain (it failed DMARC), a sign of a forged sender.");
    else if (/spf=fail/.test(authRes) && /dkim=(fail|none)/.test(authRes))
      add(2, "The sender's domain didn't authorise the server that sent this email (it failed SPF and DKIM).");
  }

  // --- links ---
  const urls = [...(subj + '\n' + (f.rawBody || body)).matchAll(/\b(?:https?:\/\/|www\.)[^\s<>"')\]]+/gi)].map(m => m[0]);
  const seen = new Set();
  for (const u of urls) {
    let h;
    try { h = new URL(/^www\./i.test(u) ? 'http://' + u : u).hostname.toLowerCase(); } catch { continue; }
    if (seen.has(h)) continue;
    seen.add(h);
    if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) add(3, `A link points to a bare number address (${h}) instead of a named website.`);
    else if (h.includes('xn--')) add(3, `A link (${h}) uses special international characters that can disguise a fake site.`);
    else {
      const bc = brandCheck(h);
      if (bc) add(3, bc.look ? `A link (${h}) imitates ${nice(bc.brand)} with look-alike characters.`
        : `A link uses ${nice(bc.brand)}'s name, but goes to ${h}, which isn't a ${nice(bc.brand)} website.`);
      else if (SHORT.includes(h)) add(2, `A link is shortened (${h}), which hides where it really goes.`);
      else {
        const tld = h.split('.').pop();
        if (BADTLD.includes(tld)) add(2, `A link goes to a .${tld} address (${h}), a type often used for throwaway scam sites.`);
        if (/(login|log-in|signin|verify|secure|account|update|unlock|billing|redeliver)/.test(h.replace(/\.[a-z]+$/, '')))
          add(2, `A link's web address (${h}) uses words like "login" or "verify" to look official.`);
      }
    }
    if (/^http:\/\//i.test(u)) add(1, `A link (${h}) isn't secure (http, not https).`);
  }

  // --- attachments ---
  for (const a of att.split(/[,;\n]/).map(s => s.trim().toLowerCase()).filter(Boolean)) {
    if (/\.(pdf|docx?|xlsx?|jpe?g|png|txt|csv)\.[a-z0-9]{2,4}$/.test(a))
      add(3, `The attachment "${a}" has two file types in its name, a trick to make a dangerous file look harmless.`);
    else if (/\.(exe|scr|js|jse|vbs|bat|cmd|lnk|iso|img|hta|msi|ps1)$/.test(a))
      add(3, `The attachment "${a}" is a program that can run on your computer.`);
    else if (/\.(html?|svg|shtml)$/.test(a))
      add(3, `The attachment "${a}" is a web page. These often open a fake sign-in screen.`);
    else if (/\.(docm|xlsm|pptm|xlsb)$/.test(a)) add(2, `The attachment "${a}" can contain macros (hidden programs).`);
    else if (/\.(zip|rar|7z)$/.test(a)) add(1, `The attachment "${a}" is a compressed folder, which can hide its contents from scanners.`);
  }

  // --- wording ---
  const has = r => r.test(low);
  const DD = /(chang|updat|new|switch)\w*\W+(\w+\W+){0,4}direct deposit|direct deposit\W+(\w+\W+){0,3}(chang|updat|switch)/;
  const money = DD.test(low) || has(/gift ?cards?|itunes|google play card|scratch (the|off)|codes? (on|from) the back|bitcoin|crypto|western union|wire|e-?transfer|(new|updated?|change[ds]?|changing) (to )?(our |my )?(bank(ing)?|account|remittance|payment) (details|information|info|account)|banking details (have|has) changed/);
  if (has(/gift ?cards?|itunes card|google play card|scratch (the|off)|codes? (on|from) the back/))
    add(3, 'It asks for gift cards. Real employers and companies never ask to be paid this way.');
  if (has(/(new|updated?|change[ds]?|changing) (to )?(our |my |the )?(bank(ing)?|account|remittance|payment) (details|information|info|account)|banking details (have|has) changed|remittance details/) || DD.test(low))
    add(3, 'It asks you to send money to new or changed bank details. Always confirm by phone, using a number you already have.');
  else if (has(/\bwire\b|e-?transfer|bitcoin|crypto|western union/))
    add(2, 'It involves sending money (wire, e-transfer or cryptocurrency).');
  if (has(/(sign|log) ?in with your|verify your (account|identity|information|email)|confirm your (password|account|identity|information)|update your (payment|billing)|email (and |& )?password|corporate credentials|(sign|log) ?in to (view|access|open|read)|log ?in with your email/))
    add(3, 'It asks you to sign in or confirm account details through a link.');
  if (has(/confidential|discreet|between us|don'?t (tell|mention|discuss)|do not (tell|mention|discuss)|can'?t (talk|take calls)|only text|in (a |back-to-back )?meetings?/) && money)
    add(3, "It asks for secrecy and says the sender can't be reached by phone, a common way to stop you from checking.");
  else if (has(/keep this between us|don'?t (tell|mention)|do not (tell|mention|discuss)/)) add(2, 'It asks you to keep it secret.');
  const urg = (low.match(/urgent|asap|immediately|right away|within \d+ hours|in \d+ hours|before (the )?(cut-?off|end of day)|end of day|expires?|final (notice|reminder)|time.sensitive|as soon as possible|today/g) || []).length;
  if (urg >= 2) add(2, 'It piles on time pressure ("urgent", "today", "expires") to rush you.');
  else if (urg === 1 && money) add(1, 'It adds time pressure.');
  if (has(/suspend|deactivat|(account|mailbox|access|password)s?( \w+){0,3} (will be|has been|is being|may be|are being) (closed|locked|restricted|disabled|terminated|deleted)|legal action|penalt|lose access|permanently (deleted|closed)|returned to sender/))
    add(2, "It threatens a penalty, such as a locked account or legal action, if you don't act.");
  if (has(/lottery|you have won|inheritance|unclaimed|processing fee|claim your prize|guarantee[ds]? profits?/))
    add(2, 'It promises money or a prize, or asks for a fee to release funds.');
  if (has(/reply with your (cell|phone|mobile|number)|send me your (cell|number|phone)|text you the details/))
    add(2, 'It tries to move the conversation to text messages, away from company email.');

  R.sort((a, b) => b.sev - a.sev);
  return R;
}
