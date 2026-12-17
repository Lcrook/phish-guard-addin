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
  fidelity: ['fidelity.com', 'fidelity.ca', 'fmr.com'], vanguard: ['vanguard.com', 'vanguard.ca'], schwab: ['schwab.com'],
  coinbase: ['coinbase.com'], binance: ['binance.com'], metamask: ['metamask.io'], wealthsimple: ['wealthsimple.com'],
  questrade: ['questrade.com'], cibc: ['cibc.com'], tdbank: ['td.com', 'tdbank.com'], americanexpress: ['americanexpress.com', 'aexp.com'],
  adp: ['adp.com', 'adp.ca', 'adpinfo.com', 'adpsurveys.com'], workday: ['workday.com', 'myworkday.com'], okta: ['okta.com', 'oktapreview.com'],
  dayforce: ['dayforce.com', 'dayforcehcm.com', 'ceridian.com'], bamboohr: ['bamboohr.com'], servicenow: ['servicenow.com', 'service-now.com'],
  costco: ['costco.com', 'costco.ca'], walmart: ['walmart.com', 'walmart.ca'], usps: ['usps.com'], dhl: ['dhl.com', 'dhl.ca'], ups: ['ups.com'],
};
const NICE = { office365: 'Microsoft 365', teams: 'Microsoft Teams', onedrive: 'OneDrive', sharepoint: 'SharePoint',
  appleid: 'Apple', icloud: 'Apple', canadapost: 'Canada Post', docusign: 'DocuSign', paypal: 'PayPal',
  linkedin: 'LinkedIn', wellsfargo: 'Wells Fargo', coinbase: 'Coinbase', metamask: 'MetaMask', wealthsimple: 'Wealthsimple', cibc: 'CIBC', tdbank: 'TD Bank', americanexpress: 'American Express', usps: 'USPS', dhl: 'DHL', ups: 'UPS', adp: 'ADP', bamboohr: 'BambooHR', servicenow: 'ServiceNow', bankofamerica: 'Bank of America', rbc: 'RBC', bmo: 'BMO' };
const nice = b => NICE[b] || b[0].toUpperCase() + b.slice(1);

const BADTLD = ['top', 'xyz', 'info', 'online', 'live', 'cc', 'biz', 'club', 'site', 'icu', 'buzz', 'shop', 'click',
  'link', 'work', 'rest', 'support', 'tk', 'ml', 'ga', 'cf', 'gq', 'cam', 'loan', 'win'];
const SHORT = ['bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'rb.gy', 'cutt.ly', 'ow.ly', 'shorturl.at', 'tiny.cc'];

// Workplace services that send routine notifications (bookings, signatures, HR, IT tickets).
// Only trusted when the mail server confirms the email really came from them (DMARC pass).
const WORKPLACE = ['robinpowered.com', 'docusign.net', 'docusign.com', 'zoom.us', 'workday.com', 'myworkday.com',
  'concursolutions.com', 'sap.com', 'atlassian.net', 'atlassian.com', 'slack.com', 'salesforce.com', 'servicenow.com',
  'service-now.com', 'adp.com', 'okta.com', 'webex.com', 'calendly.com', 'github.com', 'smartsheet.com', 'box.com',
  'dropbox.com', 'adobesign.com', 'adobe.com', 'linkedin.com', 'zendesk.com', 'hubspot.com', 'monday.com', 'asana.com',
  'notion.so', 'knowbe4.com', 'bamboohr.com', 'expensify.com', 'ceridian.com', 'dayforce.com', 'envoy.com',
  'microsoft.com', 'microsoftonline.com', 'office.com', 'sharepoint.com', 'azure.com', 'visualstudio.com',
  'google.com', 'apple.com', 'amazon.com', 'amazon.ca'];

// Is this a real domain of one of the well-known services above?
// Free email providers (gmail.com, outlook.com...) are excluded: anyone can get an address there.
export const isOfficialSender = dom => !FREE.includes(dom) &&
  (Object.values(BRANDS).some(offs => isOfficial(dom, offs)) || isOfficial(dom, WORKPLACE));

// Does a company-style sender name ("Coinbase", "Fidelity Investments", "Payment failed") fail to match the address?
const ORG_WORDS = /\b(bank|banking|investments?|capital|financial|securities|wallet|crypto|exchange|payments?|inc|corp|corporation|llc|ltd|limited|compliance|verification|courier)\b/i;
const GENERIC_NAME = /^(admin|administrator|support|info|team|service|services|noreply|no-reply|donotreply|do not reply|notifications?|alerts?|mailer|postmaster|hr|it|help|helpdesk|billing|accounts?|sales|marketing|office|contact|hello|news|newsletter|webmaster|system|automated|robot|bot|events?|mail|email)$/i;
function nameMismatch(name, dom) {
  const n = name.normalize('NFKC').replace(/[^\p{L}\p{N}\s.&'-]/gu, '').trim();
  if (!n || n.includes('@') || GENERIC_NAME.test(n)) return false;
  const words = n.toLowerCase().split(/[\s.&'-]+/).filter(w => w.length >= 4);
  if (!words.length) return false;
  const d = dom.replace(/[-.]/g, '');
  if (words.some(w => d.includes(w) || d.includes(w.slice(0, 5)))) return false;
  const tokens = n.split(/\s+/);
  const oneWordBrand = tokens.length === 1 && /^[A-Z]|[a-z][A-Z]/.test(tokens[0]) && tokens[0].length >= 5; // Coinbase, iTrustCapital
  return oneWordBrand || ORG_WORDS.test(n);
}

// --- Did the sender's domain really send this? ---
// Normally Microsoft's own stamp (the first Authentication-Results header) answers that. But many companies route
// mail through a security gateway (Mimecast, Proofpoint...) first. Microsoft then tests the GATEWAY's servers, not the
// real sender, and often reports "fail" for perfectly genuine mail. In that case the gateway's own result
// (its ARC-Authentication-Results stamp) is the one that counts.
const GATEWAY = /mimecast|pphosted|proofpoint|barracuda|messagelabs|iphmx|ironport|mailcontrol|forcepoint|sophos|trendmicro|mxlogic|appriver|cisco|fireeye|trellix|zixmail|hornetsecurity|spamtitan/;
const MS_HOST = /(\.outlook\.com|\.office365\.com|\.microsoft\.com|\.exchangelabs\.com|\.outlook\.office\.com)\b/;
export function authCheck(f) {
  const H = n => (f.headers || []).filter(h => h.name.toLowerCase() === n).map(h => String(h.value).toLowerCase().replace(/\s+/g, ' '));
  const fr = parseAddr(f.from);
  const own = H('authentication-results')[0] || '';
  // The hop where Microsoft took the email in from outside. Microsoft writes this line itself, so it can't be faked.
  const edge = H('received').find(r => /\bby \S+/.test(r) && !MS_HOST.test((r.match(/^from (\S+)/) || [])[1] || 'x.outlook.com'));
  const fromHost = edge ? ((edge.match(/^from (\S+)/) || [])[1] || '') + ' ' + ((edge.match(/\(([^)]*)\)/) || [])[1] || '') : '';
  const gateway = GATEWAY.test(fromHost) || (!edge && H('x-mimecast-spam-score').length > 0);
  let res = own;
  if (gateway) {
    // The gateway's stamp is the newest ARC result (highest i=) written by the gateway itself.
    const arc = H('arc-authentication-results').map(v => ({ i: +((v.match(/i=(\d+)/) || [])[1] || 0), v }))
      .filter(a => GATEWAY.test((a.v.match(/i=\d+;\s*([^;]+)/) || [])[1] || '')).sort((a, b) => b.i - a.i)[0];
    res = arc ? arc.v : '';
  }
  const reg = regDomain(fr.dom || '');
  const aligned = !!fr.dom && (res.includes('header.from=' + fr.dom) || res.includes('header.from=' + reg));
  const msPass = /compauth=pass/.test(own);                    // Microsoft's overall verdict, which already allows for gateways
  const pass = msPass || (aligned && /dmarc=pass/.test(res));
  const fail = !pass && (/dmarc=fail/.test(res) || (!gateway && /compauth=fail/.test(own)));
  const weak = !pass && !gateway && /spf=fail/.test(own) && /dkim=(fail|none)/.test(own);
  return { pass, fail, weak, gateway, res };
}

const regDomain = d => d.split('.').slice(-2).join('.');
const isOfficial = (dom, offs) => offs.some(o => dom === o || dom.endsWith('.' + o));
const unlook = (s, one) => s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/1/g, one)
  .replace(/3/g, 'e').replace(/5/g, 's').replace(/\$/g, 's');

// Does this domain use a brand's name without belonging to that brand?
function brandCheck(dom) {
  // x.onmicrosoft.com is a Microsoft 365 organization's built-in address (meeting rooms, system mail), not an imitation.
  if (dom === 'onmicrosoft.com' || dom.endsWith('.onmicrosoft.com')) return null;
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
  const own = (myDomains || []).map(d => String(d).toLowerCase().replace(/^@/, '')).filter(Boolean);
  if (own.some(d => dom === d || dom.endsWith('.' + d))) return null; // one of your own domains is never an imitation of another
  const name = d => /\.onmicrosoft\.com$/.test(d) ? d.split('.')[0] : d.split('.').slice(-2)[0]; // qbsol.onmicrosoft.com -> "qbsol"
  for (const mine of myDomains || []) {
    const m = String(mine).toLowerCase().replace(/^@/, '');
    if (!m || dom === m || dom.endsWith('.' + m) || isOfficialSender(dom)) continue;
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
      const ownDomain = (f.myDomains || []).some(d => d && !FREE.includes(String(d).toLowerCase()) && (fr.dom === String(d).toLowerCase() || fr.dom.endsWith('.' + String(d).toLowerCase())));
      if (nb && !ownDomain && !isOfficial(fr.dom, BRANDS[nb])) add(3, `The display name says ${nice(nb)}, but the email came from ${fr.dom}.`);
    }
    if (!bc && !FREE.includes(fr.dom) && !isOfficialSender(fr.dom) && nameMismatch(fr.name, fr.dom) &&
        !(f.myDomains || []).some(d => fr.dom === d || fr.dom.endsWith('.' + d)) && !/\.onmicrosoft\.com$/.test(fr.dom))
      add(2, `The sender's name ("${fr.name.slice(0, 40)}") doesn't match their email address (${fr.dom}). Companies normally send from their own domain.`);
    const DEPT = /\b(people (operations|ops|team|services)|human resources|hr (department|team|services|notifications?|operations)|payroll|employee benefits|benefits (team|department)|it (support|department|service ?desk|help ?desk|team|security)|help ?desk|service ?desk|security team)\b|^(hr|it)$/i;
    const mineList = (f.myDomains || []).map(d => String(d).toLowerCase()).filter(d => d && !FREE.includes(d));
    if (mineList.length && DEPT.test(fr.name.trim()) && !mineList.some(d => fr.dom === d || fr.dom.endsWith('.' + d)) && !isOfficialSender(fr.dom))
      add(2, `The sender calls itself "${fr.name.slice(0, 40)}", like a department in your company, but the email came from outside (${fr.dom}).`);
    const em = fr.name.match(/[\w.+-]+@[\w.-]+/);
    if (em && em[0].toLowerCase() !== fr.addr)
      add(3, `The display name shows a different email address (${em[0]}) from the real sender (${fr.addr}).`);
    if (/[\u200b-\u200f\u2060-\u2064\ufeff\u{E0000}-\u{E01EF}\ufe00-\ufe0f]/u.test(fr.name))
      add(3, "The sender's name contains hidden characters, a trick to slip a fake company name past filters.");
    if (FREE.includes(fr.dom) && (/\b(ceo|cfo|president|director|manager|accounts?|payroll|hr|billing|it|help ?desk|support)\b/i
      .test(fr.name + ' ' + fr.addr + ' ' + body.slice(-200)) || ORG_WORDS.test(fr.name)))
      add(2, `It's signed as a business or executive contact but sent from a personal ${fr.dom} account.`);
  }
  if (rp.dom && fr.dom && regDomain(rp.dom) !== regDomain(fr.dom))
    add(3, `Replies would go to a different address (${rp.addr}) than the sender (${fr.addr}). Scammers do this so your answer reaches them.`);

  // --- sender authentication results stamped by the mail server (only when headers are available) ---
  if ((f.headers || []).length) {
    const a = authCheck(f);
    if (a.fail) add(3, "The mail server couldn't confirm this email really came from the sender's domain (it failed DMARC), a sign of a forged sender.");
    else if (a.weak) add(2, "The sender's domain didn't authorise the server that sent this email (it failed SPF and DKIM).");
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
        : `A link uses ${nice(bc.brand)}'s name, but goes to ${h}, which isn't one of ${nice(bc.brand)}'s websites.`);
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

  // A link whose visible text is a web address, but which really goes somewhere else.
  const raw = f.rawBody || body, shown = [];
  for (const m of raw.matchAll(/<a\b[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>\s*((?:https?:\/\/|www\.)[^<\s]+)\s*<\/a>/gi)) shown.push([m[2], m[1]]);
  for (const m of raw.matchAll(/((?:https?:\/\/|www\.)[^\s<>"]+)\s*<(https?:\/\/[^>\s]+)>/gi)) shown.push([m[1], m[2]]);
  const hostOf = u => { try { return new URL(/^www\./i.test(u) ? 'http://' + u : u).hostname.toLowerCase(); } catch { return ''; } };
  for (const [txt, href] of shown) {
    const a = hostOf(txt), b = hostOf(href);
    if (a && b && regDomain(a) !== regDomain(b)) {
      add(2, `A link shows one address (${a}) but really goes to another (${b}).`);
      break;
    }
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
