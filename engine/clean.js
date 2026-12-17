// Removes boilerplate that says nothing about whether an email is a scam, before it is checked:
// legal disclaimers in signatures ("CONFIDENTIALITY NOTICE: ... intended recipient ...") and the
// "This email originated from outside the organization" banners many companies add.
// Disclaimers are full of words the AI and rules associate with scams (confidential, unauthorized,
// prohibited, destroy), so leaving them in makes ordinary company email look suspicious.

const DISCLAIMER_WORDS = [
  /intended (solely )?(for the )?(use of the )?(named )?recipient/, /confidential/, /privileged/,
  /unauthori[sz]ed/, /prohibited/, /disclos/, /(notify|contact) the sender/, /destroy|delete (it|this|all)/,
  /disclaimer/, /legally/, /in error/, /dissemination|distribution|copying/, /virus(es)?/,
];
const BANNER = /(caution|warning|external( email| sender)?)\s*[:!-]*\s*this (e-?mail|message) (originated|came|was sent) from outside|do not click links or open attachments unless|you don'?t often get email from|learn why this is important|\[external\]|external email: use caution/i;

const LEAD = /^\W*(confidentiality|confidential|disclaimer|privileged|legal notice|notice|important( notice)?|this (e-?mail|message|communication|transmission)|the (information|contents?) (in|of) this)/;

// A disclaimer is a short block, mostly legal words, usually starting like one.
// Long blocks are never removed, so a scammer can't hide a whole message by sprinkling in legal words.
function isDisclaimer(par) {
  const low = par.toLowerCase().trim();
  if (low.length < 300 && BANNER.test(low)) return true;
  if (low.length < 60 || low.length > 1200) return false;
  const hits = DISCLAIMER_WORDS.filter(r => r.test(low)).length;
  return hits >= 4 || (hits >= 3 && LEAD.test(low));
}

// Returns the body without disclaimers and banners. The first paragraph's first line is always kept.
export function cleanBody(body) {
  const text = String(body || '').replace(/\r\n/g, '\n');
  const pars = text.split(/\n\s*\n/);
  const out = pars.map((par, i) => {
    if (i > 0 && isDisclaimer(par)) return '';
    return par.split('\n').filter((l, j) => (i === 0 && j === 0) || !isDisclaimer(l)).join('\n');
  }).filter(p => p.trim()).join('\n\n');
  return out.trim().length >= 40 ? out : text;
}

// Microsoft Defender "Safe Links" (and similar scanners) rewrite every link into a long wrapper address.
// Unwrap them so the checks see where each link really goes.
const WRAPPERS = /^https?:\/\/([a-z0-9-]+\.)*(safelinks\.protection\.outlook\.com|urldefense\.(com|proofpoint\.com)|protect-[a-z0-9]+\.mimecast\.com)\//i;
export function unwrapLinks(text) {
  return String(text || '').replace(/https?:\/\/[^\s<>"')\]]+/gi, u => {
    const mc = u.match(/^https?:\/\/([a-z0-9-]+\.)*mimecastprotect\.com\/s\/[^?\s]*\?(?:[^\s#]*&)?domain=([a-z0-9.-]+)/i);
    if (mc) return 'https://' + mc[2].toLowerCase() + '/';   // Mimecast keeps only the site name; that's what we check
    if (!WRAPPERS.test(u)) return u;
    try {
      const real = new URL(u).searchParams.get('url') || new URL(u).searchParams.get('u');
      return real && /^https?:\/\//i.test(real) ? real : u;
    } catch { return u; }
  });
}

// What the AI reads: links shortened to their website name ("link: robinpowered.com"), and Outlook's
// "[cid:image001.png@...]" image placeholders, "<link>" annotations and "[EXTERNAL]" tags removed.
// Long tracking codes in links look like gibberish to the AI and pushed ordinary emails towards "phishing".
export function textForAI(text) {
  return String(text || '')
    .replace(/\[cid:[^\]]*\]/gi, ' ')
    .replace(/\[(external|ext|external email|external sender)\]\s*/gi, '')
    .replace(/<?\b(https?:\/\/[^\s<>"')\]]+)>?/gi, (m, u) => {
      try { return ' (link: ' + new URL(u).hostname.replace(/^www\./, '') + ') '; } catch { return ' (link) '; }
    })
    .replace(/[ \t]+/g, ' ');
}
