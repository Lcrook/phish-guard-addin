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
