// The AI part: MiniLM sentence embedding (ONNX) + a small trained classifier head.
// `ort` is passed in so this works with onnxruntime-node (desktop) or onnxruntime-web (browser / add-in).
import { createTokenizer } from './tokenizer.js';
import { rules, parseAddr, isOfficialSender, FREE } from './rules.js';
import { cleanBody } from './clean.js';

const DIM = 384;

export async function createClassifier({ ort, modelBytes, vocabText, head }) {
  const tokenize = createTokenizer(vocabText);
  const session = await ort.InferenceSession.create(modelBytes);

  async function embed(texts) {
    const toks = texts.map(t => tokenize(t));
    const L = Math.max(...toks.map(t => t.length)), n = toks.length;
    const ids = new BigInt64Array(n * L), mask = new BigInt64Array(n * L);
    toks.forEach((t, i) => t.forEach((x, j) => { ids[i * L + j] = BigInt(x); mask[i * L + j] = 1n; }));
    const T = a => new ort.Tensor('int64', a, [n, L]);
    const r = await session.run({ input_ids: T(ids), attention_mask: T(mask), token_type_ids: T(new BigInt64Array(n * L)) });
    const h = r.last_hidden_state.data, out = [];
    for (let i = 0; i < n; i++) {
      const v = new Float32Array(DIM), len = toks[i].length;
      for (let j = 0; j < len; j++) for (let d = 0; d < DIM; d++) v[d] += h[(i * L + j) * DIM + d];
      let s = 0;
      for (let d = 0; d < DIM; d++) { v[d] /= len; s += v[d] * v[d]; }
      s = Math.sqrt(s) || 1;
      for (let d = 0; d < DIM; d++) v[d] /= s;
      out.push(v);
    }
    return out;
  }

  // Classifier head: one hidden layer (ReLU) then a logistic output, trained in scikit-learn.
  function score(v) {
    const { W1, b1, W2, b2, h: H } = head;
    let z = b2;
    for (let j = 0; j < H; j++) {
      let a = b1[j];
      for (let d = 0; d < DIM; d++) a += v[d] * W1[d * H + j];
      if (a > 0) z += a * W2[j];
    }
    return 1 / (1 + Math.exp(-z));
  }

  // Returns the AI's phishing probability (0-1) and, when suspicious, its most suspicious sentence.
  async function aiCheck(email) {
    const main = ('Subject: ' + (email.subj || '') + '\n\n' + (email.body || '')).replace(/\s+/g, ' ').slice(0, 1500);
    const [v] = await embed([main]);
    const ai = score(v);
    let worst = null;
    if (ai > 0.4) {
      const sents = (email.body || '').split(/(?<=[.!?])\s+|\n+/).map(s => s.trim())
        .filter(s => s.length > 25 && s.length < 400).slice(0, 14);
      if (sents.length) {
        const sv = await embed(sents);
        let best = 0;
        sv.forEach((x, i) => { const s = score(x); if (s > best && s > 0.6) { best = s; worst = sents[i]; } });
      }
    }
    return { ai, worst };
  }

  return { aiCheck, embed, score };
}

export const LEVELS = ['safe', 'caution', 'held'];

const header = (email, name) => (email.headers || []).filter(h => h.name.toLowerCase() === name).map(h => String(h.value).toLowerCase());

// Is the sender verified? Uses what the mail server stamped on the email, which a scammer can't fake.
//  'internal' = a colleague: same domain as your mailbox, and Exchange marked it as sent from inside
//               your organization (or it never travelled over the internet, so it has no internet headers).
//  'verified' = from outside, but the sender's domain passed DMARC and is a well-known service
//               (Microsoft, DocuSign, ...) or your own organization's domain.
// email.myDomains: your organization's email domains. email.headersAvailable: whether headers could be read.
export function senderTrust(email) {
  const fr = parseAddr(email.from);
  if (!fr.dom) return null;
  const auth = [...header(email, 'authentication-results'), ...header(email, 'arc-authentication-results')].join(' ');
  if (/dmarc=fail|compauth=fail|spf=fail/.test(auth)) return null;
  const mine = (email.myDomains || []).map(d => String(d).toLowerCase().replace(/^@/, '')).filter(d => d && !FREE.includes(d)) // a free provider is never 'your organization'
    .some(d => fr.dom === d || fr.dom.endsWith('.' + d));
  const authAs = header(email, 'x-ms-exchange-organization-authas')[0];
  if (mine && (authAs === 'internal' || (email.headersAvailable && !(email.headers || []).length))) return 'internal';
  const pass = /dmarc=pass|compauth=pass/.test(auth);
  const aligned = !/header\.from=/.test(auth) || auth.includes('header.from=' + fr.dom) || auth.includes('header.from=' + fr.dom.split('.').slice(-2).join('.'));
  if (pass && aligned && (mine || isOfficialSender(fr.dom))) return 'verified';
  return null;
}

// Combine AI and rule findings into one verdict. `trust` comes from senderTrust().
export function verdict(ruleFindings, ai, trust = null) {
  const w = { 3: 0.45, 2: 0.2, 1: 0.07, 0: 0 };
  // From a verified colleague, ordinary warning signs (urgency, "sign in", "account") are everyday business,
  // so they count as minor. Strong signs (gift cards, new bank details, dangerous attachments) still count in full,
  // because a colleague's account can be hacked.
  const found = trust === 'internal' ? ruleFindings.map(r => r.sev === 2 ? { ...r, sev: 1 } : r) : ruleFindings;
  const aiWeight = trust === 'internal' ? 0.25 : trust === 'verified' ? 0.4 : 0.85;
  let safe = 1 - (ai == null ? 0 : ai * aiWeight);
  for (const r of found) safe *= 1 - w[r.sev];
  const risk = 1 - safe;
  const strong = found.some(r => r.sev === 3);
  let level = risk >= 0.7 || (strong && risk >= 0.55) ? 2 : risk >= 0.4 ? 1 : 0;
  if (trust && !strong) level = Math.min(level, 1);
  if (trust && strong && risk >= 0.5) level = 2; // a strong sign from a colleague's account: treat it as hacked
  const reasons = [...found];
  if (ai != null && ai >= 0.6) {
    if (!trust) reasons.push({ sev: ai >= 0.85 ? 3 : 2, t: 'The AI model recognises this kind of message: its tone and requests match known phishing and scam emails.' });
    else if (ai >= 0.85) reasons.push({ sev: 1, t: 'The AI noticed wording similar to scam emails, but the sender is verified, so this counts for less.' });
  }
  if (trust === 'internal') reasons.push({ sev: 0, good: true, t: "Sent by a colleague inside your organization (confirmed by your company's mail server). Still check unusual requests for money or passwords: a colleague's account can be hacked." });
  if (trust === 'verified') reasons.push({ sev: 0, good: true, t: 'The sender is verified: the mail server confirmed it really came from this domain.' });
  reasons.sort((a, b) => b.sev - a.sev);
  return { level, label: LEVELS[level], risk, reasons, trust };
}

export async function analyze(classifier, email) {
  const clean = { ...email, body: cleanBody(email.body), rawBody: email.body };
  const found = rules(clean);
  const { ai, worst } = await classifier.aiCheck(clean);
  return { ...verdict(found, ai, senderTrust(email)), ai, worst };
}
