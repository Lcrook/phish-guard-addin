// The AI part: MiniLM sentence embedding (ONNX) + a small trained classifier head.
// `ort` is passed in so this works with onnxruntime-node (desktop) or onnxruntime-web (browser / add-in).
import { createTokenizer } from './tokenizer.js';
import { rules } from './rules.js';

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

// Combine AI and rule findings into one verdict.
export function verdict(ruleFindings, ai) {
  const w = { 3: 0.45, 2: 0.2, 1: 0.07 };
  let safe = 1 - (ai == null ? 0 : ai * 0.85);
  for (const r of ruleFindings) safe *= 1 - w[r.sev];
  const risk = 1 - safe;
  const strong = ruleFindings.some(r => r.sev === 3);
  const level = risk >= 0.7 || (strong && risk >= 0.55) ? 2 : risk >= 0.4 ? 1 : 0;
  const reasons = [...ruleFindings];
  if (ai != null && ai >= 0.6)
    reasons.push({ sev: ai >= 0.85 ? 3 : 2, t: 'The AI model recognises this kind of message: its tone and requests match known phishing and scam emails.' });
  reasons.sort((a, b) => b.sev - a.sev);
  return { level, label: LEVELS[level], risk, reasons };
}

export async function analyze(classifier, email) {
  const found = rules(email);
  const { ai, worst } = await classifier.aiCheck(email);
  return { ...verdict(found, ai), ai, worst };
}
