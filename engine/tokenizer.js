// BERT "uncased" WordPiece tokenizer, matching the all-MiniLM-L6-v2 tokenizer.
// Kept dependency-free so the same file can run in Node, a web page or an Outlook add-in.

const isPunct = c => {
  const o = c.codePointAt(0);
  return (o >= 33 && o <= 47) || (o >= 58 && o <= 64) || (o >= 91 && o <= 96) ||
    (o >= 123 && o <= 126) || /\p{P}/u.test(c);
};
const isCJK = o => (o >= 0x4E00 && o <= 0x9FFF) || (o >= 0x3400 && o <= 0x4DBF) ||
  (o >= 0x20000 && o <= 0x2A6DF) || (o >= 0x2A700 && o <= 0x2B73F) ||
  (o >= 0x2B740 && o <= 0x2B81F) || (o >= 0x2B820 && o <= 0x2CEAF) ||
  (o >= 0xF900 && o <= 0xFAFF) || (o >= 0x2F800 && o <= 0x2FA1F);

function normalize(t) {
  let o = '';
  for (const c of t) {
    const cp = c.codePointAt(0);
    if (cp === 0 || cp === 0xFFFD) continue;
    if (/\s/.test(c)) { o += ' '; continue; }
    if (/\p{Cc}|\p{Cf}/u.test(c)) continue;
    o += isCJK(cp) ? ' ' + c + ' ' : c;
  }
  return o.toLowerCase().normalize('NFD').replace(/\p{Mn}/gu, '');
}

export function createTokenizer(vocabText) {
  const vocab = new Map(vocabText.split('\n').map((t, i) => [t, i]));
  const CLS = 101, SEP = 102, UNK = 100;

  return function tokenize(text, max = 256) {
    const words = [];
    for (const w of normalize(text).split(' ')) {
      if (!w) continue;
      let cur = '';
      for (const c of w) {
        if (isPunct(c)) { if (cur) words.push(cur); words.push(c); cur = ''; } else cur += c;
      }
      if (cur) words.push(cur);
    }
    const ids = [CLS];
    for (const w of words) {
      if (ids.length >= max - 1) break;
      const ch = [...w];
      if (ch.length > 100) { ids.push(UNK); continue; }
      const sub = [];
      let s = 0, bad = false;
      while (s < ch.length) {
        let e = ch.length, found = null;
        while (s < e) {
          let piece = ch.slice(s, e).join('');
          if (s > 0) piece = '##' + piece;
          if (vocab.has(piece)) { found = vocab.get(piece); break; }
          e--;
        }
        if (found === null) { bad = true; break; }
        sub.push(found);
        s = e;
      }
      if (bad) ids.push(UNK); else ids.push(...sub);
    }
    ids.length = Math.min(ids.length, max - 1);
    ids.push(SEP);
    return ids;
  };
}
