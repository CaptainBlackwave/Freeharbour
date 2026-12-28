// Spaces template — client-side inference demo (TEMPLATE, not a real model).
//
// A tiny multinomial Naive Bayes sentiment classifier trained in-page on the
// 24 labelled sentences below. Pure JS, no CDN, no network, no weights file:
// it exists so a Space author can see the shape of a Freeharbour Space
// (input -> local inference -> rendered output) and swap in their own model.
// Labelled as a template everywhere it is shown in the UI.

export const SPACE_TEMPLATE = {
  name: 'Sentiment demo (template)',
  task: 'text-classification',
  note: 'Template Space: a tiny Naive Bayes model trained in your browser on 24 example sentences. Replace src/space-demo.js with your own model to make it real.',
};

const TRAINING = [
  ['positive', 'I love this harbour the water is calm and beautiful'],
  ['positive', 'great work excellent model fast and accurate'],
  ['positive', 'this is wonderful thank you so much'],
  ['positive', 'happy with the results brilliant and easy'],
  ['positive', 'amazing quality best dataset I have used'],
  ['positive', 'smooth sailing perfect weather lovely day'],
  ['positive', 'good documentation clear examples helpful community'],
  ['positive', 'fantastic performance I recommend it'],
  ['positive', 'beautiful design and it just works'],
  ['positive', 'glad I found this excellent helpful tool'],
  ['positive', 'love the open licence and fast downloads'],
  ['positive', 'superb results exceeded my expectations'],
  ['negative', 'I hate this broken slow and frustrating'],
  ['negative', 'terrible quality worst model I have tried'],
  ['negative', 'this crashed again awful experience'],
  ['negative', 'bad documentation confusing and unhelpful'],
  ['negative', 'disappointing results inaccurate and slow'],
  ['negative', 'the download failed and the file is corrupt'],
  ['negative', 'ugly interface hard to use painful'],
  ['negative', 'storm damaged the boat rough terrible seas'],
  ['negative', 'not good at all waste of time'],
  ['negative', 'errors everywhere nothing works properly'],
  ['negative', 'poor performance regret downloading this'],
  ['negative', 'annoying bugs make it unusable'],
];

export const DEMO_EXAMPLES = [
  'I love this, excellent and fast!',
  'Broken, slow and frustrating — terrible.',
  'Clear documentation and helpful examples.',
  'The download failed again, awful.',
];

export function tokenize(text) {
  return String(text ?? '').toLowerCase().match(/[a-z']+/g) ?? [];
}

function train() {
  const labels = [...new Set(TRAINING.map(([l]) => l))];
  const vocab = new Set();
  const counts = {}; const totals = {}; const docs = {};
  for (const label of labels) { counts[label] = new Map(); totals[label] = 0; docs[label] = 0; }
  for (const [label, text] of TRAINING) {
    docs[label]++;
    for (const tok of tokenize(text)) {
      vocab.add(tok);
      counts[label].set(tok, (counts[label].get(tok) ?? 0) + 1);
      totals[label]++;
    }
  }
  return { labels, vocab, counts, totals, docs, totalDocs: TRAINING.length };
}

const MODEL = train();
export const MODEL_INFO = {
  algorithm: 'multinomial Naive Bayes (Laplace smoothing)',
  trainingSentences: MODEL.totalDocs,
  vocabulary: MODEL.vocab.size,
  labels: MODEL.labels,
};

/**
 * Predict sentiment. Returns { label, probabilities: {label: 0..1},
 * tokens: [{token, weight}] } where weight > 0 pushed toward the winner.
 * Empty / all-unknown input returns the prior with label null.
 */
export function predictSentiment(text) {
  const tokens = tokenize(text).filter((t) => MODEL.vocab.has(t));
  const logScore = {};
  for (const label of MODEL.labels) {
    let s = Math.log(MODEL.docs[label] / MODEL.totalDocs);
    const denom = MODEL.totals[label] + MODEL.vocab.size;
    for (const tok of tokens) s += Math.log(((MODEL.counts[label].get(tok) ?? 0) + 1) / denom);
    logScore[label] = s;
  }
  const max = Math.max(...Object.values(logScore));
  const exp = Object.fromEntries(MODEL.labels.map((l) => [l, Math.exp(logScore[l] - max)]));
  const sum = Object.values(exp).reduce((a, b) => a + b, 0);
  const probabilities = Object.fromEntries(MODEL.labels.map((l) => [l, exp[l] / sum]));
  const label = tokens.length
    ? MODEL.labels.reduce((a, b) => (probabilities[a] >= probabilities[b] ? a : b))
    : null;
  const other = MODEL.labels.find((l) => l !== label);
  const weights = [...new Set(tokens)].map((tok) => {
    const p = (l) => ((MODEL.counts[l].get(tok) ?? 0) + 1) / (MODEL.totals[l] + MODEL.vocab.size);
    return { token: tok, weight: label ? Math.log(p(label) / p(other)) : 0 };
  }).sort((a, b) => b.weight - a.weight);
  return { label, probabilities, tokens: weights, knownTokens: tokens.length };
}
