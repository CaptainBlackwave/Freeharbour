import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseList, parseFileLines, validatePublishDraft, buildPublishPayload, attemptPublish,
} from '../src/publish.js';
import {
  emptySocialState, toggleLike, addDiscussion, discussionsFor,
  mergeRemoteSocial, serializeSocial, deserializeSocial, likeInfo,
} from '../src/social.js';
import {
  parseCsv, parseJsonl, parseDatasetPreview, renderPreviewTable, isPreviewableFile, columnTypes,
} from '../src/dataset.js';
import { predictSentiment, tokenize, MODEL_INFO } from '../src/space-demo.js';

const SHA = 'a'.repeat(64);

test('publish: parseList dedupes/lowercases; parseFileLines validates rows', () => {
  assert.deepEqual(parseList('GGUF, english  gguf'), ['gguf', 'english']);
  const ok = parseFileLines(`model.gguf | 123 | ${SHA} | https://example.org/m.gguf\nREADME.md|10|${'b'.repeat(64)}`);
  assert.equal(ok.errors.length, 0);
  assert.equal(ok.files[0].locators[0].ref_, 'https://example.org/m.gguf');
  const bad = parseFileLines(`../evil | -1 | xyz | http://insecure.example/x`);
  assert.equal(bad.files.length, 0);
  assert.ok(bad.errors.length >= 3);
});

test('publish: validatePublishDraft normalises and rejects bad drafts', () => {
  const good = validatePublishDraft({
    kind: 'dataset', slug: 'My-Data', licence: 'CC-BY-4.0', tags: 'weather, csv',
    card_markdown: '# Hi', files: `data.csv | 42 | ${SHA}`,
  });
  assert.equal(good.ok, true);
  assert.equal(good.draft.slug, 'my-data');
  assert.deepEqual(good.draft.card.tags, ['weather', 'csv']);
  const bad = validatePublishDraft({ kind: 'nope', slug: '-bad slug!', licence: '', files: '' });
  assert.equal(bad.ok, false);
  assert.ok(bad.errors.length >= 4);
});

test('publish: payload is unsigned and delegate-signed; offline is graceful', async () => {
  const { draft } = validatePublishDraft({
    kind: 'model', slug: 'demo', licence: 'mit', files: `m.bin | 1 | ${SHA}`,
  });
  const payload = buildPublishPayload(draft, 1700000000);
  assert.equal(payload.sign_via, 'delegate');
  assert.equal(payload.listing.manifest.files[0].sha256, SHA);
  assert.ok(!('owner_id' in payload.listing) && !('signature' in payload));

  const offline = await attemptPublish(payload, {
    fetchFn: async () => { throw new Error('ECONNREFUSED'); },
    endpoints: ['/api/publish'],
  });
  assert.deepEqual([offline.ok, offline.offline], [false, true]);

  const live = await attemptPublish(payload, {
    fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ repo_id: 'abc/demo' }) }),
    endpoints: ['/api/publish'],
  });
  assert.equal(live.ok, true);
  assert.equal(live.response.repo_id, 'abc/demo');

  const rejected = await attemptPublish(payload, {
    fetchFn: async () => ({ ok: false, status: 422, json: async () => ({ error: 'bad slug' }) }),
    endpoints: ['/api/publish', 'http://127.0.0.1:8787/api/publish'],
  });
  assert.deepEqual([rejected.ok, rejected.offline], [false, false]);
});

test('social: likes toggle without mutating input; counts floor at 0', () => {
  const s0 = emptySocialState();
  const s1 = toggleLike(s0, 'owner/repo');
  assert.deepEqual(likeInfo(s0, 'owner/repo'), { liked: false, count: 0 });
  assert.deepEqual(likeInfo(s1, 'owner/repo'), { liked: true, count: 1 });
  assert.deepEqual(likeInfo(toggleLike(s1, 'owner/repo'), 'owner/repo'), { liked: false, count: 0 });
});

test('social: discussions validate, persist round-trip, merge remote', () => {
  let s = emptySocialState();
  assert.equal(addDiscussion(s, 'o/r', { body: '  ' }).ok, false);
  const added = addDiscussion(s, 'o/r', { author: 'Christian', body: 'Nice harbour!', ts: 1000, id: 'p1' });
  assert.equal(added.ok, true);
  s = added.state;
  assert.equal(discussionsFor(deserializeSocial(serializeSocial(s)), 'o/r')[0].body, 'Nice harbour!');
  assert.deepEqual(deserializeSocial('not json'), emptySocialState());

  const merged = mergeRemoteSocial(toggleLike(s, 'o/r'), 'o/r', {
    like_count: 41,
    discussions: [
      { id: 'p1', author: 'Christian', body: 'Nice harbour!', ts: 1000 },
      { id: 'p2', author: 'Alexia', body: 'Agreed <script>x</script>', ts: 2000 },
    ],
  });
  assert.equal(likeInfo(merged, 'o/r').count, 41);
  assert.equal(likeInfo(merged, 'o/r').liked, true); // local flag survives merge
  const posts = discussionsFor(merged, 'o/r');
  assert.equal(posts.length, 2);
  assert.equal(posts[0].pending, false); // server copy clears pending
});

test('dataset: CSV handles quotes, embedded commas/newlines, ragged rows', () => {
  const p = parseCsv('station,temp,note\n"Halifax, NS",3.5,"line one\nline two"\nSydney,-2\n');
  assert.deepEqual(p.columns, ['station', 'temp', 'note']);
  assert.equal(p.rows[0][0], 'Halifax, NS');
  assert.equal(p.rows[0][2], 'line one\nline two');
  assert.equal(p.rows[1][2], ''); // ragged row padded
  assert.deepEqual(columnTypes(p), ['text', 'number', 'text']);
});

test('dataset: JSONL unions keys, skips bad lines, caps rows', () => {
  const text = ['{"a":1,"b":"x"}', 'not json', '{"b":"y","c":true}', ...Array(30).fill('{"a":2}')].join('\n');
  const p = parseJsonl(text);
  assert.deepEqual(p.columns, ['a', 'b', 'c']);
  assert.equal(p.errors, 1);
  assert.equal(p.rows.length, 20);
  assert.equal(p.truncated, true);
  assert.equal(parseDatasetPreview('a\tb\n1\t2', 'x.tsv').format, 'tsv');
  assert.ok(isPreviewableFile('data/train.jsonl') && !isPreviewableFile('model.gguf'));
});

test('dataset: preview table escapes hostile cells', () => {
  const html = renderPreviewTable(parseDatasetPreview(
    'name,payload\n"<img src=x onerror=alert(1)>","<script>alert(2)</script>"', 'x.csv'));
  assert.ok(!html.includes('<img') && !html.includes('<script>'));
  assert.ok(html.includes('&lt;img') && html.includes('<table>'));
});

test('space demo: tiny Naive Bayes predicts and probabilities sum to 1', () => {
  assert.ok(MODEL_INFO.vocabulary > 50 && MODEL_INFO.trainingSentences === 24);
  const pos = predictSentiment('I love this excellent helpful model');
  assert.equal(pos.label, 'positive');
  assert.ok(pos.probabilities.positive > 0.8);
  assert.ok(Math.abs(pos.probabilities.positive + pos.probabilities.negative - 1) < 1e-9);
  assert.equal(predictSentiment('terrible broken slow awful').label, 'negative');
  const empty = predictSentiment('zzzqqq unknownwords');
  assert.equal(empty.label, null);
  assert.deepEqual(tokenize('Hello, Harbour!'), ['hello', 'harbour']);
});
