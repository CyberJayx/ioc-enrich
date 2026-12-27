import test from 'node:test';
import assert from 'node:assert/strict';
import { tool, defang, refang } from '../src/ioc-enrich.js';

const bundleOf = (r) => JSON.parse(r.output.split('STIX 2.1 bundle:\n')[1]);

test('sample classifies 7 indicators and exports STIX 2.1 bundle', () => {
  const r = tool.run(tool.sample);
  const b = bundleOf(r);
  assert.equal(b.type, 'bundle');
  assert.equal(b.objects.length, 7);
  assert.ok(b.objects.every((o) => o.spec_version === '2.1' && o.pattern_type === 'stix'));
  assert.equal(r.score, 55);
});
test('defang/refang round-trip', () => {
  assert.equal(defang('http://example.com/a@b'), 'hxxp://example[.]com/a[@]b');
  assert.equal(refang('hxxps://example[.]com'), 'https://example.com');
  assert.equal(refang(defang('https://example.com')), 'https://example.com');
});
test('refangs defanged input and dedupes', () => {
  const r = tool.run('evil[.]example[.]com evil.example.com EVIL.EXAMPLE.COM');
  assert.equal(bundleOf(r).objects.length, 1);
});
test('private IPs score lower than public ones', () => {
  const priv = tool.run('10.0.0.15'); const pub = tool.run('8.8.8.8');
  assert.ok(priv.score < pub.score);
});
test('junk tokens are excluded from the bundle and reported', () => {
  const r = tool.run('not-an-ioc!! 203.0.113.44');
  assert.equal(bundleOf(r).objects.length, 1);
  assert.ok(r.findings.some((f) => /unclassifiable/i.test(f.title)));
});
test('hash types classified by length; MD5 caveat present', () => {
  const r = tool.run('d41d8cd98f00b204e9800998ecf8427e');
  assert.match(r.output, /file-md5/);
  assert.ok(r.findings.some((f) => /collision-prone/.test(f.detail)));
});
test('STIX IDs are deterministic across runs', () => {
  const a = bundleOf(tool.run('8.8.8.8')).objects[0].id;
  const b = bundleOf(tool.run('8.8.8.8')).objects[0].id;
  assert.equal(a, b);
});
test('single quotes in URL values are escaped in STIX patterns', () => {
  const r = tool.run("http://example.com/it's");
  const p = bundleOf(r).objects[0].pattern;
  assert.ok(p.includes("\\'"), p);
});
test('empty input returns null score', () => {
  assert.equal(tool.run('').score, null);
  assert.equal(tool.run('   ').score, null);
});

test('STIX objects carry valid_until expiry by type and capped confidence', () => {
  const b = bundleOf(tool.run('203.0.113.44 secure-login-verify.top'));
  for (const o of b.objects) {
    assert.ok(o.valid_until > o.valid_from, o.type ?? o.name);
    assert.ok(o.confidence >= 20 && o.confidence <= 60);
  }
  const ip = b.objects.find((o) => o.pattern.includes('ipv4'));
  const days = (Date.parse(ip.valid_until) - Date.parse(ip.valid_from)) / 86400000;
  assert.equal(days, 7);
});
test('documentation-range IPs are sample data, not blockable risk', () => {
  const r = tool.run('198.51.100.23');
  assert.equal(r.score, 0);
  assert.ok(r.findings.some((f) => /documentation range/.test(f.detail)));
});
test('defang neutralises ports and refang restores them', () => {
  assert.equal(defang('http://example.com:8080/x'), 'hxxp://example[.]com[:]8080/x');
  assert.equal(refang('hxxp://example[.]com[:]8080/x'), 'http://example.com:8080/x');
});
