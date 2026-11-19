const test = require('node:test');
const assert = require('node:assert/strict');
const mc = require('../src/lib/mailChecks');

test('parseTags reads k=v pairs, keeping the first of duplicates', () => {
  const tags = mc.parseTags('v=DMARC1; p=reject ; rua=mailto:a@example.com; p=none');
  assert.equal(tags.get('p'), 'reject');
  assert.equal(tags.get('rua'), 'mailto:a@example.com');
});

test('MX: present, missing and null MX', () => {
  assert.equal(mc.evaluateMx(['10 mx1.example.com.', '20 mx2.example.com.']).status, 'pass');
  assert.match(mc.evaluateMx(['10 mx1.example.com.']).summary, /1 mail server published/);
  assert.equal(mc.evaluateMx([]).status, 'info');
  assert.match(mc.evaluateMx(['0 .']).summary, /Null MX/);
});

test('SPF verdicts', () => {
  const spf = (...txt) => mc.evaluateSpf(txt);
  assert.equal(spf('v=spf1 include:_spf.example.net -all').status, 'pass');
  assert.match(spf('v=spf1 mx ~all').summary, /Soft fail/);
  assert.equal(spf('v=spf1 ?all').status, 'warn');
  assert.equal(spf('v=spf1 +all').status, 'fail');
  assert.equal(spf('v=spf1 all').status, 'fail');
  assert.equal(spf('v=spf1 ip4:192.0.2.0/24').status, 'warn');
  assert.equal(spf('v=spf1 redirect=_spf.example.net').status, 'pass');
  assert.equal(spf('v=spf1 -all', 'v=spf1 ~all').status, 'fail');
  assert.equal(spf('google-site-verification=abc').status, 'fail');
  assert.equal(mc.evaluateSpf([], { mailDomain: false }).status, 'warn');
});

test('SPF counts DNS-querying terms against the limit of 10', () => {
  const includes = Array.from({ length: 11 }, (_, i) => `include:s${i}.example.net`).join(' ');
  const over = mc.evaluateSpf([`v=spf1 ${includes} -all`]);
  assert.equal(over.status, 'fail');
  assert.match(over.summary, /11 DNS-querying terms/);
  const ok = mc.evaluateSpf(['v=spf1 a mx include:x.example ip4:192.0.2.1 -all']);
  assert.ok(ok.notes.some((n) => n.startsWith('3 of 10')));
  assert.ok(mc.evaluateSpf(['v=spf1 ptr -all']).notes.some((n) => /ptr/.test(n)));
});

test('DMARC verdicts', () => {
  const d = (...txt) => mc.evaluateDmarc(txt);
  assert.equal(d('v=DMARC1; p=reject; rua=mailto:r@example.com').status, 'pass');
  assert.equal(d('v=DMARC1; p=quarantine').status, 'pass');
  assert.ok(d('v=DMARC1; p=quarantine').notes.some((n) => /No rua=/.test(n)));
  assert.equal(d('v=DMARC1; p=none').status, 'warn');
  assert.equal(d('v=DMARC1; p=reject; pct=50').status, 'warn');
  assert.equal(d('v=DMARC1; rua=mailto:r@example.com').status, 'fail');
  assert.equal(d().status, 'fail');
  assert.equal(d('v=DMARC1; p=reject', 'v=DMARC1; p=none').status, 'fail');
});

test('MTA-STS and TLS-RPT', () => {
  assert.equal(mc.evaluateMtaSts(['v=STSv1; id=20240101']).status, 'pass');
  assert.equal(mc.evaluateMtaSts(['v=STSv1;']).status, 'fail');
  assert.equal(mc.evaluateMtaSts([]).status, 'info');
  assert.equal(mc.evaluateTlsRpt(['v=TLSRPTv1; rua=mailto:tls@example.com']).status, 'pass');
  assert.equal(mc.evaluateTlsRpt(['v=TLSRPTv1;']).status, 'fail');
  assert.equal(mc.evaluateTlsRpt([]).status, 'info');
});

test('CAA lists allowed issuers', () => {
  const caa = mc.evaluateCaa(['0 issue "letsencrypt.org"', '0 issue "pki.goog; cansignhttpexchanges=yes"', '0 iodef "mailto:sec@example.com"']);
  assert.equal(caa.status, 'pass');
  assert.equal(caa.summary, 'Only letsencrypt.org, pki.goog may issue certificates.');
  assert.ok(caa.notes.some((n) => /mailto:sec@example.com/.test(n)));
  assert.equal(mc.evaluateCaa(['0 issue ";"']).summary, 'No CA may issue certificates.');
  assert.equal(mc.evaluateCaa(['0 iodef "mailto:x@example.com"']).status, 'warn');
  assert.equal(mc.evaluateCaa([]).status, 'info');
});
