const test = require('node:test');
const assert = require('node:assert/strict');
const dnssec = require('../src/functions/dnssec');
const { generateKey, signRRset } = require('./helpers/signedZones');

const A_RRSET = { name: 'example.com', type: 'A', records: ['192.0.2.1', '192.0.2.2'] };

test('trust anchors include both root KSKs (2017 and 2024)', () => {
  const tags = dnssec.ROOT_ANCHORS.map((a) => a.keyTag).sort();
  assert.deepEqual(tags, [20326, 38696]);
  for (const a of dnssec.ROOT_ANCHORS) {
    assert.equal(a.algorithm, 8);
    assert.equal(a.digestType, 2);
    assert.equal(a.digest.length, 32);
  }
});

test('encodeCanonicalName lowercases and terminates with the root label', () => {
  assert.deepEqual(dnssec.encodeCanonicalName('Ex.COM.'), Buffer.from([2, 0x65, 0x78, 3, 0x63, 0x6f, 0x6d, 0]));
  assert.deepEqual(dnssec.encodeCanonicalName(''), Buffer.from([0]));
});

test('parentOf walks one label up, ending at the root', () => {
  assert.equal(dnssec.parentOf('www.example.com'), 'example.com');
  assert.equal(dnssec.parentOf('com'), '');
});

for (const alg of [8, 13, 15]) {
  test(`verifyRRset accepts a valid algorithm ${alg} signature`, () => {
    const key = generateKey(alg);
    const sig = signRRset(A_RRSET, key, 'example.com');
    assert.equal(dnssec.verifyRRset(A_RRSET, [sig], [key.dnskey]), true);
  });
}

test('verifyRRset is independent of record order (canonical sort)', () => {
  const key = generateKey(13);
  const sig = signRRset(A_RRSET, key, 'example.com');
  const reordered = { ...A_RRSET, records: [...A_RRSET.records].reverse() };
  assert.equal(dnssec.verifyRRset(reordered, [sig], [key.dnskey]), true);
});

test('verifyRRset rejects tampered data, wrong keys and stale signatures', () => {
  const key = generateKey(13);
  const other = generateKey(13);
  const sig = signRRset(A_RRSET, key, 'example.com');
  const tampered = { ...A_RRSET, records: ['192.0.2.1', '192.0.2.99'] };
  assert.equal(dnssec.verifyRRset(tampered, [sig], [key.dnskey]), false);
  assert.equal(dnssec.verifyRRset(A_RRSET, [sig], [other.dnskey]), false);

  const t = Math.floor(Date.now() / 1000);
  const expired = signRRset(A_RRSET, key, 'example.com', { inception: t - 7200, expiration: t - 3600 });
  assert.equal(dnssec.verifyRRset(A_RRSET, [expired], [key.dnskey]), false);
  const future = signRRset(A_RRSET, key, 'example.com', { inception: t + 3600, expiration: t + 7200 });
  assert.equal(dnssec.verifyRRset(A_RRSET, [future], [key.dnskey]), false);
});

test('computeDS / dsMatchesKey agree, and accept hex-string digests', () => {
  const key = generateKey(13);
  const ds = dnssec.computeDS('example.com', key.dnskey, 2);
  assert.equal(ds.keyTag, dnssec.keyTag(key.dnskey));
  assert.equal(dnssec.dsMatchesKey('example.com', key.dnskey, ds), true);
  assert.equal(dnssec.dsMatchesKey('example.com', key.dnskey, { ...ds, digest: ds.digest.toString('hex') }), true);
  assert.equal(dnssec.dsMatchesKey('example.org', key.dnskey, ds), false);
  assert.equal(dnssec.computeDS('example.com', key.dnskey, 99), null);
});

test('checkRootKeys trusts a DNSKEY set signed by an anchored KSK', () => {
  const ksk = generateKey(8);
  const keys = [ksk.dnskey];
  const sig = signRRset({ name: '', type: 'DNSKEY', records: keys }, ksk, '');
  const anchor = dnssec.computeDS('', ksk.dnskey, 2);
  assert.equal(dnssec.checkRootKeys(keys, [sig], [anchor]).secure, true);
  // Not anchored -> insecure.
  assert.equal(dnssec.checkRootKeys(keys, [sig]).secure, false);
});

test('checkRootKeys handles a rollover: old anchored KSK published, new anchored KSK signs', () => {
  // Regression test for the root KSK rollover: the DNSKEY set contains both
  // KSKs but only the new one signs it. Both are anchors, so it must validate.
  const oldKsk = generateKey(8);
  const newKsk = generateKey(8);
  const keys = [oldKsk.dnskey, newKsk.dnskey];
  const sig = signRRset({ name: '', type: 'DNSKEY', records: keys }, newKsk, '');
  const anchors = [dnssec.computeDS('', newKsk.dnskey, 2), dnssec.computeDS('', oldKsk.dnskey, 2)];
  assert.equal(dnssec.checkRootKeys(keys, [sig], anchors).secure, true);
  // If only the old key were anchored, the set must not validate.
  assert.equal(dnssec.checkRootKeys(keys, [sig], [anchors[1]]).secure, false);
});

test('checkDelegation validates DS (by parent) and DNSKEY (by DS-matched KSK)', () => {
  const parent = generateKey(13);
  const child = generateKey(15);
  const ds = dnssec.computeDS('example.com', child.dnskey, 2);
  const dsSig = signRRset({ name: 'example.com', type: 'DS', records: [ds] }, parent, 'com');
  const dnskeySig = signRRset({ name: 'example.com', type: 'DNSKEY', records: [child.dnskey] }, child, 'example.com');

  const ok = dnssec.checkDelegation('example.com', [child.dnskey], [dnskeySig], [ds], [dsSig], [parent.dnskey]);
  assert.equal(ok.secure, true);
  assert.deepEqual(ok.keys, [child.dnskey]);

  // No DS -> insecure delegation.
  assert.equal(dnssec.checkDelegation('example.com', [child.dnskey], [dnskeySig], [], [], [parent.dnskey]).secure, false);
  // DS not signed by the trusted parent.
  const stranger = generateKey(13);
  assert.equal(dnssec.checkDelegation('example.com', [child.dnskey], [dnskeySig], [ds], [dsSig], [stranger.dnskey]).secure, false);
  // DNSKEY set doesn't match the DS.
  const imposter = generateKey(15);
  const impSig = signRRset({ name: 'example.com', type: 'DNSKEY', records: [imposter.dnskey] }, imposter, 'example.com');
  assert.equal(dnssec.checkDelegation('example.com', [imposter.dnskey], [impSig], [ds], [dsSig], [parent.dnskey]).secure, false);
});
