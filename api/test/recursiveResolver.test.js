const test = require('node:test');
const assert = require('node:assert/strict');
const dnssec = require('../src/functions/dnssec');
const resolver = require('../src/functions/recursiveResolver');
const { buildFakeTree, COM_SERVER, EXAMPLE_SERVER } = require('./helpers/signedZones');

const { _internal } = resolver;

// Point the resolver at a fake tree, and trust its root key for the test.
function useTree(opts) {
  const tree = buildFakeTree(opts);
  _internal.clearCaches();
  _internal.setQueryFn(tree.transport);
  dnssec.ROOT_ANCHORS.push(tree.rootAnchor);
  return tree;
}

test.afterEach(() => {
  _internal.setQueryFn(null);
  _internal.clearCaches();
  // Drop any test anchors, keeping the two real IANA root KSKs.
  dnssec.ROOT_ANCHORS.splice(2);
});

test('resolves an A record from the root and validates the DNSSEC chain', async () => {
  useTree();
  const res = await resolver.resolve('example.com', 'A');
  assert.equal(res.Status, 0);
  assert.equal(res.AD, true);
  assert.deepEqual(res.Question, [{ name: 'example.com', type: 1 }]);
  assert.deepEqual(res.Answer, [{ name: 'example.com', type: 1, TTL: 300, data: '93.184.215.14' }]);
});

test('reports AD=false when the zone is unsigned', async () => {
  useTree({ signExample: false });
  const res = await resolver.resolve('example.com', 'A');
  assert.equal(res.Answer.length, 1);
  assert.equal(res.AD, false);
});

test('reports AD=false when the root key is not a trust anchor', async () => {
  useTree();
  dnssec.ROOT_ANCHORS.splice(2); // forget the fake root's anchor
  const res = await resolver.resolve('example.com', 'A');
  assert.equal(res.Answer.length, 1);
  assert.equal(res.AD, false);
});

test('follows CNAMEs and includes the chain in the answer', async () => {
  useTree();
  const res = await resolver.resolve('www.example.com', 'A');
  assert.deepEqual(res.Answer.map((a) => [a.name, a.type, a.data]), [
    ['www.example.com', 5, 'example.com.'],
    ['example.com', 1, '93.184.215.14'],
  ]);
});

test('reports NXDOMAIN as Status 3', async () => {
  useTree();
  const res = await resolver.resolve('nope.example.com', 'A', false);
  assert.equal(res.Status, 3);
  assert.deepEqual(res.Answer, []);
});

test('NODATA (name exists, no records of that type) is Status 0', async () => {
  useTree();
  const res = await resolver.resolve('example.com', 'MX', false);
  assert.equal(res.Status, 0);
  assert.deepEqual(res.Answer, []);
});

test('caches delegations so later lookups skip the root', async () => {
  const tree = useTree();
  await resolver.resolve('example.com', 'A', false);
  assert.deepEqual(_internal.startingPoint('foo.example.com'), [EXAMPLE_SERVER]);
  assert.deepEqual(_internal.startingPoint('other.com'), [COM_SERVER]);
  assert.deepEqual(_internal.startingPoint('example.org'), _internal.ROOT_SERVERS);

  tree.queries.length = 0;
  await resolver.resolve('example.com', 'NS', false);
  assert.deepEqual(tree.queries.map((q) => q.server), [EXAMPLE_SERVER]);
});

test('concurrent identical lookups share a single resolution', async () => {
  const tree = useTree();
  const results = await Promise.all([
    resolver.resolve('example.com', 'A', false),
    resolver.resolve('example.com', 'A', false),
    resolver.resolve('EXAMPLE.com.', 'A', false),
  ]);
  for (const r of results) assert.equal(r.Answer.length, 1);
  const aQueries = tree.queries.filter((q) => q.name === 'example.com' && q.type === 'A');
  // One walk: root -> com -> example.com.
  assert.equal(aQueries.length, 3);
});

test('rejects unsupported record types', async () => {
  await assert.rejects(resolver.resolve('example.com', 'HINFO'), /unsupported record type/);
});

test('the delegation cache is size-bounded', () => {
  const cache = _internal.caches.delegationCache;
  for (let i = 0; i < cache.maxEntries + 50; i++) cache.set(`z${i}.com`, ['10.9.9.9'], 60_000);
  assert.equal(cache.size, cache.maxEntries);
});

test('formatRecordData renders CAA records in presentation form', () => {
  assert.equal(
    _internal.formatRecordData({ type: 'CAA', data: { flags: 0, tag: 'issue', value: Buffer.from('letsencrypt.org') } }),
    '0 issue "letsencrypt.org"'
  );
  assert.equal(_internal.TYPE_TO_INT.CAA, 257);
});
