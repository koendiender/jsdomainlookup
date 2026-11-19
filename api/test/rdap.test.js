const test = require('node:test');
const assert = require('node:assert/strict');
const rdap = require('../src/lib/rdap');

const BOOTSTRAP = {
  services: [
    [['com', 'net'], ['http://rdap.example-registry.test/', 'https://rdap.example-registry.test/']],
    [['nl'], ['https://rdap.sidn.test']],
    [['co.uk'], ['https://rdap.uk.test/']],
    [['uk'], ['https://rdap.nominet.test/']],
  ],
};

const DOMAIN = {
  objectClassName: 'domain',
  ldhName: 'EXAMPLE.COM',
  status: ['client transfer prohibited'],
  events: [
    { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
    { eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' },
    { eventAction: 'last changed', eventDate: '2026-08-14T07:01:39Z' },
  ],
  entities: [{
    roles: ['registrar'],
    handle: '376',
    publicIds: [{ type: 'IANA Registrar ID', identifier: '376' }],
    vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'RESERVED-Internet Assigned Numbers Authority']]],
  }],
  nameservers: [{ ldhName: 'A.IANA-SERVERS.NET' }, { ldhName: 'B.IANA-SERVERS.NET' }],
  secureDNS: { delegationSigned: true },
};

test('parseBootstrap prefers https and normalises the trailing slash', () => {
  const map = rdap.parseBootstrap(BOOTSTRAP);
  assert.equal(map.get('com'), 'https://rdap.example-registry.test/');
  assert.equal(map.get('nl'), 'https://rdap.sidn.test/');
});

test('findServer uses the longest matching suffix', () => {
  const map = rdap.parseBootstrap(BOOTSTRAP);
  assert.equal(rdap.findServer(map, 'example.co.uk'), 'https://rdap.uk.test/');
  assert.equal(rdap.findServer(map, 'example.uk'), 'https://rdap.nominet.test/');
  assert.equal(rdap.findServer(map, 'example.invalid'), null);
});

test('summarize extracts registrar, dates, status, nameservers and DNSSEC', () => {
  const now = Date.parse('2026-11-19T00:00:00Z');
  assert.deepEqual(rdap.summarize(DOMAIN, now), {
    domain: 'example.com',
    registrar: { name: 'RESERVED-Internet Assigned Numbers Authority', ianaId: '376' },
    status: ['client transfer prohibited'],
    created: '1995-08-14T04:00:00Z',
    updated: '2026-08-14T07:01:39Z',
    expires: '2027-08-13T04:00:00Z',
    expiresInDays: 267,
    nameservers: ['a.iana-servers.net', 'b.iana-servers.net'],
    dnssec: true,
  });
  const sparse = rdap.summarize({ ldhName: 'x.nl' });
  assert.equal(sparse.registrar, null);
  assert.equal(sparse.expiresInDays, null);
  assert.equal(sparse.dnssec, null);
  assert.deepEqual(sparse.nameservers, []);
});

function stubFetch(t, routes) {
  const original = global.fetch;
  const calls = [];
  global.fetch = async (url) => {
    calls.push(String(url));
    const route = routes[String(url)];
    if (!route) return new Response('not found', { status: 404 });
    return new Response(JSON.stringify(route), { status: 200 });
  };
  t.after(() => { global.fetch = original; rdap._resetBootstrap(); });
  rdap._resetBootstrap();
  return calls;
}

test('lookup queries the bootstrap once, then the registry', async (t) => {
  const calls = stubFetch(t, {
    'https://data.iana.org/rdap/dns.json': BOOTSTRAP,
    'https://rdap.example-registry.test/domain/example.com': DOMAIN,
  });
  const res = await rdap.lookup('example.com');
  assert.equal(res.source, 'https://rdap.example-registry.test/domain/example.com');
  assert.equal(res.registrar.ianaId, '376');
  await assert.rejects(rdap.lookup('missing.com'), (e) => e.code === 'not_found');
  await assert.rejects(rdap.lookup('example.invalid'), (e) => e.code === 'unsupported_tld');
  assert.equal(calls.filter((u) => u.includes('iana.org')).length, 1);
});

test('lookup reports an unavailable bootstrap as an upstream error', async (t) => {
  stubFetch(t, {});
  await assert.rejects(rdap.lookup('example.com'), (e) => e.code === 'upstream');
});
