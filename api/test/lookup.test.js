const test = require('node:test');
const assert = require('node:assert/strict');
const functions = require('@azure/functions');
const rdap = require('../src/lib/rdap');

// Capture the handlers lookup.js registers instead of starting a Functions host.
const handlers = {};
const originalHttp = functions.app.http;
functions.app.http = (name, opts) => { handlers[name] = opts.handler; };
delete process.env.ENABLE_DNSSEC_DEBUG;
require('../src/functions/lookup');
functions.app.http = originalHttp;

const context = { log() {} };
let ipCounter = 0;

// Each call uses a fresh client IP unless one is given, so the rate limiter
// doesn't leak between tests.
function call(name, query, ip = `198.51.100.${++ipCounter}`) {
  const request = {
    url: `http://localhost/api/${name}?${new URLSearchParams(query)}`,
    headers: new Headers({ 'x-forwarded-for': ip }),
  };
  return handlers[name](request, context);
}

const TYPE = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

// A tiny zone served through a stubbed Cloudflare DoH `fetch`.
// `zone` maps "name TYPE" to a list of answer data, or to { Status } for an
// error. Names missing from the zone get NODATA, or NXDOMAIN if listed in
// `nxdomain`. The queried names are recorded in the returned array.
function stubDoh(t, zone, { nxdomain = [], cnames = {} } = {}) {
  const original = global.fetch;
  const queried = [];
  global.fetch = async (url) => {
    const u = new URL(url);
    let name = u.searchParams.get('name');
    const type = u.searchParams.get('type');
    queried.push(`${name} ${type}`);
    const answers = [];
    if (cnames[name]) {
      answers.push({ name, type: TYPE.CNAME, TTL: 60, data: `${cnames[name]}.` });
      name = cnames[name];
    }
    const entry = zone[`${name} ${type}`];
    let Status = nxdomain.includes(name) ? 3 : 0;
    if (entry && entry.Status !== undefined) Status = entry.Status;
    else if (entry) answers.push(...entry.map((data) => ({ name, type: TYPE[type], TTL: 300, data })));
    const body = { Status, AD: zone.AD === true, Question: [{ name, type: TYPE[type] }], Answer: answers };
    return new Response(JSON.stringify(body), { status: 200 });
  };
  t.after(() => { global.fetch = original; });
  return queried;
}

const ZONE = {
  AD: true,
  'example.com A': ['192.0.2.1'],
  'example.com AAAA': ['2001:db8::1'],
  'example.com MX': ['10 mail.example.com.'],
  'example.com TXT': ['"v=spf1 mx " "-all"'],
  'example.com NS': ['ns1.example.net.'],
  'mail.example.com A': ['192.0.2.25'],
  '1.2.0.192.in-addr.arpa PTR': ['host.example.net.'],
  '1.2.0.192.origin.asn.cymru.com TXT': ['"64500 | 192.0.2.0/24 | NL | ripencc | 2001-01-01"'],
  'AS64500.asn.cymru.com TXT': ['"64500 | NL | ripencc | 2001-01-01 | EXAMPLE-AS, NL"'],
};

test('rejects missing and invalid domains', async () => {
  assert.equal((await call('dns', {})).status, 400);
  assert.equal((await call('dns', { domain: 'not a domain' })).status, 400);
  assert.equal((await call('checks', { domain: '192.0.2.1' })).status, 400);
  assert.equal((await call('rdap', { domain: 'localhost' })).status, 400);
  assert.equal((await call('whois', { domain: 'localhost' })).status, 400);
});

test('the DNSSEC debug endpoint is disabled by default', async () => {
  const res = await call('dns', { domain: 'example.com', debug: 'dnssec' });
  assert.equal(res.status, 404);
});

test('dns returns structured, enriched records with a short cache lifetime', async (t) => {
  stubDoh(t, ZONE, { cnames: { 'www.example.com': 'example.com' } });
  const res = await call('dns', { domain: 'Example.com' });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'public, max-age=60');
  const body = await res.json();
  assert.equal(body.query, 'example.com');
  assert.equal(body.domain, 'example.com');
  assert.equal(body.resolver, 'cloudflare');
  assert.equal(body.dnssec, true);
  assert.deepEqual(body.hosts.map((h) => h.role), ['domain', 'www', 'mail']);

  const [domainHost, wwwHost] = body.hosts;
  assert.deepEqual(domainHost.records[0], {
    type: 'A', name: 'example.com', ttl: 300, value: '192.0.2.1', ptr: 'host.example.net',
    asn: { number: 64500, name: 'EXAMPLE-AS, NL', prefix: '192.0.2.0/24', country: 'NL' },
  });
  assert.equal(domainHost.records[1].type, 'AAAA');
  assert.equal(domainHost.records[1].asn, null);
  // The CNAME returned by both the A and AAAA queries is listed once, first.
  assert.deepEqual(wwwHost.records.map((r) => r.type), ['CNAME', 'A', 'AAAA']);

  assert.deepEqual(body.mx, [{ type: 'MX', name: 'example.com', ttl: 300, value: '10 mail.example.com.' }]);
  assert.equal(body.txt[0].value, 'v=spf1 mx -all');
  assert.equal(body.ns[0].value, 'ns1.example.net.');
});

test('dns looks up the exact hostname typed, alongside the domain', async (t) => {
  const queried = stubDoh(t, ZONE, { nxdomain: ['shop.example.com'] });
  const body = await (await call('dns', { domain: 'shop.example.com' })).json();
  assert.equal(body.query, 'shop.example.com');
  assert.equal(body.domain, 'example.com');
  assert.deepEqual(body.hosts.map((h) => [h.role, h.name, h.status]), [
    ['query', 'shop.example.com', 'NXDOMAIN'],
    ['domain', 'example.com', 'NOERROR'],
    ['www', 'www.example.com', 'NOERROR'],
    ['mail', 'mail.example.com', 'NOERROR'],
  ]);
  assert.ok(queried.includes('example.com MX'), 'MX is looked up on the registrable domain');
  assert.ok(!queried.includes('shop.example.com MX'));
});

test('dns does not duplicate www when www is what was typed', async (t) => {
  stubDoh(t, ZONE);
  const body = await (await call('dns', { domain: 'www.example.com' })).json();
  assert.equal(body.query, 'www.example.com');
  assert.deepEqual(body.hosts.map((h) => h.role), ['domain', 'www', 'mail']);
});

test('NXDOMAIN for the domain is reported as 404 with an explanation', async (t) => {
  stubDoh(t, {}, { nxdomain: ['does-not-exist.com'] });
  const res = await call('dns', { domain: 'does-not-exist.com' });
  assert.equal(res.status, 404);
  const body = await res.json();
  assert.equal(body.error, 'nxdomain');
  assert.match(body.message, /does not exist/);
});

test('SERVFAIL is reported as 502 and not cached', async (t) => {
  stubDoh(t, { 'broken.com A': { Status: 2 } });
  const res = await call('dns', { domain: 'broken.com' });
  assert.equal(res.status, 502);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal((await res.json()).error, 'servfail');
});

test('a missing AD flag is treated as not validated', async (t) => {
  stubDoh(t, {});
  const body = await (await call('dns', { domain: 'example.com' })).json();
  assert.equal(body.dnssec, false);
});

test('checks evaluates SPF, DMARC and friends for the registrable domain', async (t) => {
  stubDoh(t, {
    ...ZONE,
    '_dmarc.example.com TXT': ['"v=DMARC1; p=reject; rua=mailto:d@example.com"'],
    'example.com CAA': ['0 issue "letsencrypt.org"'],
  });
  const res = await call('checks', { domain: 'shop.example.com' });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.domain, 'example.com');
  const byId = Object.fromEntries(body.checks.map((c) => [c.id, c]));
  assert.deepEqual(Object.keys(byId), ['mx', 'spf', 'dmarc', 'mta-sts', 'tls-rpt', 'caa']);
  assert.equal(byId.mx.status, 'pass');
  assert.equal(byId.spf.status, 'pass');
  assert.deepEqual(byId.spf.records, ['v=spf1 mx -all']);
  assert.equal(byId.dmarc.status, 'pass');
  assert.equal(byId['mta-sts'].status, 'info');
  assert.equal(byId.caa.summary, 'Only letsencrypt.org may issue certificates.');
});

test('checks fails loudly instead of reporting missing records when DNS fails', async (t) => {
  stubDoh(t, { '_dmarc.example.com TXT': { Status: 2 } });
  const res = await call('checks', { domain: 'example.com' });
  assert.equal(res.status, 500);
});

test('rdap maps lookup outcomes to HTTP statuses', async (t) => {
  const original = rdap.lookup;
  t.after(() => { rdap.lookup = original; });
  const outcomes = {
    'example.com': async () => ({ domain: 'example.com', registrar: null }),
    'free.com': async () => { throw new rdap.RdapError('not_found', 'x'); },
    'example.invalid-tld.com': null,
  };
  rdap.lookup = (domain) => (outcomes[domain] || (async () => { throw new rdap.RdapError('upstream', 'x'); }))();

  const ok = await call('rdap', { domain: 'www.example.com' });
  assert.equal(ok.status, 200);
  assert.equal((await ok.json()).domain, 'example.com');
  assert.equal((await call('rdap', { domain: 'free.com' })).status, 404);
  assert.equal((await call('rdap', { domain: 'down.com' })).status, 502);
});

test('clients are rate limited per IP', async (t) => {
  stubDoh(t, {});
  const ip = '203.0.113.200';
  for (let i = 0; i < 60; i++) {
    assert.equal((await call('checks', { domain: 'example.com' }, ip)).status, 200, `request ${i + 1}`);
  }
  const limited = await call('dns', { domain: 'example.com' }, ip);
  assert.equal(limited.status, 429, 'dns and checks share one budget');
  assert.ok(Number(limited.headers.get('retry-after')) > 0);
  // Other clients are unaffected.
  assert.equal((await call('dns', { domain: 'example.com' })).status, 200);
});
