const test = require('node:test');
const assert = require('node:assert/strict');
const functions = require('@azure/functions');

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

// Stub Cloudflare DoH: `answerFor(name, type)` returns a DoH JSON body.
function stubDoh(answerFor) {
  const original = global.fetch;
  global.fetch = async (url) => {
    const u = new URL(url);
    const body = answerFor(u.searchParams.get('name'), u.searchParams.get('type'));
    return new Response(JSON.stringify(body), { status: 200 });
  };
  return () => { global.fetch = original; };
}

const TYPE = { A: 1, AAAA: 28, MX: 15, TXT: 16, NS: 2, PTR: 12 };
function doh(name, type, answers = [], extra = {}) {
  return { Status: 0, AD: false, Question: [{ name, type: TYPE[type] }], Answer: answers, ...extra };
}

test('rejects missing and invalid domains', async () => {
  assert.equal((await call('dns', {})).status, 400);
  assert.equal((await call('dns', { domain: 'not a domain' })).status, 400);
  assert.equal((await call('whois', { domain: 'localhost' })).status, 400);
});

test('the DNSSEC debug endpoint is disabled by default', async () => {
  const res = await call('dns', { domain: 'example.com', debug: 'dnssec' });
  assert.equal(res.status, 404);
});

test('a successful lookup returns rows with a short public cache lifetime', async (t) => {
  t.after(stubDoh((name, type) => {
    if (name === 'example.com' && type === 'A') {
      return doh(name, type, [{ name, type: 1, TTL: 300, data: '192.0.2.1' }], { AD: true });
    }
    return doh(name, type);
  }));
  const res = await call('dns', { domain: 'example.com' });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'public, max-age=60');
  const rows = await res.json();
  assert.deepEqual(rows[0], { type: 'DNSSEC', name: '', ttl: '', data: 'true' });
  assert.ok(rows.some((r) => r.type === 'A' && r.data.startsWith('192.0.2.1')));
});

test('NXDOMAIN is reported as 404 with an explanation', async (t) => {
  t.after(stubDoh((name, type) => doh(name, type, [], { Status: 3 })));
  const res = await call('dns', { domain: 'does-not-exist.com' });
  assert.equal(res.status, 404);
  const body = await res.json();
  assert.equal(body.error, 'nxdomain');
  assert.match(body.message, /does not exist/);
});

test('SERVFAIL is reported as 502 and not cached', async (t) => {
  t.after(stubDoh((name, type) => doh(name, type, [], { Status: 2 })));
  const res = await call('dns', { domain: 'broken.com' });
  assert.equal(res.status, 502);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal((await res.json()).error, 'servfail');
});

test('a missing AD flag is treated as not validated', async (t) => {
  t.after(stubDoh((name, type) => {
    const body = doh(name, type);
    delete body.AD;
    return body;
  }));
  const rows = await (await call('dns', { domain: 'example.com' })).json();
  assert.equal(rows[0].data, 'false');
});

test('clients are rate limited per IP', async (t) => {
  t.after(stubDoh((name, type) => doh(name, type)));
  const ip = '203.0.113.200';
  for (let i = 0; i < 30; i++) {
    assert.equal((await call('dns', { domain: 'example.com' }, ip)).status, 200, `request ${i + 1}`);
  }
  const limited = await call('dns', { domain: 'example.com' }, ip);
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get('retry-after')) > 0);
  // Other clients are unaffected.
  assert.equal((await call('dns', { domain: 'example.com' })).status, 200);
});
