const test = require('node:test');
const assert = require('node:assert/strict');
const { TtlCache } = require('../src/lib/ttlCache');
const { RateLimiter, clientKey } = require('../src/lib/rateLimit');
const fmt = require('../src/lib/dnsFormat');

function fakeClock(start = 1_000_000) {
  const clock = () => clock.t;
  clock.t = start;
  return clock;
}

// --- TtlCache ---------------------------------------------------------------

test('TtlCache expires entries after their TTL', () => {
  const clock = fakeClock();
  const c = new TtlCache(10, clock);
  c.set('a', 1, 1000);
  assert.equal(c.get('a'), 1);
  clock.t += 1000;
  assert.equal(c.get('a'), undefined);
  assert.equal(c.size, 0);
});

test('TtlCache evicts the least recently used entry when full', () => {
  const c = new TtlCache(2, fakeClock());
  c.set('a', 1, 1000);
  c.set('b', 2, 1000);
  c.get('a'); // a is now most recent
  c.set('c', 3, 1000);
  assert.equal(c.get('b'), undefined);
  assert.equal(c.get('a'), 1);
  assert.equal(c.get('c'), 3);
});

// --- RateLimiter ------------------------------------------------------------

test('RateLimiter allows up to the limit per window, then resets', () => {
  const clock = fakeClock();
  const rl = new RateLimiter({ limit: 3, windowMs: 60_000, clock });
  assert.equal(rl.take('ip').allowed, true);
  assert.equal(rl.take('ip', 2).allowed, true);
  const denied = rl.take('ip');
  assert.equal(denied.allowed, false);
  assert.equal(denied.retryAfterSeconds, 60);
  assert.equal(rl.take('other').allowed, true, 'limits are per key');
  clock.t += 60_000;
  assert.equal(rl.take('ip').allowed, true);
});

test('RateLimiter rejects a request whose cost exceeds what is left', () => {
  const rl = new RateLimiter({ limit: 3, windowMs: 1000, clock: fakeClock() });
  rl.take('ip', 2);
  assert.equal(rl.take('ip', 3).allowed, false);
  assert.equal(rl.take('ip', 1).allowed, true);
});

test('clientKey picks the first forwarded address and strips ports', () => {
  const req = (h) => ({ headers: new Headers(h) });
  assert.equal(clientKey(req({ 'x-forwarded-for': '203.0.113.5:4433, 10.0.0.1' })), '203.0.113.5');
  assert.equal(clientKey(req({ 'x-forwarded-for': '[2001:db8::1]:443' })), '2001:db8::1');
  assert.equal(clientKey(req({ 'x-forwarded-for': '2001:db8::1' })), '2001:db8::1');
  assert.equal(clientKey(req({ 'x-azure-clientip': '198.51.100.7', 'x-forwarded-for': '1.1.1.1' })), '198.51.100.7');
  assert.equal(clientKey(req({})), 'unknown');
  const rl = new RateLimiter({ limit: 1, windowMs: 1000, clock: fakeClock() });
  rl.take('unknown'); rl.take('unknown');
  assert.equal(rl.take('unknown').allowed, true, 'an unknown client is not throttled');
});

// --- dnsFormat --------------------------------------------------------------

test('validateDomain normalises valid domains and rejects junk', () => {
  assert.equal(fmt.validateDomain('  Example.COM '), 'example.com');
  assert.equal(fmt.validateDomain('www.example.co.uk'), 'www.example.co.uk');
  assert.equal(fmt.validateDomain(''), null);
  assert.equal(fmt.validateDomain('localhost'), null);
  assert.equal(fmt.validateDomain('not a domain'), null);
  assert.equal(fmt.validateDomain('a'.repeat(250) + '.com'), null);
  assert.equal(fmt.validateDomain(42), null);
});

test('reverseAddress builds in-addr.arpa / ip6.arpa style names', () => {
  assert.equal(fmt.reverseAddress({ type: 1, data: '192.0.2.10' }), '10.2.0.192');
  assert.equal(
    fmt.reverseAddress({ type: 28, data: '2001:db8::1' }),
    '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2'
  );
  assert.equal(fmt.reverseAddress({ type: 15, data: '10 mx.example.com.' }), null);
});

test('expandIPv6 fills in the zero run', () => {
  assert.deepEqual(fmt.expandIPv6('::1'), ['0000', '0000', '0000', '0000', '0000', '0000', '0000', '1']);
  assert.equal(fmt.expandIPv6('2001:db8:1:2:3:4:5:6').length, 8);
});

test('convertTTL picks a readable unit', () => {
  assert.equal(fmt.convertTTL(30), '30 sec');
  assert.equal(fmt.convertTTL(300), '5 min');
  assert.equal(fmt.convertTTL(5400), '1.5 h');
  assert.equal(fmt.convertTTL(172800), '2 d');
});

test('parseCymruTxt splits and trims fields', () => {
  assert.deepEqual(
    fmt.parseCymruTxt('"13335 | 104.16.0.0/13 | US | arin | 2014-03-28"'),
    ['13335', '104.16.0.0/13', 'US', 'arin', '2014-03-28']
  );
});

test('formatData adds a hostname row and PTR/ASN annotations for address answers', () => {
  const rows = fmt.formatData({
    Question: [{ name: 'example.com', type: 1 }],
    Answer: [{
      name: 'example.com', type: 1, TTL: 300, data: '192.0.2.1',
      ptr: 'host.example.net.', asn: { asn: '64500', name: 'EXAMPLE-AS', prefix: '192.0.2.0/24' },
    }],
  });
  assert.deepEqual(rows, [
    { type: 'hostname', name: 'example.com', ttl: '', data: '' },
    { type: 'A', name: '', ttl: '5 min', data: '192.0.2.1 = host.example.net. [AS64500 EXAMPLE-AS · 192.0.2.0/24]' },
  ]);
});

test('formatData leaves non-address answers as-is and handles empty results', () => {
  const rows = fmt.formatData({
    Question: [{ name: 'example.com', type: 15 }],
    Answer: [{ name: 'example.com', type: 15, TTL: 3600, data: '10 mx.example.com.' }],
  });
  assert.deepEqual(rows, [{ type: 'MX', name: '', ttl: '1 h', data: '10 mx.example.com.' }]);
  assert.deepEqual(fmt.formatData({ Question: [{ type: 1 }], Answer: [] }), []);
  assert.deepEqual(fmt.formatData({ Question: [{ type: 1 }] }), []);
});
