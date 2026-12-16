const test = require('node:test');
const assert = require('node:assert/strict');
const { TtlCache } = require('../lib/ttlCache');
const { RateLimiter, clientKey } = require('../lib/rateLimit');
const fmt = require('../lib/dnsFormat');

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

test('clientKey prefers X-Real-IP, else the first forwarded address, and strips ports', () => {
  const req = (h) => ({ headers: new Headers(h) });
  assert.equal(clientKey(req({ 'x-forwarded-for': '203.0.113.5:4433, 10.0.0.1' })), '203.0.113.5');
  assert.equal(clientKey(req({ 'x-forwarded-for': '[2001:db8::1]:443' })), '2001:db8::1');
  assert.equal(clientKey(req({ 'x-forwarded-for': '2001:db8::1' })), '2001:db8::1');
  assert.equal(clientKey(req({ 'x-real-ip': '198.51.100.7', 'x-forwarded-for': '1.1.1.1' })), '198.51.100.7');
  assert.equal(clientKey(req({})), 'unknown');
  const rl = new RateLimiter({ limit: 1, windowMs: 1000, clock: fakeClock() });
  rl.take('unknown'); rl.take('unknown');
  assert.equal(rl.take('unknown').allowed, true, 'an unknown client is not throttled');
});

// --- dnsFormat --------------------------------------------------------------

test('parseHostname returns the hostname and registrable domain', () => {
  assert.deepEqual(fmt.parseHostname('  Example.COM. '), { hostname: 'example.com', domain: 'example.com' });
  assert.deepEqual(fmt.parseHostname('shop.example.co.uk'), { hostname: 'shop.example.co.uk', domain: 'example.co.uk' });
  assert.equal(fmt.parseHostname(''), null);
  assert.equal(fmt.parseHostname('localhost'), null);
  assert.equal(fmt.parseHostname('192.0.2.1'), null);
  assert.equal(fmt.parseHostname('not a domain'), null);
  assert.equal(fmt.parseHostname('a'.repeat(250) + '.com'), null);
  assert.equal(fmt.parseHostname(42), null);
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

test('joinTxt joins quoted TXT strings and unescapes quotes', () => {
  assert.equal(fmt.joinTxt('"v=spf1 include:a.example" " -all"'), 'v=spf1 include:a.example -all');
  assert.equal(fmt.joinTxt('"say \\"hi\\""'), 'say "hi"');
  assert.equal(fmt.joinTxt('unquoted'), 'unquoted');
});

test('parseCymruTxt splits and trims fields', () => {
  assert.deepEqual(
    fmt.parseCymruTxt('"13335 | 104.16.0.0/13 | US | arin | 2014-03-28"'),
    ['13335', '104.16.0.0/13', 'US', 'arin', '2014-03-28']
  );
});

test('parseCaa reads presentation and RFC 3597 generic forms', () => {
  assert.deepEqual(fmt.parseCaa('0 issue "letsencrypt.org"'), { flags: 0, tag: 'issue', value: 'letsencrypt.org' });
  const hex = Buffer.concat([Buffer.from([128, 5]), Buffer.from('issueletsencrypt.org')]).toString('hex').match(/../g).join(' ');
  assert.deepEqual(fmt.parseCaa(`\\# 22 ${hex}`), { flags: 128, tag: 'issue', value: 'letsencrypt.org' });
  assert.equal(fmt.parseCaa('garbage'), null);
});

test('recordsOf converts answers, optionally dropping the CNAME chain', () => {
  const result = {
    Answer: [
      { name: 'www.example.com.', type: 5, TTL: 60, data: 'example.com.' },
      { name: 'example.com', type: 16, TTL: 300, data: '"a" "b"' },
    ],
  };
  assert.deepEqual(fmt.recordsOf(result), [
    { type: 'CNAME', name: 'www.example.com', ttl: 60, value: 'example.com.' },
    { type: 'TXT', name: 'example.com', ttl: 300, value: 'ab' },
  ]);
  assert.deepEqual(fmt.recordsOf(result, 'TXT').map((r) => r.type), ['TXT']);
  assert.deepEqual(fmt.recordsOf({}), []);
  assert.equal(fmt.typeName(99), 'TYPE99');
});
