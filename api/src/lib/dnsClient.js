// DNS query backends shared by the API endpoints.
//
// Both backends return Cloudflare/Google DoH JSON-shaped results:
//   { Status, AD, Question: [{ name, type }], Answer: [{ name, type, TTL, data }] }
// "cloudflare" proxies the query through Cloudflare's DNS-over-HTTPS endpoint;
// "recursive" resolves it in-process, walking the delegation chain from the
// root servers.

const { resolve: recursiveResolve } = require('../functions/recursiveResolver');
const { TYPE } = require('./dnsFormat');

// Maximum time (ms) to wait for any single outbound request before aborting.
const REQUEST_TIMEOUT_MS = 10000;

function parseResolverMode(value) {
  return value === 'recursive' ? 'recursive' : 'cloudflare';
}

function buildDnsUrl(name, type) {
  const url = new URL('https://cloudflare-dns.com/dns-query');
  url.searchParams.set('name', name);
  url.searchParams.set('type', type);
  return url.toString();
}

// Query `name`/`type`. Throws on transport failure. `validate` asks the
// recursive backend to check DNSSEC (Cloudflare always validates).
async function query(name, type, mode, { validate = true } = {}) {
  if (mode === 'recursive') {
    return recursiveResolve(name, type, validate);
  }
  const response = await fetch(buildDnsUrl(name, type), {
    headers: { Accept: 'application/dns-json' },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(`DNS query failed: ${response.status} for ${name} ${type}`);
  }
  return response.json();
}

// Answers of the queried type only (drops the CNAME chain), or [] on failure.
// For best-effort lookups where a miss must never break the main request.
async function answersOf(name, type, mode) {
  try {
    const result = await query(name, type, mode, { validate: false });
    return (result.Answer || []).filter((a) => a.type === TYPE[type]);
  } catch {
    return [];
  }
}

// Data of the first answer of the queried type (skipping any CNAMEs, as used
// by classless reverse delegation), or null on any failure.
async function firstAnswer(name, type, mode) {
  const answers = await answersOf(name, type, mode);
  return answers.length ? answers[0].data : null;
}

module.exports = { REQUEST_TIMEOUT_MS, parseResolverMode, buildDnsUrl, query, answersOf, firstAnswer };
