const { app } = require('@azure/functions');
const { parse } = require('tldts');
const { resolve: recursiveResolve, diagnose } = require('./recursiveResolver');
const { RateLimiter, clientKey } = require('../lib/rateLimit');
const {
  RCODE,
  validateDomain,
  reverseAddress,
  parseCymruTxt,
  formatData,
} = require('../lib/dnsFormat');

// Maximum time (ms) to wait for any single outbound request before aborting.
const REQUEST_TIMEOUT_MS = 10000;

// Successful lookups may be cached briefly by browsers and the edge, so a user
// refreshing the page doesn't trigger a whole new batch of upstream queries.
const CACHE_OK = 'public, max-age=60';
const CACHE_NONE = 'no-store';

// Per-client request budgets (per Functions instance). A recursive lookup does
// far more upstream work than a Cloudflare-proxied one, so it costs more.
const dnsLimiter = new RateLimiter({ limit: 30, windowMs: 60_000 });
const whoisLimiter = new RateLimiter({ limit: 20, windowMs: 60_000 });
const RECURSIVE_COST = 3;

// The DNSSEC diagnostic endpoint bypasses every cache and is expensive, so it
// is only served when explicitly enabled via app settings.
const DNSSEC_DEBUG_ENABLED = process.env.ENABLE_DNSSEC_DEBUG === 'true';

const fetchInit = {
  headers: {
    "Accept": "application/dns-json"
  }
}

// Resolver backends. "cloudflare" (default) proxies queries through
// Cloudflare's DNS-over-HTTPS endpoint; "recursive" performs the full
// recursion in-process, walking the delegation chain from the root servers.
function parseResolverMode(value) {
  return value === 'recursive' ? 'recursive' : 'cloudflare';
}

function buildDnsUrl(name, type) {
  const url = new URL('https://cloudflare-dns.com/dns-query');
  url.searchParams.set('name', name);
  url.searchParams.set('type', type);
  return url.toString();
}

function jsonResponse(status, body, cacheControl = CACHE_NONE, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': cacheControl, ...extraHeaders }
  })
}

function tooManyRequests(retryAfterSeconds, asJson) {
  const headers = { 'Retry-After': String(retryAfterSeconds), 'Cache-Control': CACHE_NONE }
  if (asJson) {
    return jsonResponse(429, { error: 'rate_limited', message: 'Too many requests, please slow down.' }, CACHE_NONE, headers)
  }
  return new Response('Too many requests, please slow down.', { status: 429, headers })
}

// Look up `name`/`type` and return the data of the first answer, or null on
// any failure. Used for best-effort enrichment (PTR, ASN) where a miss must
// never break the main lookup.
async function fetchFirstAnswer(name, type, mode) {
  try {
    if (mode === 'recursive') {
      // Skip DNSSEC validation for enrichment lookups; the AD flag isn't shown.
      const result = await recursiveResolve(name, type, false)
      return result.Answer && result.Answer.length > 0 ? result.Answer[0].data : null
    }
    const response = await fetch(buildDnsUrl(name, type), {
      ...fetchInit,
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
    })
    if (!response.ok) return null
    const result = await response.json()
    return result.Answer && result.Answer.length > 0 ? result.Answer[0].data : null
  } catch {
    return null
  }
}

// Resolve the origin ASN of an A/AAAA answer via Team Cymru's DNS service.
// `asNameCache` maps ASN -> Promise<name>, so each AS name is fetched once
// per request even when many addresses share an ASN.
async function fetchASN(answer, mode, asNameCache) {
  const reversed = reverseAddress(answer)
  if (!reversed) return null
  const zone = answer.type === 1 ? 'origin.asn.cymru.com' : 'origin6.asn.cymru.com'
  const originTxt = await fetchFirstAnswer(`${reversed}.${zone}`, 'TXT', mode)
  if (!originTxt) return null

  const [asnField, prefix, country] = parseCymruTxt(originTxt)
  // Prefixes announced by several ASes list them space-separated; show the first.
  const asn = (asnField || '').split(/\s+/)[0]
  if (!/^\d+$/.test(asn)) return null

  if (!asNameCache.has(asn)) {
    asNameCache.set(asn, fetchFirstAnswer(`AS${asn}.asn.cymru.com`, 'TXT', mode)
      .then(txt => (txt ? parseCymruTxt(txt)[4] || null : null)))
  }
  const name = await asNameCache.get(asn)
  return { asn, prefix: prefix || null, country: country || null, name }
}

// Attach PTR and ASN information to every A/AAAA answer in a DNS result.
async function enrichAddresses(input, mode, asNameCache) {
  if (!input.Answer || !Array.isArray(input.Answer)) return input

  await Promise.all(input.Answer.map(async (answer) => {
    const reversed = reverseAddress(answer)
    if (!reversed) return
    const ptrZone = answer.type === 1 ? 'in-addr.arpa' : 'ip6.arpa'
    const [ptr, asn] = await Promise.all([
      fetchFirstAnswer(`${reversed}.${ptrZone}`, 'PTR', mode),
      fetchASN(answer, mode, asNameCache),
    ])
    answer.ptr = ptr
    answer.asn = asn
  }))

  return input
}

async function fetchDns(name, type, mode) {
  if (mode === 'recursive') {
    return recursiveResolve(name, type)
  }
  const response = await fetch(buildDnsUrl(name, type), {
    ...fetchInit,
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
  })
  if (!response.ok) {
    throw new Error(`DNS query failed: ${response.status} for ${name} ${type}`)
  }
  return response.json()
}

app.http('dns', {
  methods: ['GET'],
  authLevel: 'anonymous',
  handler: async (request, context) => {
    const { searchParams } = new URL(request.url)
    const rawDomain = searchParams.get('domain')

    if (!rawDomain) {
      return jsonResponse(400, { error: 'domain parameter is required' })
    }

    const domain = validateDomain(rawDomain)
    if (!domain) {
      return jsonResponse(400, { error: 'invalid domain' })
    }

    const mode = parseResolverMode(searchParams.get('resolver'))

    if (searchParams.get('debug') === 'dnssec') {
      if (!DNSSEC_DEBUG_ENABLED) {
        return jsonResponse(404, { error: 'not found' })
      }
      const limit = dnsLimiter.take(clientKey(request), RECURSIVE_COST)
      if (!limit.allowed) return tooManyRequests(limit.retryAfterSeconds, true)
      const result = await diagnose(domain, 'A')
      return jsonResponse(200, { domain, ...result })
    }

    const limit = dnsLimiter.take(clientKey(request), mode === 'recursive' ? RECURSIVE_COST : 1)
    if (!limit.allowed) return tooManyRequests(limit.retryAfterSeconds, true)

    try {
      // In recursive mode, walk the delegation chain once up front so the
      // parallel queries below start from the domain's own name servers
      // instead of each one walking down from the root separately.
      let nsPrefetch = null
      if (mode === 'recursive') {
        nsPrefetch = await fetchDns(domain, 'NS', mode)
      }

      // Fetch all DNS record types in parallel
      const [aResult, aaaaResult, wwwAResult, wwwAAAAResult, mailAResult, mailAAAAResult, mxResult, txtResult, nsResult] = await Promise.all([
        fetchDns(domain, 'A', mode),
        fetchDns(domain, 'AAAA', mode),
        fetchDns(`www.${domain}`, 'A', mode),
        fetchDns(`www.${domain}`, 'AAAA', mode),
        fetchDns(`mail.${domain}`, 'A', mode),
        fetchDns(`mail.${domain}`, 'AAAA', mode),
        fetchDns(domain, 'MX', mode),
        fetchDns(domain, 'TXT', mode),
        nsPrefetch || fetchDns(domain, 'NS', mode),
      ])

      // NXDOMAIN applies to the name regardless of record type, so the A
      // query's status speaks for the whole domain.
      if (aResult.Status === RCODE.NXDOMAIN) {
        return jsonResponse(404, {
          error: 'nxdomain',
          message: `${domain} does not exist (NXDOMAIN).`
        }, CACHE_OK)
      }
      if (aResult.Status === RCODE.SERVFAIL) {
        return jsonResponse(502, {
          error: 'servfail',
          message: `The DNS servers for ${domain} failed to answer (SERVFAIL). This often means its DNSSEC setup is broken or its name servers are unreachable.`
        })
      }

      // Fetch PTR and ASN info in parallel for results that have IP addresses
      const asNameCache = new Map()
      const [aWithPTR, aaaaWithPTR, wwwAWithPTR, wwwAAAAWithPTR, mailAWithPTR, mailAAAAWithPTR] = await Promise.all([
        enrichAddresses(aResult, mode, asNameCache),
        enrichAddresses(aaaaResult, mode, asNameCache),
        enrichAddresses(wwwAResult, mode, asNameCache),
        enrichAddresses(wwwAAAAResult, mode, asNameCache),
        enrichAddresses(mailAResult, mode, asNameCache),
        enrichAddresses(mailAAAAResult, mode, asNameCache),
      ])

      let dnsData = [{
        type: "DNSSEC",
        name: "",
        ttl: "",
        data: String(Boolean(aResult.AD))
      }]

      dnsData = dnsData.concat(
        formatData(aWithPTR),
        formatData(aaaaWithPTR),
        formatData(wwwAWithPTR),
        formatData(wwwAAAAWithPTR),
        formatData(mailAWithPTR),
        formatData(mailAAAAWithPTR),
        formatData(mxResult),
        formatData(txtResult),
        formatData(nsResult),
      )

      return jsonResponse(200, dnsData, CACHE_OK)
    } catch (error) {
      context.log(`DNS lookup error for domain "${domain}":`, error.message)
      return jsonResponse(500, { error: 'DNS lookup failed' })
    }
  }
});

app.http('whois', {
  methods: ['GET'],
  authLevel: 'anonymous',
  handler: async (request, context) => {
    const { searchParams } = new URL(request.url)
    const rawDomain = searchParams.get('domain')

    if (!rawDomain) {
      return new Response('domain parameter is required', { status: 400 })
    }

    const registrableDomain = parse(rawDomain).domain
    if (!registrableDomain || !validateDomain(rawDomain)) {
      return new Response('invalid domain', { status: 400 })
    }

    const limit = whoisLimiter.take(clientKey(request))
    if (!limit.allowed) return tooManyRequests(limit.retryAfterSeconds, false)

    try {
      const whoiser = require('whoiser')
      const whoisResponse = await whoiser(registrableDomain, { raw: true, timeout: REQUEST_TIMEOUT_MS })

      let responseText = ""
      for (const part in whoisResponse) {
        responseText += whoisResponse[part].__raw
      }

      return new Response(responseText, { headers: { 'Cache-Control': CACHE_OK } })
    } catch (error) {
      context.log(`WHOIS lookup error for domain "${registrableDomain}":`, error.message)
      return new Response('WHOIS lookup failed', { status: 500, headers: { 'Cache-Control': CACHE_NONE } })
    }
  }
});
