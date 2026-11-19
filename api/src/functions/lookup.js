const { app } = require('@azure/functions');
const { diagnose } = require('./recursiveResolver');
const { RateLimiter, clientKey } = require('../lib/rateLimit');
const dns = require('../lib/dnsClient');
const { RCODE, RCODE_NAME, parseHostname, recordsOf } = require('../lib/dnsFormat');
const { enrichAddresses } = require('../lib/enrich');
const { runChecks } = require('../lib/mailChecks');
const rdap = require('../lib/rdap');

// Successful lookups may be cached briefly by browsers and the edge, so a user
// refreshing the page doesn't trigger a whole new batch of upstream queries.
const CACHE_OK = 'public, max-age=60';
const CACHE_NONE = 'no-store';

// Per-client request budgets (per Functions instance). A page load makes one
// /dns and one /checks request; recursive lookups do far more upstream work
// than Cloudflare-proxied ones, so they cost more.
const dnsLimiter = new RateLimiter({ limit: 60, windowMs: 60_000 });
const whoisLimiter = new RateLimiter({ limit: 20, windowMs: 60_000 });
const rdapLimiter = new RateLimiter({ limit: 20, windowMs: 60_000 });
const RECURSIVE_COST = 3;

// The DNSSEC diagnostic endpoint bypasses every cache and is expensive, so it
// is only served when explicitly enabled via app settings.
const DNSSEC_DEBUG_ENABLED = process.env.ENABLE_DNSSEC_DEBUG === 'true';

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

// Shared validation for endpoints taking ?domain=. Returns { name } with the
// parsed hostname/domain, or { response } with the error to send.
function readDomain(request, asJson = true) {
  const { searchParams } = new URL(request.url)
  const raw = searchParams.get('domain')
  const fail = (message) => ({
    response: asJson ? jsonResponse(400, { error: message }) : new Response(message, { status: 400 })
  })
  if (!raw) return fail('domain parameter is required')
  const name = parseHostname(raw)
  if (!name) return fail('invalid domain')
  return { name, searchParams }
}

// Merge the A and AAAA results for one hostname into a single record list.
// Both answers repeat the same CNAME chain, so CNAMEs are kept only once.
function hostRecords(aResult, aaaaResult) {
  const seen = new Set()
  const records = []
  for (const record of [...recordsOf(aResult), ...recordsOf(aaaaResult)]) {
    const key = `${record.type}|${record.name}|${record.value}`
    if (seen.has(key)) continue
    seen.add(key)
    records.push(record)
  }
  const order = { CNAME: 0, A: 1, AAAA: 2 }
  return records.sort((x, y) => (order[x.type] ?? 9) - (order[y.type] ?? 9))
}

app.http('dns', {
  methods: ['GET'],
  authLevel: 'anonymous',
  handler: async (request, context) => {
    const { name, searchParams, response } = readDomain(request)
    if (response) return response
    const { hostname, domain } = name
    const mode = dns.parseResolverMode(searchParams.get('resolver'))

    if (searchParams.get('debug') === 'dnssec') {
      if (!DNSSEC_DEBUG_ENABLED) {
        return jsonResponse(404, { error: 'not found' })
      }
      const limit = dnsLimiter.take(clientKey(request), RECURSIVE_COST)
      if (!limit.allowed) return tooManyRequests(limit.retryAfterSeconds, true)
      const result = await diagnose(hostname, 'A')
      return jsonResponse(200, { domain: hostname, ...result })
    }

    const limit = dnsLimiter.take(clientKey(request), mode === 'recursive' ? RECURSIVE_COST : 1)
    if (!limit.allowed) return tooManyRequests(limit.retryAfterSeconds, true)

    // The registrable domain plus its usual www/mail hosts, and the exact
    // hostname that was asked for when it isn't one of those.
    const hosts = [
      { role: 'domain', name: domain },
      { role: 'www', name: `www.${domain}` },
      { role: 'mail', name: `mail.${domain}` },
    ]
    if (!hosts.some((h) => h.name === hostname)) hosts.unshift({ role: 'query', name: hostname })

    try {
      // In recursive mode, walk the delegation chain once up front so the
      // parallel queries below start from the domain's own name servers
      // instead of each one walking down from the root separately.
      const nsPrefetch = mode === 'recursive' ? await dns.query(domain, 'NS', mode) : null

      const [hostResults, mxResult, txtResult, nsResult] = await Promise.all([
        Promise.all(hosts.map((h) => Promise.all([dns.query(h.name, 'A', mode), dns.query(h.name, 'AAAA', mode)]))),
        dns.query(domain, 'MX', mode),
        dns.query(domain, 'TXT', mode),
        nsPrefetch || dns.query(domain, 'NS', mode),
      ])

      // NXDOMAIN applies to the name regardless of record type, so the
      // domain's A query speaks for the whole domain.
      const domainA = hostResults[hosts.findIndex((h) => h.role === 'domain')][0]
      if (domainA.Status === RCODE.NXDOMAIN) {
        return jsonResponse(404, {
          error: 'nxdomain',
          message: `${domain} does not exist (NXDOMAIN).`
        }, CACHE_OK)
      }
      if (domainA.Status === RCODE.SERVFAIL) {
        return jsonResponse(502, {
          error: 'servfail',
          message: `The DNS servers for ${domain} failed to answer (SERVFAIL). This often means its DNSSEC setup is broken or its name servers are unreachable.`
        })
      }

      const hostSections = hosts.map((h, i) => {
        const [aResult, aaaaResult] = hostResults[i]
        return {
          role: h.role,
          name: h.name,
          status: RCODE_NAME[aResult.Status] || String(aResult.Status),
          records: hostRecords(aResult, aaaaResult),
        }
      })

      // PTR and ASN info for every address, sharing AS-name lookups.
      const asNameCache = new Map()
      await Promise.all(hostSections.map((s) => enrichAddresses(s.records, mode, asNameCache)))

      return jsonResponse(200, {
        query: hostname,
        domain,
        resolver: mode,
        dnssec: Boolean(domainA.AD),
        hosts: hostSections,
        mx: recordsOf(mxResult, 'MX'),
        txt: recordsOf(txtResult, 'TXT'),
        ns: recordsOf(nsResult, 'NS'),
      }, CACHE_OK)
    } catch (error) {
      context.log(`DNS lookup error for "${hostname}":`, error.message)
      return jsonResponse(500, { error: 'lookup_failed', message: 'DNS lookup failed. Please try again.' })
    }
  }
});

app.http('checks', {
  methods: ['GET'],
  authLevel: 'anonymous',
  handler: async (request, context) => {
    const { name, searchParams, response } = readDomain(request)
    if (response) return response
    const mode = dns.parseResolverMode(searchParams.get('resolver'))

    const limit = dnsLimiter.take(clientKey(request), mode === 'recursive' ? RECURSIVE_COST : 1)
    if (!limit.allowed) return tooManyRequests(limit.retryAfterSeconds, true)

    try {
      const checks = await runChecks(name.domain, mode)
      return jsonResponse(200, { domain: name.domain, checks }, CACHE_OK)
    } catch (error) {
      context.log(`Checks error for "${name.domain}":`, error.message)
      return jsonResponse(500, { error: 'lookup_failed', message: 'Could not run the email & security checks.' })
    }
  }
});

app.http('rdap', {
  methods: ['GET'],
  authLevel: 'anonymous',
  handler: async (request, context) => {
    const { name, response } = readDomain(request)
    if (response) return response

    const limit = rdapLimiter.take(clientKey(request))
    if (!limit.allowed) return tooManyRequests(limit.retryAfterSeconds, true)

    try {
      return jsonResponse(200, await rdap.lookup(name.domain), CACHE_OK)
    } catch (error) {
      if (error.code === 'unsupported_tld') {
        return jsonResponse(404, { error: 'unsupported_tld', message: 'This TLD has no RDAP service.' }, CACHE_OK)
      }
      if (error.code === 'not_found') {
        return jsonResponse(404, { error: 'not_found', message: `${name.domain} is not registered (according to RDAP).` }, CACHE_OK)
      }
      context.log(`RDAP lookup error for "${name.domain}":`, error.message)
      return jsonResponse(502, { error: 'upstream', message: 'The registry\'s RDAP service did not answer.' })
    }
  }
});

app.http('whois', {
  methods: ['GET'],
  authLevel: 'anonymous',
  handler: async (request, context) => {
    const { name, response } = readDomain(request, false)
    if (response) return response
    const registrableDomain = name.domain

    const limit = whoisLimiter.take(clientKey(request))
    if (!limit.allowed) return tooManyRequests(limit.retryAfterSeconds, false)

    try {
      const whoiser = require('whoiser')
      const whoisResponse = await whoiser(registrableDomain, { raw: true, timeout: dns.REQUEST_TIMEOUT_MS })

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
