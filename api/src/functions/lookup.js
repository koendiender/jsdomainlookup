const { app } = require('@azure/functions');
const { parse } = require('tldts');
const { resolve: recursiveResolve } = require('./recursiveResolver');

// Maximum time (ms) to wait for any single outbound request before aborting.
const REQUEST_TIMEOUT_MS = 10000;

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

// Validate and normalise a user-supplied domain. Returns the registrable
// domain (e.g. "example.com") or null if the input isn't a valid domain.
function validateDomain(input) {
  if (typeof input !== 'string') return null
  const trimmed = input.trim().toLowerCase()
  // Guard against absurdly long input before handing it to the parser.
  if (trimmed.length === 0 || trimmed.length > 253) return null
  const parsed = parse(trimmed)
  if (!parsed.domain || !parsed.isIcann) return null
  return parsed.hostname || trimmed
}

function buildDnsUrl(name, type) {
  const url = new URL('https://cloudflare-dns.com/dns-query');
  url.searchParams.set('name', name);
  url.searchParams.set('type', type);
  return url.toString();
}

function translateType(typeInt) {
  switch (typeInt) {
    case 1:
      return "A"
    case 2:
      return "NS"
    case 5:
      return "CNAME"
    case 12:
      return "PTR"
    case 15:
      return "MX"
    case 16:
      return "TXT"
    case 28:
      return "AAAA"
    default:
      return typeInt
  }
}

function expandIPv6(ip) {
  if (ip.includes('::')) {
    const [left, right] = ip.split('::')
    const leftParts = left ? left.split(':') : []
    const rightParts = right ? right.split(':') : []
    const missing = 8 - leftParts.length - rightParts.length
    const middle = Array(missing).fill('0000')
    return [...leftParts, ...middle, ...rightParts]
  }
  return ip.split(':')
}

// Return the reverse-ordered form of an A/AAAA answer's address, as used by
// in-addr.arpa / ip6.arpa and Team Cymru's origin zones: dotted octets for
// IPv4, dotted nibbles for IPv6. Returns null for any other record type.
function reverseAddress(answer) {
  if (answer.type === 1) {
    return answer.data.split('.').reverse().join('.')
  }
  if (answer.type === 28) {
    return expandIPv6(answer.data)
      .map(part => part.padStart(4, '0'))
      .join('')
      .split('')
      .reverse()
      .join('.')
  }
  return null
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

// Split a Team Cymru TXT answer ("13335 | 104.16.0.0/13 | US | arin | ...")
// into trimmed fields.
function parseCymruTxt(data) {
  return data.replace(/"/g, '').split('|').map(field => field.trim())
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

function formatASN(asn) {
  if (!asn) return ""
  const label = asn.name ? `AS${asn.asn} ${asn.name}` : `AS${asn.asn}`
  return ` [${label}${asn.prefix ? ` · ${asn.prefix}` : ""}]`
}

function convertTTL(seconds) {
  switch (true) {
    case seconds < 60:
      return `${seconds} sec`
    case seconds < 3600:
      return `${Math.round((seconds / 60) * 10) / 10} min`
    case seconds < 86400:
      return `${Math.round((seconds / 60 / 60) * 10) / 10} h`
    default:
      return `${Math.round((seconds / 60 / 60 / 24) * 10) / 10} d`
  }
}

function formatData(input) {
  let data = []
  if (input.Answer && input.Answer.length > 0) {
    if (input.Question[0].type === 1 || input.Question[0].type === 28) {
      data.push({
        type: "hostname",
        name: input.Answer[0].name,
        ttl: "",
        data: ""
      })
    }
    input.Answer.forEach(answer => {
      data.push({
        type: translateType(answer.type),
        name: "",
        ttl: convertTTL(answer.TTL),
        data: answer.data + (answer.ptr ? ` = ${answer.ptr}` : "") + formatASN(answer.asn)
      })
    })
  }
  return data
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
      return new Response(JSON.stringify({ error: 'domain parameter is required' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' }
      })
    }

    const domain = validateDomain(rawDomain)
    if (!domain) {
      return new Response(JSON.stringify({ error: 'invalid domain' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' }
      })
    }

    const mode = parseResolverMode(searchParams.get('resolver'))

    // Diagnostic endpoint: trace the recursive DNSSEC validation chain.
    if (searchParams.get('debug') === 'dnssec') {
      const { diagnose } = require('./recursiveResolver')
      const result = await diagnose(domain, 'A')
      return Response.json({ domain, ...result })
    }

    try {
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
        fetchDns(domain, 'NS', mode),
      ])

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
        data: aResult.AD.toString()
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

      return Response.json(dnsData)
    } catch (error) {
      context.log(`DNS lookup error for domain "${domain}":`, error.message)
      return new Response(JSON.stringify({ error: 'DNS lookup failed' }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' }
      })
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

    try {
      const whoiser = require('whoiser')
      const whoisResponse = await whoiser(registrableDomain, { raw: true, timeout: REQUEST_TIMEOUT_MS })

      let responseText = ""
      for (const part in whoisResponse) {
        responseText += whoisResponse[part].__raw
      }

      return new Response(responseText)
    } catch (error) {
      context.log(`WHOIS lookup error for domain "${registrableDomain}":`, error.message)
      return new Response('WHOIS lookup failed', { status: 500 })
    }
  }
});
