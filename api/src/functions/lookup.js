const { app } = require('@azure/functions');

const fetchInit = {
  headers: {
    "Accept": "application/dns-json"
  }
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

async function fetchPTR(domain) {
  try {
    const response = await fetch(buildDnsUrl(domain, 'PTR'), fetchInit)
    if (!response.ok) return null
    const result = await response.json()
    return result.Answer && result.Answer.length > 0 ? result.Answer[0].data : null
  } catch {
    return null
  }
}

async function getPTR(input) {
  if (!input.Answer || !Array.isArray(input.Answer)) return input

  await Promise.all(input.Answer.map(async (answer) => {
    if (answer.type === 1) {
      const parts = answer.data.split(".")
      const domain = `${parts[3]}.${parts[2]}.${parts[1]}.${parts[0]}.in-addr.arpa`
      answer.ptr = await fetchPTR(domain)
    } else if (answer.type === 28) {
      const ipArray = expandIPv6(answer.data)
      ipArray.forEach((part, index, arr) => {
        arr[index] = part.padStart(4, "0")
      })
      const reversed = ipArray.join("").split("").reverse()
      const domain = reversed.join(".") + ".ip6.arpa"
      answer.ptr = await fetchPTR(domain)
    }
  }))

  return input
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
        data: answer.data + (answer.ptr ? ` = ${answer.ptr}` : "")
      })
    })
  }
  return data
}

async function fetchDns(name, type) {
  const response = await fetch(buildDnsUrl(name, type), fetchInit)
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
    const domain = searchParams.get('domain')

    if (!domain) {
      return new Response(JSON.stringify({ error: 'domain parameter is required' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' }
      })
    }

    try {
      // Fetch all DNS record types in parallel
      const [aResult, aaaaResult, wwwAResult, wwwAAAAResult, mailAResult, mailAAAAResult, mxResult, txtResult, nsResult] = await Promise.all([
        fetchDns(domain, 'A'),
        fetchDns(domain, 'AAAA'),
        fetchDns(`www.${domain}`, 'A'),
        fetchDns(`www.${domain}`, 'AAAA'),
        fetchDns(`mail.${domain}`, 'A'),
        fetchDns(`mail.${domain}`, 'AAAA'),
        fetchDns(domain, 'MX'),
        fetchDns(domain, 'TXT'),
        fetchDns(domain, 'NS'),
      ])

      // Fetch PTR records in parallel for results that have IP addresses
      const [aWithPTR, aaaaWithPTR, wwwAWithPTR, wwwAAAAWithPTR, mailAWithPTR, mailAAAAWithPTR] = await Promise.all([
        getPTR(aResult),
        getPTR(aaaaResult),
        getPTR(wwwAResult),
        getPTR(wwwAAAAResult),
        getPTR(mailAResult),
        getPTR(mailAAAAResult),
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
    const domain = searchParams.get('domain')

    if (!domain) {
      return new Response('domain parameter is required', { status: 400 })
    }

    try {
      const { parse } = require('tldts')
      const parsed = parse(domain)
      const registrableDomain = parsed.domain && parsed.publicSuffix
        ? `${parsed.domain}.${parsed.publicSuffix}`
        : domain

      const whoiser = require('whoiser')
      const whoisResponse = await whoiser(registrableDomain, { raw: true })

      let responseText = ""
      for (const part in whoisResponse) {
        responseText += whoisResponse[part].__raw
      }

      return new Response(responseText)
    } catch (error) {
      context.log(`WHOIS lookup error for domain "${domain}":`, error.message)
      return new Response('WHOIS lookup failed', { status: 500 })
    }
  }
});
