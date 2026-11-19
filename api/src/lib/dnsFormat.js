// Pure helpers used by the DNS endpoint: input validation, reverse-name
// construction for PTR/ASN lookups, and turning DoH-shaped results into the
// rows the frontend renders.

const { parse } = require('tldts');

// DoH / RFC 1035 response codes.
const RCODE = { NOERROR: 0, SERVFAIL: 2, NXDOMAIN: 3 };

// Validate and normalise a user-supplied domain. Returns the hostname (e.g.
// "example.com") or null if the input isn't a valid ICANN domain.
function validateDomain(input) {
  if (typeof input !== 'string') return null
  const trimmed = input.trim().toLowerCase()
  // Guard against absurdly long input before handing it to the parser.
  if (trimmed.length === 0 || trimmed.length > 253) return null
  const parsed = parse(trimmed)
  if (!parsed.domain || !parsed.isIcann) return null
  return parsed.hostname || trimmed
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

// Split a Team Cymru TXT answer ("13335 | 104.16.0.0/13 | US | arin | ...")
// into trimmed fields.
function parseCymruTxt(data) {
  return data.replace(/"/g, '').split('|').map(field => field.trim())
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

module.exports = {
  RCODE,
  validateDomain,
  translateType,
  expandIPv6,
  reverseAddress,
  parseCymruTxt,
  formatASN,
  convertTTL,
  formatData,
}
