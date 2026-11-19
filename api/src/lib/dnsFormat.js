// Pure helpers used by the API: input validation, reverse-name construction
// for PTR/ASN lookups, and turning DoH-shaped answers into structured records.

const { parse } = require('tldts');

// DoH / RFC 1035 response codes.
const RCODE = { NOERROR: 0, SERVFAIL: 2, NXDOMAIN: 3 };
const RCODE_NAME = { 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' };

// Record type mnemonics <-> numeric codes.
const TYPE = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };
const TYPE_NAME = Object.fromEntries(Object.entries(TYPE).map(([k, v]) => [v, k]));

// Validate a user-supplied name. Returns { hostname, domain } (e.g.
// { hostname: "shop.example.com", domain: "example.com" }) or null if the
// input isn't a valid name under an ICANN suffix.
function parseHostname(input) {
  if (typeof input !== 'string') return null
  const trimmed = input.trim().toLowerCase().replace(/\.$/, '')
  // Guard against absurdly long input before handing it to the parser.
  if (trimmed.length === 0 || trimmed.length > 253) return null
  const parsed = parse(trimmed)
  if (!parsed.domain || !parsed.isIcann || parsed.isIp) return null
  return { hostname: parsed.hostname || trimmed, domain: parsed.domain }
}

function typeName(typeInt) {
  return TYPE_NAME[typeInt] || `TYPE${typeInt}`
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
  if (answer.type === TYPE.A) {
    return answer.data.split('.').reverse().join('.')
  }
  if (answer.type === TYPE.AAAA) {
    return expandIPv6(answer.data)
      .map(part => part.padStart(4, '0'))
      .join('')
      .split('')
      .reverse()
      .join('.')
  }
  return null
}

// Join a TXT record's presentation form ("part one" "part two") into the
// single string it represents. Unquoted data is returned as-is.
function joinTxt(data) {
  const parts = [...String(data).matchAll(/"((?:[^"\\]|\\.)*)"/g)]
  if (!parts.length) return String(data)
  return parts.map((m) => m[1].replace(/\\(["\\])/g, '$1')).join('')
}

// Split a Team Cymru TXT answer ("13335 | 104.16.0.0/13 | US | arin | ...")
// into trimmed fields.
function parseCymruTxt(data) {
  return joinTxt(data).split('|').map(field => field.trim())
}

// Parse CAA data, either in presentation form (`0 issue "letsencrypt.org"`)
// or the RFC 3597 generic form some resolvers use for it (`\# 19 00 05 69 ...`).
function parseCaa(data) {
  const text = String(data).trim()
  const generic = text.match(/^\\#\s+\d+\s+([0-9a-fA-F\s]+)$/)
  if (generic) {
    const bytes = Buffer.from(generic[1].replace(/\s+/g, ''), 'hex')
    if (bytes.length < 2) return null
    const tagLen = bytes[1]
    return {
      flags: bytes[0],
      tag: bytes.subarray(2, 2 + tagLen).toString('ascii').toLowerCase(),
      value: bytes.subarray(2 + tagLen).toString('utf8'),
    }
  }
  const m = text.match(/^(\d+)\s+(\S+)\s+(.*)$/)
  if (!m) return null
  const value = m[3].startsWith('"') ? joinTxt(m[3]) : m[3]
  return { flags: Number(m[1]), tag: m[2].toLowerCase(), value }
}

// Human-readable value for an answer.
function displayValue(answer) {
  if (answer.type === TYPE.TXT) return joinTxt(answer.data)
  if (answer.type === TYPE.CAA) {
    const caa = parseCaa(answer.data)
    return caa ? `${caa.flags} ${caa.tag} "${caa.value}"` : String(answer.data)
  }
  return String(answer.data)
}

// Turn a DoH answer into the record shape the API returns.
function toRecord(answer) {
  return {
    type: typeName(answer.type),
    name: String(answer.name || '').replace(/\.$/, ''),
    ttl: answer.TTL,
    value: displayValue(answer),
  }
}

// Records of a DoH result. With `onlyType`, CNAMEs in the chain are dropped.
function recordsOf(result, onlyType) {
  const answers = (result && result.Answer) || []
  return answers
    .filter((a) => !onlyType || a.type === TYPE[onlyType])
    .map(toRecord)
}

module.exports = {
  RCODE,
  RCODE_NAME,
  TYPE,
  parseHostname,
  typeName,
  expandIPv6,
  reverseAddress,
  joinTxt,
  parseCymruTxt,
  parseCaa,
  displayValue,
  toRecord,
  recordsOf,
}
