// Best-effort PTR and origin-ASN annotations for A/AAAA records.

const dns = require('./dnsClient');
const { TYPE, reverseAddress, parseCymruTxt } = require('./dnsFormat');

// Resolve the origin ASN of an address via Team Cymru's DNS service.
// `asNameCache` maps ASN -> Promise<name>, so each AS name is fetched once
// per request even when many addresses share an ASN.
async function lookupAsn(reversed, isV4, mode, asNameCache) {
  const zone = isV4 ? 'origin.asn.cymru.com' : 'origin6.asn.cymru.com'
  const originTxt = await dns.firstAnswer(`${reversed}.${zone}`, 'TXT', mode)
  if (!originTxt) return null

  const [asnField, prefix, country] = parseCymruTxt(originTxt)
  // Prefixes announced by several ASes list them space-separated; show the first.
  const asn = (asnField || '').split(/\s+/)[0]
  if (!/^\d+$/.test(asn)) return null

  if (!asNameCache.has(asn)) {
    asNameCache.set(asn, dns.firstAnswer(`AS${asn}.asn.cymru.com`, 'TXT', mode)
      .then(txt => (txt ? parseCymruTxt(txt)[4] || null : null)))
  }
  const name = await asNameCache.get(asn)
  return { number: Number(asn), name, prefix: prefix || null, country: country || null }
}

// Add `ptr` and `asn` to every A/AAAA record (in place). Never throws.
async function enrichAddresses(records, mode, asNameCache = new Map()) {
  await Promise.all(records.map(async (record) => {
    if (record.type !== 'A' && record.type !== 'AAAA') return
    const isV4 = record.type === 'A'
    const reversed = reverseAddress({ type: TYPE[record.type], data: record.value })
    const [ptr, asn] = await Promise.all([
      dns.firstAnswer(`${reversed}.${isV4 ? 'in-addr.arpa' : 'ip6.arpa'}`, 'PTR', mode),
      lookupAsn(reversed, isV4, mode, asNameCache).catch(() => null),
    ])
    record.ptr = ptr ? ptr.replace(/\.$/, '') : null
    record.asn = asn
  }))
  return records
}

module.exports = { enrichAddresses }
