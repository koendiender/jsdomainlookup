// RDAP (RFC 9082/9083) client: finds the registry's RDAP server through the
// IANA bootstrap registry and summarises the domain object it returns.

const { REQUEST_TIMEOUT_MS } = require('./dnsClient');

const BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const BOOTSTRAP_TTL_MS = 24 * 3600 * 1000;

class RdapError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code; // "unsupported_tld" | "not_found" | "upstream"
  }
}

let bootstrap = null; // { expires, promise: Promise<Map<tld, baseUrl>> }

async function fetchJson(url, accept) {
  const response = await fetch(url, {
    headers: { Accept: accept },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (response.status === 404) throw new RdapError('not_found', `RDAP 404 from ${url}`);
  if (!response.ok) throw new RdapError('upstream', `RDAP ${response.status} from ${url}`);
  return response.json();
}

// Map of TLD -> RDAP base URL (ending in "/"), preferring https.
function parseBootstrap(json) {
  const map = new Map();
  for (const [tlds, urls] of json.services || []) {
    const base = urls.find((u) => u.startsWith('https://')) || urls[0];
    if (!base) continue;
    for (const tld of tlds) map.set(tld.toLowerCase(), base.endsWith('/') ? base : `${base}/`);
  }
  return map;
}

function getBootstrap() {
  if (bootstrap && bootstrap.expires > Date.now()) return bootstrap.promise;
  const promise = fetchJson(BOOTSTRAP_URL, 'application/json').then(parseBootstrap);
  bootstrap = { expires: Date.now() + BOOTSTRAP_TTL_MS, promise };
  promise.catch(() => { if (bootstrap && bootstrap.promise === promise) bootstrap = null; });
  return promise;
}

// The RDAP base URL for a domain, using the longest matching suffix.
function findServer(map, domain) {
  const labels = domain.split('.');
  for (let i = 0; i < labels.length; i++) {
    const suffix = labels.slice(i).join('.');
    if (map.has(suffix)) return map.get(suffix);
  }
  return null;
}

function vcardField(entity, field) {
  const vcard = entity && Array.isArray(entity.vcardArray) ? entity.vcardArray[1] : null;
  if (!Array.isArray(vcard)) return null;
  const entry = vcard.find((e) => Array.isArray(e) && e[0] === field);
  return entry ? String(entry[3]) : null;
}

function eventDate(json, action) {
  const event = (json.events || []).find((e) => e.eventAction === action);
  return event ? event.eventDate : null;
}

// Reduce an RDAP domain object to the fields the UI shows.
function summarize(json, now = Date.now()) {
  const registrar = (json.entities || []).find((e) => (e.roles || []).includes('registrar'));
  const expires = eventDate(json, 'expiration');
  const expiresMs = expires ? Date.parse(expires) : NaN;
  return {
    domain: String(json.ldhName || '').toLowerCase().replace(/\.$/, '') || null,
    registrar: registrar ? {
      name: vcardField(registrar, 'fn') || registrar.handle || null,
      ianaId: ((registrar.publicIds || []).find((p) => /iana/i.test(p.type)) || {}).identifier || null,
    } : null,
    status: Array.isArray(json.status) ? json.status : [],
    created: eventDate(json, 'registration'),
    updated: eventDate(json, 'last changed'),
    expires,
    expiresInDays: Number.isNaN(expiresMs) ? null : Math.floor((expiresMs - now) / 86400000),
    nameservers: (json.nameservers || [])
      .map((ns) => String(ns.ldhName || '').toLowerCase().replace(/\.$/, ''))
      .filter(Boolean),
    dnssec: json.secureDNS && typeof json.secureDNS.delegationSigned === 'boolean'
      ? json.secureDNS.delegationSigned : null,
  };
}

// Look up a registrable domain. Throws RdapError.
async function lookup(domain) {
  let map;
  try {
    map = await getBootstrap();
  } catch (e) {
    // Any bootstrap failure (even a 404) means the registry list is unavailable.
    throw new RdapError('upstream', `RDAP bootstrap failed: ${e.message}`);
  }
  const base = findServer(map, domain);
  if (!base) throw new RdapError('unsupported_tld', `no RDAP service for ${domain}`);
  const url = `${base}domain/${encodeURIComponent(domain)}`;
  let json;
  try {
    json = await fetchJson(url, 'application/rdap+json, application/json');
  } catch (e) {
    if (e instanceof RdapError) throw e;
    throw new RdapError('upstream', e.message);
  }
  return { source: url, ...summarize(json) };
}

module.exports = {
  RdapError,
  lookup,
  parseBootstrap,
  findServer,
  summarize,
  _resetBootstrap() { bootstrap = null; },
};
