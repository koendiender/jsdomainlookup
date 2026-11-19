// A self-contained recursive (iterative-from-root) DNS resolver.
//
// This lets the application answer DNS queries entirely on its own, walking
// the delegation chain from the root servers down to the authoritative name
// servers, instead of delegating recursion to Cloudflare's DNS-over-HTTPS
// endpoint. It sends queries over UDP (with a TCP fallback for truncated
// responses) and follows referrals itself.
//
// The DNS wire format (packet encode/decode) is handled by the well-tested
// `dns-packet` library; the recursion logic — following referrals, glue and
// CNAME chains, plus caching — lives here since no maintained package covers
// full iterative-from-root resolution.
//
// The public `resolve()` function returns an object shaped like the
// Cloudflare/Google DoH JSON response so the rest of the app can consume it
// without caring which backend produced it.

const dgram = require('dgram');
const net = require('net');
const dnsPacket = require('dns-packet');
const dnssec = require('./dnssec');
const { TtlCache } = require('../lib/ttlCache');

// Per-query network timeout and an upper bound on delegation-chain steps.
const QUERY_TIMEOUT_MS = 3000;
const MAX_STEPS = 32;
const MAX_DEPTH = 10;
// Overall wall-clock budget for a single resolve() call.
const RESOLVE_BUDGET_MS = 10000;
// EDNS(0) UDP payload size we advertise, to cut down on truncation/TCP.
const EDNS_UDP_SIZE = 4096;

// IANA root servers (IPv4). We only use IPv4 to avoid environments without
// outbound IPv6 connectivity.
const ROOT_SERVERS = [
  '198.41.0.4',     // a.root-servers.net
  '199.9.14.201',   // b.root-servers.net
  '192.33.4.12',    // c.root-servers.net
  '199.7.91.13',    // d.root-servers.net
  '192.203.230.10', // e.root-servers.net
  '192.5.5.241',    // f.root-servers.net
  '192.112.36.4',   // g.root-servers.net
  '198.97.190.53',  // h.root-servers.net
  '192.36.148.17',  // i.root-servers.net
  '192.58.128.30',  // j.root-servers.net
  '193.0.14.129',   // k.root-servers.net
  '199.7.83.42',    // l.root-servers.net
  '202.12.27.33',   // m.root-servers.net
];

// Map dns-packet's string record types to the numeric codes used by the
// Cloudflare/Google DoH JSON shape the rest of the app expects.
const TYPE_TO_INT = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

// Short-lived, process-wide caches so multiple queries for the same domain
// (A, AAAA, MX, TXT, NS, PTR ...) can reuse the delegation chain we already
// discovered instead of walking from the root every single time. They are
// size-bounded (LRU) so a long-lived instance doesn't grow without limit as it
// sees more and more distinct domains.
const delegationCache = new TtlCache(2000); // zone -> server IPs
const nsAddrCache = new TtlCache(2000);     // ns name -> IPv4 addresses

// In-flight lookups, so concurrent identical work is done once and shared.
const inflightResolves = new Map(); // "name|type|validate" -> Promise
const inflightNsAddrs = new Map();  // ns name -> Promise<addrs>

function now() {
  return Date.now();
}

// Run `fn` once per key while a call is pending; concurrent callers share it.
function shared(map, key, fn) {
  const pending = map.get(key);
  if (pending) return pending;
  const promise = Promise.resolve().then(fn).finally(() => map.delete(key));
  map.set(key, promise);
  return promise;
}

function normaliseName(name) {
  return name.replace(/\.$/, '').toLowerCase();
}

// --- Wire format (via dns-packet) -----------------------------------------

function buildQuery(name, type) {
  const id = Math.floor(Math.random() * 65536);
  const buffer = dnsPacket.encode({
    type: 'query',
    id,
    // flags default to 0 (RD unset) — iterative queries, so servers hand back
    // referrals rather than recursing on our behalf.
    flags: 0,
    questions: [{ type, name }],
    // Advertise a larger UDP payload via EDNS(0) to reduce truncation, and set
    // the DO bit so servers return DNSSEC records (RRSIG/DNSKEY/DS).
    additionals: [{
      type: 'OPT',
      name: '.',
      udpPayloadSize: EDNS_UDP_SIZE,
      flags: dnsPacket.DNSSEC_OK,
    }],
  });
  return { id, buffer };
}

// --- Transport ------------------------------------------------------------

function udpQuery(server, packet, id, timeout) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    let settled = false;
    const finish = (err, res) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.close(); } catch { /* ignore */ }
      if (err) reject(err); else resolve(res);
    };
    const timer = setTimeout(() => finish(new Error('UDP query timeout')), timeout);
    socket.on('message', (msg) => {
      let decoded;
      try {
        decoded = dnsPacket.decode(msg);
      } catch (e) {
        finish(e);
        return;
      }
      if (decoded.id !== id) return; // stray/spoofed packet; keep waiting
      finish(null, decoded);
    });
    socket.on('error', (e) => finish(e));
    socket.send(packet, 53, server, (e) => { if (e) finish(e); });
  });
}

function tcpQuery(server, packet, id, timeout) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: server, port: 53 });
    let settled = false;
    let buffer = Buffer.alloc(0);
    let expected = null;
    const finish = (err, res) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch { /* ignore */ }
      if (err) reject(err); else resolve(res);
    };
    const timer = setTimeout(() => finish(new Error('TCP query timeout')), timeout);
    // DNS over TCP frames each message with a 2-byte big-endian length prefix.
    const framed = Buffer.concat([
      Buffer.from([(packet.length >> 8) & 0xff, packet.length & 0xff]),
      packet,
    ]);
    socket.on('connect', () => socket.write(framed));
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (expected === null && buffer.length >= 2) expected = buffer.readUInt16BE(0);
      if (expected !== null && buffer.length >= 2 + expected) {
        try {
          finish(null, dnsPacket.decode(buffer.slice(2, 2 + expected)));
        } catch (e) {
          finish(e);
        }
      }
    });
    socket.on('error', (e) => finish(e));
    socket.on('end', () => finish(new Error('TCP connection closed early')));
  });
}

async function networkQuery(server, name, type, timeout) {
  const { id, buffer } = buildQuery(name, type);
  const response = await udpQuery(server, buffer, id, timeout);
  if (response.flag_tc) {
    return tcpQuery(server, buffer, id, timeout);
  }
  return response;
}

// The function used to send a single query; swappable so tests can run the
// resolver against canned responses instead of the network.
let queryServer = networkQuery;

// Try each candidate server in turn until one answers.
async function queryAny(servers, name, type, deadline) {
  let lastErr;
  for (const server of servers) {
    const remaining = deadline - now();
    if (remaining <= 0) break;
    try {
      return await queryServer(server, name, type, Math.min(QUERY_TIMEOUT_MS, remaining));
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error('no nameservers responded');
}

// --- Iterative resolution -------------------------------------------------

function eqName(a, b) {
  return normaliseName(a) === normaliseName(b);
}

// Pick the deepest cached delegation whose zone is `name` or one of its
// ancestors, so we can skip re-walking the top of the tree.
function startingPoint(name) {
  let zone = normaliseName(name);
  while (zone !== '') {
    const servers = delegationCache.get(zone);
    if (servers) return servers.slice();
    zone = dnssec.parentOf(zone);
  }
  return ROOT_SERVERS.slice();
}

function resolveNsAddresses(nsName, deadline, depth) {
  const key = normaliseName(nsName);
  const cached = nsAddrCache.get(key);
  if (cached) return Promise.resolve(cached);
  return shared(inflightNsAddrs, key, async () => {
    const result = await resolveIterative(key, 'A', deadline, depth + 1);
    const addrs = result.records.map((r) => r.data).filter((ip) => ip && !ip.includes(':'));
    if (addrs.length) {
      const ttl = Math.max(30, Math.min(...result.records.map((r) => r.ttl || 0)) || 300);
      nsAddrCache.set(key, addrs, ttl * 1000);
    }
    return addrs;
  });
}

async function resolveIterative(name, type, deadline, depth = 0) {
  if (depth > MAX_DEPTH) throw new Error('maximum resolution depth exceeded');
  name = normaliseName(name);
  let servers = startingPoint(name);
  const cnameChain = [];

  for (let step = 0; step < MAX_STEPS; step++) {
    if (now() > deadline) throw new Error('resolution budget exceeded');
    const response = await queryAny(servers, name, type, deadline);

    // RRSIG records covering `type` in this response, kept for DNSSEC validation.
    const sigsFor = (owner) => response.answers
      .filter((a) => a.type === 'RRSIG' && a.data.typeCovered === type && eqName(a.name, owner))
      .map((a) => a.data);

    // Direct answer for the requested type?
    const direct = response.answers.filter((a) => a.type === type && eqName(a.name, name));
    if (direct.length) {
      return { records: direct, cnames: cnameChain, rrsigs: sigsFor(name) };
    }

    // CNAME redirection?
    const cname = response.answers.find((a) => a.type === 'CNAME' && eqName(a.name, name));
    if (cname) {
      cnameChain.push(cname);
      const target = normaliseName(cname.data);
      // The target's records may already be in this same answer section.
      const inline = response.answers.filter((a) => a.type === type && eqName(a.name, target));
      if (inline.length) {
        return { records: inline, cnames: cnameChain, rrsigs: sigsFor(target) };
      }
      const sub = await resolveIterative(target, type, deadline, depth + 1);
      return {
        records: sub.records, cnames: cnameChain.concat(sub.cnames), rrsigs: sub.rrsigs, rcode: sub.rcode,
      };
    }

    // Referral to a child zone?
    const nsRecords = response.authorities.filter((a) => a.type === 'NS');
    if (nsRecords.length) {
      const zone = normaliseName(nsRecords[0].name);
      const glue = new Map();
      for (const extra of response.additionals) {
        if (extra.type === 'A') {
          const list = glue.get(normaliseName(extra.name)) || [];
          list.push(extra.data);
          glue.set(normaliseName(extra.name), list);
        }
      }

      let nextServers = [];
      for (const ns of nsRecords) {
        const glued = glue.get(normaliseName(ns.data));
        if (glued) nextServers.push(...glued);
      }

      // No usable glue — resolve a nameserver's address ourselves.
      if (nextServers.length === 0) {
        for (const ns of nsRecords) {
          if (now() > deadline) break;
          try {
            const addrs = await resolveNsAddresses(ns.data, deadline, depth);
            if (addrs.length) {
              nextServers = addrs;
              break;
            }
          } catch { /* try the next nameserver */ }
        }
      }

      if (nextServers.length === 0) {
        throw new Error(`no reachable nameservers for zone "${zone}"`);
      }

      const ttl = Math.max(30, Math.min(...nsRecords.map((r) => r.ttl || 0)) || 300);
      delegationCache.set(zone, nextServers, ttl * 1000);
      servers = nextServers;
      continue;
    }

    // Authoritative response with no answer and no referral: NODATA / NXDOMAIN.
    return { records: [], cnames: cnameChain, rrsigs: [], rcode: response.rcode || 'NOERROR' };
  }

  throw new Error(`delegation chain too long for "${name}"`);
}

// --- DNSSEC chain of trust ------------------------------------------------

// Cached, in-flight-deduplicated validated DNSKEY sets per zone.
const keysCache = new TtlCache(1000); // zone -> Promise<{ keys, secure }>

// Authoritative server IPs for a zone (root for the empty zone). Resolving the
// zone's NS records populates the delegation cache as a side effect.
async function getZoneServers(zone, deadline) {
  if (zone === '') return ROOT_SERVERS.slice();
  const cached = delegationCache.get(zone);
  if (cached) return cached.slice();
  await resolveIterative(zone, 'NS', deadline);
  const populated = delegationCache.get(zone);
  if (populated) return populated.slice();
  // Fall back to resolving the NS names ourselves.
  const addrs = await resolveNsAddresses(zone, deadline, 0).catch(() => []);
  if (addrs.length) return addrs;
  throw new Error(`could not find nameservers for zone "${zone}"`);
}

// Fetch the DNSKEY RRset (and its RRSIGs) for a zone from its own servers.
async function fetchDNSKEY(zone, deadline) {
  const qname = zone === '' ? '.' : zone;
  const servers = await getZoneServers(zone, deadline);
  const response = await queryAny(servers, qname, 'DNSKEY', deadline);
  const keys = response.answers.filter((a) => a.type === 'DNSKEY').map((a) => a.data);
  const rrsigs = response.answers
    .filter((a) => a.type === 'RRSIG' && a.data.typeCovered === 'DNSKEY')
    .map((a) => a.data);
  return { keys, rrsigs };
}

// Fetch the DS RRset (and its RRSIGs) for a zone from its PARENT's servers.
async function fetchDS(zone, deadline) {
  const parent = dnssec.parentOf(zone);
  const servers = await getZoneServers(parent, deadline);
  const response = await queryAny(servers, zone, 'DS', deadline);
  const records = response.answers
    .filter((a) => a.type === 'DS' && eqName(a.name, zone)).map((a) => a.data);
  const rrsigs = response.answers
    .filter((a) => a.type === 'RRSIG' && a.data.typeCovered === 'DS').map((a) => a.data);
  return { records, rrsigs };
}

// Recursively establish the validated DNSKEY set for a zone: validate the
// parent, then verify this zone's DS + DNSKEY against it. The crypto decisions
// live in the dnssec module; this function only supplies the network fetches.
async function computeValidatedKeys(zone, deadline) {
  if (zone === '') {
    const { keys, rrsigs } = await fetchDNSKEY('', deadline);
    return dnssec.checkRootKeys(keys, rrsigs);
  }

  const parent = await getValidatedKeys(dnssec.parentOf(zone), deadline);
  if (!parent.secure) return { keys: [], secure: false };

  const { records: dsRecords, rrsigs: dsSigs } = await fetchDS(zone, deadline);
  if (!dsRecords.length) return { keys: [], secure: false };

  const { keys, rrsigs } = await fetchDNSKEY(zone, deadline);
  return dnssec.checkDelegation(zone, keys, rrsigs, dsRecords, dsSigs, parent.keys);
}

function getValidatedKeys(zone, deadline) {
  zone = normaliseName(zone);
  const cached = keysCache.get(zone);
  if (cached) return cached;
  const promise = computeValidatedKeys(zone, deadline);
  keysCache.set(zone, promise, 3600 * 1000);
  // Don't cache failures — allow a retry on the next request.
  promise.catch(() => {
    if (keysCache.get(zone) === promise) keysCache.delete(zone);
  });
  return promise;
}

// Determine whether an answer RRset is DNSSEC-authenticated: the signer zone's
// keys must chain to the root anchor, and an RRSIG must verify over the RRset.
async function isAuthenticated(name, type, records, rrsigs, deadline) {
  if (!records.length || !rrsigs.length) return false;
  const sig = rrsigs.find((s) => s.typeCovered === type);
  if (!sig) return false;
  const { keys, secure } = await getValidatedKeys(normaliseName(sig.signersName), deadline);
  if (!secure) return false;
  return dnssec.verifyRRset({ name: normaliseName(name), type, records }, rrsigs, keys);
}

// Cache-free chain walk that records each step, for diagnosing why validation
// succeeds or fails in a live environment.
async function diagnoseChain(zone, deadline, trace) {
  if (zone === '') {
    const { keys, rrsigs } = await fetchDNSKEY('', deadline);
    trace.push(`root DNSKEY: ${keys.length} keys, ${rrsigs.length} rrsig(s)`);
    const r = dnssec.checkRootKeys(keys, rrsigs);
    trace.push(`root anchor check: secure=${r.secure}`);
    return r;
  }
  const parent = await diagnoseChain(dnssec.parentOf(zone), deadline, trace);
  if (!parent.secure) { trace.push(`${zone}: parent insecure, stopping`); return { keys: [], secure: false }; }
  const { records: ds, rrsigs: dsSigs } = await fetchDS(zone, deadline);
  trace.push(`${zone} DS: ${ds.length} record(s), ${dsSigs.length} rrsig(s)`);
  if (!ds.length) { trace.push(`${zone}: no DS at parent (unsigned/insecure delegation)`); return { keys: [], secure: false }; }
  const { keys, rrsigs } = await fetchDNSKEY(zone, deadline);
  trace.push(`${zone} DNSKEY: ${keys.length} keys, ${rrsigs.length} rrsig(s)`);
  const r = dnssec.checkDelegation(zone, keys, rrsigs, ds, dsSigs, parent.keys);
  trace.push(`${zone} delegation check: secure=${r.secure}`);
  return r;
}

// Run a fully-traced DNSSEC validation for one name/type, bypassing all caches.
async function diagnose(name, type = 'A') {
  const trace = [];
  const deadline = now() + RESOLVE_BUDGET_MS * 2;
  const target = normaliseName(name);
  try {
    const { records, rrsigs } = await resolveIterative(target, type, deadline);
    const owner = records.length ? normaliseName(records[0].name) : target;
    trace.push(`resolve ${type} ${target}: ${records.length} record(s), ${rrsigs.length} rrsig(s)`);
    if (!records.length) return { ad: false, trace };
    if (!rrsigs.length) { trace.push('no RRSIGs in answer (zone unsigned, or DO bit not honored)'); return { ad: false, trace }; }
    const sig = rrsigs.find((s) => s.typeCovered === type);
    trace.push(`signer zone: ${sig ? sig.signersName : '(none)'}`);
    if (!sig) return { ad: false, trace };
    const chain = await diagnoseChain(normaliseName(sig.signersName), deadline, trace);
    if (!chain.secure) return { ad: false, trace };
    const ad = dnssec.verifyRRset({ name: owner, type, records: records.map((r) => r.data) }, rrsigs, chain.keys);
    trace.push(`final RRSIG verification over ${type} RRset: ${ad}`);
    return { ad, trace };
  } catch (e) {
    trace.push(`ERROR: ${e.message}`);
    return { ad: false, trace };
  }
}

// --- Public API -----------------------------------------------------------

function ensureTrailingDot(name) {
  return name.endsWith('.') ? name : `${name}.`;
}

// Render a decoded record's rdata as the string form Cloudflare's DoH API
// uses, so downstream formatting stays identical across both backends.
function formatRecordData(record) {
  switch (record.type) {
    case 'A':
    case 'AAAA':
      return record.data;
    case 'MX':
      return `${record.data.preference} ${ensureTrailingDot(record.data.exchange)}`;
    case 'TXT': {
      const parts = Array.isArray(record.data) ? record.data : [record.data];
      const text = parts.map((p) => (Buffer.isBuffer(p) ? p.toString('utf8') : String(p))).join('');
      return `"${text}"`;
    }
    case 'NS':
    case 'CNAME':
    case 'PTR':
      return ensureTrailingDot(record.data);
    case 'CAA': {
      const value = Buffer.isBuffer(record.data.value) ? record.data.value.toString('utf8') : String(record.data.value);
      return `${record.data.flags} ${record.data.tag} "${value}"`;
    }
    default:
      return String(record.data);
  }
}

const RCODE_TO_INT = { NOERROR: 0, FORMERR: 1, SERVFAIL: 2, NXDOMAIN: 3, NOTIMP: 4, REFUSED: 5 };

// Resolve `name`/`type` from the root and return a Cloudflare-DoH-shaped
// object: { Status, AD, Question: [...], Answer: [...] }. When `validate` is
// true (the default) the DNSSEC chain of trust is checked to set the AD flag.
// Concurrent identical calls share one resolution.
function resolve(name, type, validate = true) {
  const typeStr = String(type).toUpperCase();
  if (!TYPE_TO_INT[typeStr]) return Promise.reject(new Error(`unsupported record type: ${type}`));
  const key = `${normaliseName(name)}|${typeStr}|${validate}`;
  return shared(inflightResolves, key, () => resolveUncached(name, typeStr, validate));
}

async function resolveUncached(name, typeStr, validate) {
  const typeInt = TYPE_TO_INT[typeStr];
  const deadline = now() + RESOLVE_BUDGET_MS;
  const { records, cnames, rrsigs, rcode } = await resolveIterative(name, typeStr, deadline);

  // Validate the DNSSEC chain of trust for the answer. Any failure (unsigned
  // zone, broken chain, or timeout) simply means "not authenticated".
  let authenticated = false;
  if (validate) {
    try {
      // The signed RRset is owned by the final CNAME target, not necessarily
      // the queried name.
      const owner = records.length ? records[0].name : name;
      authenticated = await isAuthenticated(
        normaliseName(owner), typeStr, records.map((r) => r.data), rrsigs, deadline,
      );
    } catch { authenticated = false; }
  }

  const answer = [];
  for (const c of cnames) {
    answer.push({
      name: normaliseName(c.name),
      type: TYPE_TO_INT.CNAME,
      TTL: c.ttl,
      data: ensureTrailingDot(c.data),
    });
  }
  for (const r of records) {
    answer.push({
      name: normaliseName(r.name),
      type: TYPE_TO_INT[r.type] || r.type,
      TTL: r.ttl,
      data: formatRecordData(r),
    });
  }

  return {
    Status: records.length ? 0 : (RCODE_TO_INT[rcode] ?? 0),
    AD: authenticated,
    Question: [{ name: normaliseName(name), type: typeInt }],
    Answer: answer,
  };
}

module.exports = {
  resolve,
  diagnose,
  _internal: {
    buildQuery,
    formatRecordData,
    startingPoint,
    TYPE_TO_INT,
    ROOT_SERVERS,
    decode: dnsPacket.decode,
    caches: { delegationCache, nsAddrCache, keysCache },
    // Replace the network transport (server, name, type, timeout) => response.
    setQueryFn(fn) { queryServer = fn || networkQuery; },
    clearCaches() {
      delegationCache.clear();
      nsAddrCache.clear();
      keysCache.clear();
      inflightResolves.clear();
      inflightNsAddrs.clear();
    },
  },
};
