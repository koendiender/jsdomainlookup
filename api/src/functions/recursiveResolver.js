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
const TYPE_TO_INT = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };

// Short-lived, process-wide caches so multiple queries for the same domain
// (A, AAAA, MX, TXT, NS, PTR ...) can reuse the delegation chain we already
// discovered instead of walking from the root every single time.
const delegationCache = new Map(); // zone -> { servers: string[], expires: number }
const nsAddrCache = new Map();      // ns name -> { addrs: string[], expires: number }

function now() {
  return Date.now();
}

function cacheGet(map, key) {
  const entry = map.get(key);
  if (!entry) return null;
  if (entry.expires <= now()) {
    map.delete(key);
    return null;
  }
  return entry;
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
    // Advertise a larger UDP payload via EDNS(0) to reduce truncation.
    additionals: [{ type: 'OPT', name: '.', udpPayloadSize: EDNS_UDP_SIZE }],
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

async function queryServer(server, name, type, timeout) {
  const { id, buffer } = buildQuery(name, type);
  const response = await udpQuery(server, buffer, id, timeout);
  if (response.flag_tc) {
    return tcpQuery(server, buffer, id, timeout);
  }
  return response;
}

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

// Pick the deepest cached delegation whose zone is an ancestor of `name`,
// so we can skip re-walking the top of the tree.
function startingPoint(name) {
  let servers = ROOT_SERVERS.slice();
  let bestLen = -1;
  const target = normaliseName(name);
  for (const [zone, entry] of delegationCache) {
    if (entry.expires <= now()) continue;
    if (target === zone || target.endsWith(`.${zone}`) || zone === '') {
      if (zone.length > bestLen) {
        bestLen = zone.length;
        servers = entry.servers;
      }
    }
  }
  return servers.slice();
}

async function resolveNsAddresses(nsName, deadline, depth) {
  const key = normaliseName(nsName);
  const cached = cacheGet(nsAddrCache, key);
  if (cached) return cached.addrs;
  const result = await resolveIterative(key, 'A', deadline, depth + 1);
  const addrs = result.records.map((r) => r.data).filter((ip) => ip && !ip.includes(':'));
  if (addrs.length) {
    const ttl = Math.max(30, Math.min(...result.records.map((r) => r.ttl || 0)) || 300);
    nsAddrCache.set(key, { addrs, expires: now() + ttl * 1000 });
  }
  return addrs;
}

async function resolveIterative(name, type, deadline, depth = 0) {
  if (depth > MAX_DEPTH) throw new Error('maximum resolution depth exceeded');
  name = normaliseName(name);
  let servers = startingPoint(name);
  const cnameChain = [];

  for (let step = 0; step < MAX_STEPS; step++) {
    if (now() > deadline) throw new Error('resolution budget exceeded');
    const response = await queryAny(servers, name, type, deadline);

    // Direct answer for the requested type?
    const direct = response.answers.filter((a) => a.type === type && eqName(a.name, name));
    if (direct.length) {
      return { records: direct, cnames: cnameChain };
    }

    // CNAME redirection?
    const cname = response.answers.find((a) => a.type === 'CNAME' && eqName(a.name, name));
    if (cname) {
      cnameChain.push(cname);
      const target = normaliseName(cname.data);
      // The target's records may already be in this same answer section.
      const inline = response.answers.filter((a) => a.type === type && eqName(a.name, target));
      if (inline.length) {
        return { records: inline, cnames: cnameChain };
      }
      const sub = await resolveIterative(target, type, deadline, depth + 1);
      return { records: sub.records, cnames: cnameChain.concat(sub.cnames) };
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
      delegationCache.set(zone, { servers: nextServers, expires: now() + ttl * 1000 });
      servers = nextServers;
      continue;
    }

    // Authoritative response with no answer and no referral: NODATA / NXDOMAIN.
    return { records: [], cnames: cnameChain };
  }

  throw new Error(`delegation chain too long for "${name}"`);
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
    default:
      return String(record.data);
  }
}

// Resolve `name`/`type` from the root and return a Cloudflare-DoH-shaped
// object: { Status, AD, Question: [...], Answer: [...] }.
async function resolve(name, type) {
  const typeStr = String(type).toUpperCase();
  const typeInt = TYPE_TO_INT[typeStr];
  if (!typeInt) throw new Error(`unsupported record type: ${type}`);

  const deadline = now() + RESOLVE_BUDGET_MS;
  const { records, cnames } = await resolveIterative(name, typeStr, deadline);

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
    Status: 0,
    // We do not perform DNSSEC validation, so the answer is not authenticated.
    AD: false,
    Question: [{ name: normaliseName(name), type: typeInt }],
    Answer: answer,
  };
}

module.exports = {
  resolve,
  _internal: { buildQuery, formatRecordData, TYPE_TO_INT, decode: dnsPacket.decode },
};
