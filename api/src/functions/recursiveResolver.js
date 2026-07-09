// A self-contained recursive (iterative-from-root) DNS resolver.
//
// This lets the application answer DNS queries entirely on its own, walking
// the delegation chain from the root servers down to the authoritative name
// servers, instead of delegating recursion to Cloudflare's DNS-over-HTTPS
// endpoint. It speaks the raw DNS wire protocol over UDP (with a TCP fallback
// for truncated responses) and deliberately has no external dependencies.
//
// The public `resolve()` function returns an object shaped like the
// Cloudflare/Google DoH JSON response so the rest of the app can consume it
// without caring which backend produced it.

const dgram = require('dgram');
const net = require('net');

// Per-query network timeout and an upper bound on delegation-chain steps.
const QUERY_TIMEOUT_MS = 3000;
const MAX_STEPS = 32;
const MAX_DEPTH = 10;
// Overall wall-clock budget for a single resolve() call.
const RESOLVE_BUDGET_MS = 10000;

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

const TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };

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

// --- Wire-format encoding -------------------------------------------------

function normaliseName(name) {
  return name.replace(/\.$/, '').toLowerCase();
}

function encodeName(name) {
  const trimmed = name.replace(/\.$/, '');
  const bufs = [];
  if (trimmed.length > 0) {
    for (const label of trimmed.split('.')) {
      if (label.length === 0) continue;
      const b = Buffer.from(label, 'ascii');
      if (b.length > 63) throw new Error('label too long');
      bufs.push(Buffer.from([b.length]));
      bufs.push(b);
    }
  }
  bufs.push(Buffer.from([0]));
  return Buffer.concat(bufs);
}

function buildQuery(name, type) {
  const id = Math.floor(Math.random() * 65536);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  // Flags: QR=0, Opcode=0, RD=0 — iterative queries so servers hand back
  // referrals rather than recursing on our behalf.
  header.writeUInt16BE(0x0000, 2);
  header.writeUInt16BE(1, 4); // QDCOUNT
  const question = Buffer.alloc(4);
  question.writeUInt16BE(type, 0);
  question.writeUInt16BE(1, 2); // QCLASS = IN
  return { id, buffer: Buffer.concat([header, encodeName(name), question]) };
}

// --- Wire-format decoding -------------------------------------------------

function decodeName(buf, offset) {
  const labels = [];
  let pos = offset;
  let end = offset;
  let jumped = false;
  let guard = 0;
  while (true) {
    if (guard++ > 255) throw new Error('name decompression loop');
    const len = buf[pos];
    if (len === undefined) throw new Error('name out of bounds');
    if ((len & 0xc0) === 0xc0) {
      const pointer = ((len & 0x3f) << 8) | buf[pos + 1];
      if (!jumped) end = pos + 2;
      pos = pointer;
      jumped = true;
      continue;
    }
    if (len === 0) {
      if (!jumped) end = pos + 1;
      break;
    }
    labels.push(buf.slice(pos + 1, pos + 1 + len).toString('ascii'));
    pos += 1 + len;
  }
  return { name: labels.join('.'), end };
}

function formatIPv6(buf, offset) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(buf.readUInt16BE(offset + i));
  // Compress the longest run of zero groups per RFC 5952.
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart < 0) curStart = i;
      curLen++;
      if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  const parts = groups.map((g) => g.toString(16));
  if (bestLen > 1) {
    const before = parts.slice(0, bestStart).join(':');
    const after = parts.slice(bestStart + bestLen).join(':');
    return `${before}::${after}`;
  }
  return parts.join(':');
}

function decodeRdata(buf, offset, rdlength, type) {
  switch (type) {
    case TYPES.A:
      return `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
    case TYPES.AAAA:
      return formatIPv6(buf, offset);
    case TYPES.NS:
    case TYPES.CNAME:
    case TYPES.PTR:
      return decodeName(buf, offset).name;
    case TYPES.MX:
      return {
        preference: buf.readUInt16BE(offset),
        exchange: decodeName(buf, offset + 2).name,
      };
    case TYPES.TXT: {
      const parts = [];
      let p = offset;
      const stop = offset + rdlength;
      while (p < stop) {
        const l = buf[p];
        p += 1;
        parts.push(buf.slice(p, p + l).toString('utf8'));
        p += l;
      }
      return parts.join('');
    }
    case TYPES.SOA: {
      const mn = decodeName(buf, offset);
      const rn = decodeName(buf, mn.end);
      return { mname: mn.name, rname: rn.name };
    }
    default:
      return buf.slice(offset, offset + rdlength).toString('hex');
  }
}

function decodeMessage(buf) {
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const rcode = flags & 0x0f;
  const tc = (flags >> 9) & 1;
  const qdcount = buf.readUInt16BE(4);
  const ancount = buf.readUInt16BE(6);
  const nscount = buf.readUInt16BE(8);
  const arcount = buf.readUInt16BE(10);

  let offset = 12;
  const questions = [];
  for (let i = 0; i < qdcount; i++) {
    const { name, end } = decodeName(buf, offset);
    offset = end;
    const type = buf.readUInt16BE(offset);
    offset += 4; // type + class
    questions.push({ name, type });
  }

  const readRecords = (count) => {
    const records = [];
    for (let i = 0; i < count; i++) {
      const { name, end } = decodeName(buf, offset);
      offset = end;
      const type = buf.readUInt16BE(offset);
      offset += 2;
      offset += 2; // class
      const ttl = buf.readUInt32BE(offset);
      offset += 4;
      const rdlength = buf.readUInt16BE(offset);
      offset += 2;
      const data = decodeRdata(buf, offset, rdlength, type);
      offset += rdlength;
      records.push({ name, type, ttl, data });
    }
    return records;
  };

  const answers = readRecords(ancount);
  const authorities = readRecords(nscount);
  const additionals = readRecords(arcount);
  return { id, flags, rcode, tc, questions, answers, authorities, additionals };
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
        decoded = decodeMessage(msg);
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
          finish(null, decodeMessage(buffer.slice(2, 2 + expected)));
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
  if (response.tc) {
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
  const result = await resolveIterative(key, TYPES.A, deadline, depth + 1);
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
    const cname = response.answers.find((a) => a.type === TYPES.CNAME && eqName(a.name, name));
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
    const nsRecords = response.authorities.filter((a) => a.type === TYPES.NS);
    if (nsRecords.length) {
      const zone = normaliseName(nsRecords[0].name);
      const glue = new Map();
      for (const extra of response.additionals) {
        if (extra.type === TYPES.A) {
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
    case TYPES.A:
    case TYPES.AAAA:
      return record.data;
    case TYPES.MX:
      return `${record.data.preference} ${ensureTrailingDot(record.data.exchange)}`;
    case TYPES.TXT:
      return `"${record.data}"`;
    case TYPES.NS:
    case TYPES.CNAME:
    case TYPES.PTR:
      return ensureTrailingDot(record.data);
    default:
      return String(record.data);
  }
}

// Resolve `name`/`type` from the root and return a Cloudflare-DoH-shaped
// object: { Status, AD, Question: [...], Answer: [...] }.
async function resolve(name, type) {
  const typeInt = typeof type === 'string' ? TYPES[type.toUpperCase()] : type;
  if (!typeInt) throw new Error(`unsupported record type: ${type}`);

  const deadline = now() + RESOLVE_BUDGET_MS;
  const { records, cnames } = await resolveIterative(name, typeInt, deadline);

  const answer = [];
  for (const c of cnames) {
    answer.push({
      name: normaliseName(c.name),
      type: TYPES.CNAME,
      TTL: c.ttl,
      data: ensureTrailingDot(c.data),
    });
  }
  for (const r of records) {
    answer.push({
      name: normaliseName(r.name),
      type: r.type,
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
  _internal: { decodeMessage, buildQuery, encodeName, decodeName, formatIPv6, formatRecordData, TYPES },
};
