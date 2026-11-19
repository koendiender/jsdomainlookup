// DNSSEC validation for the recursive resolver.
//
// Given an answer RRset and the resolver's ability to fetch DNSKEY/DS records,
// this verifies the RRSIG signature chain from the root trust anchor down to
// the signer zone, so the resolver can honestly report whether an answer is
// authenticated (the "AD" bit that Cloudflare's resolver sets after it
// validates DNSSEC).
//
// The DNS wire encoding/decoding is handled by dns-packet elsewhere; this
// module deals with canonical RR forms (RFC 4034), key-tag/DS computation, and
// signature verification via Node's crypto module.

const crypto = require('crypto');

// Numeric RR type codes, including the DNSSEC meta-types.
const TYPE_INT = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28,
  DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48, NSEC3: 50,
};

// The IANA root zone trust anchors (https://data.iana.org/root-anchors/).
// KSK-2017 (key tag 20326) and KSK-2024 (key tag 38696). The root DNSKEY RRset
// has been signed by KSK-2024 since the October 2026 rollover, so both must be
// trusted: any anchored KSK that signs the root DNSKEY RRset is accepted.
const ROOT_ANCHORS = [
  {
    keyTag: 38696,
    algorithm: 8,
    digestType: 2,
    digest: Buffer.from('683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16', 'hex'),
  },
  {
    keyTag: 20326,
    algorithm: 8,
    digestType: 2,
    digest: Buffer.from('E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D', 'hex'),
  },
];

function u16(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n & 0xffff, 0);
  return b;
}

function u32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

// Canonical (RFC 4034 §6.1) wire form of a domain name: lowercase, no
// compression, root-terminated.
function encodeCanonicalName(name) {
  const n = name.replace(/\.$/, '').toLowerCase();
  if (n === '') return Buffer.from([0]);
  const bufs = [];
  for (const label of n.split('.')) {
    const b = Buffer.from(label, 'ascii');
    bufs.push(Buffer.from([b.length]), b);
  }
  bufs.push(Buffer.from([0]));
  return Buffer.concat(bufs);
}

// DNSKEY RDATA on the wire: flags(2) protocol(1)=3 algorithm(1) publicKey.
function dnskeyRdata(key) {
  return Buffer.concat([u16(key.flags), Buffer.from([3, key.algorithm]), key.key]);
}

// RFC 4034 Appendix B key tag (for all algorithms except the obsolete alg 1).
function keyTag(key) {
  const rdata = dnskeyRdata(key);
  let ac = 0;
  for (let i = 0; i < rdata.length; i++) {
    ac += (i & 1) ? rdata[i] : rdata[i] << 8;
  }
  ac += (ac >> 16) & 0xffff;
  return ac & 0xffff;
}

const DIGEST_ALG = { 1: 'sha1', 2: 'sha256', 4: 'sha384' };

// RFC 4034 §5.1.4 DS digest = H(canonical owner name | DNSKEY RDATA).
function computeDS(ownerName, key, digestType) {
  const hashName = DIGEST_ALG[digestType];
  if (!hashName) return null;
  const data = Buffer.concat([encodeCanonicalName(ownerName), dnskeyRdata(key)]);
  return {
    keyTag: keyTag(key),
    algorithm: key.algorithm,
    digestType,
    digest: crypto.createHash(hashName).update(data).digest(),
  };
}

// Canonical RDATA (RFC 4034 §6.2) for the record types we sign/verify. Domain
// names embedded in the RDATA of these older types are lowercased.
function canonicalRdata(type, data) {
  switch (type) {
    case 'A': {
      const parts = data.split('.').map((p) => parseInt(p, 10));
      return Buffer.from(parts);
    }
    case 'AAAA': {
      const words = expandIPv6(data);
      const buf = Buffer.alloc(16);
      words.forEach((w, i) => buf.writeUInt16BE(w, i * 2));
      return buf;
    }
    case 'NS':
    case 'CNAME':
    case 'PTR':
      return encodeCanonicalName(data);
    case 'MX':
      return Buffer.concat([u16(data.preference), encodeCanonicalName(data.exchange)]);
    case 'TXT': {
      const parts = Array.isArray(data) ? data : [data];
      const bufs = [];
      for (const p of parts) {
        const b = Buffer.isBuffer(p) ? p : Buffer.from(String(p), 'utf8');
        bufs.push(Buffer.from([b.length]), b);
      }
      return Buffer.concat(bufs);
    }
    case 'DNSKEY':
      return dnskeyRdata(data);
    case 'DS':
      return Buffer.concat([u16(data.keyTag), Buffer.from([data.algorithm, data.digestType]), data.digest]);
    default:
      throw new Error(`canonicalRdata: unsupported type ${type}`);
  }
}

function expandIPv6(ip) {
  let head = ip;
  let tail = '';
  if (ip.includes('::')) {
    [head, tail] = ip.split('::');
  }
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const missing = 8 - left.length - right.length;
  const words = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right];
  return words.map((w) => parseInt(w || '0', 16));
}

// The RRSIG RDATA up to but excluding the signature, per RFC 4034 §3.1.8.1 —
// this is prepended to the canonical RRset to form the signed data.
function rrsigSignedHeader(sig) {
  return Buffer.concat([
    u16(TYPE_INT[sig.typeCovered] || 0),
    Buffer.from([sig.algorithm, sig.labels]),
    u32(sig.originalTTL),
    u32(sig.expiration),
    u32(sig.inception),
    u16(sig.keyTag),
    encodeCanonicalName(sig.signersName),
  ]);
}

// Build the data an RRSIG signs: RRSIG header || sorted canonical RRs.
function buildSignedData(rrset, sig) {
  const owner = encodeCanonicalName(rrset.name);
  const typeInt = TYPE_INT[rrset.type];
  const encoded = rrset.records.map((rec) => canonicalRdata(rrset.type, rec));
  // RFC 4034 §6.3: RRs are sorted by their canonical RDATA.
  encoded.sort(Buffer.compare);
  const rrs = encoded.map((rdata) => Buffer.concat([
    owner,
    u16(typeInt),
    u16(1), // class IN
    u32(sig.originalTTL),
    u16(rdata.length),
    rdata,
  ]));
  return Buffer.concat([rrsigSignedHeader(sig), ...rrs]);
}

// Construct a Node public-key object from a DNSKEY's algorithm + raw key bytes.
function buildPublicKey(key) {
  const alg = key.algorithm;
  const raw = key.key;
  // RSA family (RFC 3110): 5/7 RSASHA1, 8 RSASHA256, 10 RSASHA512.
  if (alg === 5 || alg === 7 || alg === 8 || alg === 10) {
    let offset = 0;
    let expLen = raw[0];
    offset = 1;
    if (expLen === 0) {
      expLen = raw.readUInt16BE(1);
      offset = 3;
    }
    const exponent = raw.slice(offset, offset + expLen);
    const modulus = raw.slice(offset + expLen);
    return crypto.createPublicKey({
      key: { kty: 'RSA', n: modulus.toString('base64url'), e: exponent.toString('base64url') },
      format: 'jwk',
    });
  }
  // ECDSA: 13 P-256/SHA-256, 14 P-384/SHA-384. Key is raw X||Y.
  if (alg === 13 || alg === 14) {
    const crv = alg === 13 ? 'P-256' : 'P-384';
    const half = raw.length / 2;
    const x = raw.slice(0, half);
    const y = raw.slice(half);
    return crypto.createPublicKey({
      key: { kty: 'EC', crv, x: x.toString('base64url'), y: y.toString('base64url') },
      format: 'jwk',
    });
  }
  // EdDSA: 15 Ed25519, 16 Ed448.
  if (alg === 15 || alg === 16) {
    const crv = alg === 15 ? 'Ed25519' : 'Ed448';
    return crypto.createPublicKey({
      key: { kty: 'OKP', crv, x: raw.toString('base64url') },
      format: 'jwk',
    });
  }
  throw new Error(`unsupported DNSSEC algorithm ${alg}`);
}

const HASH_ALG = { 5: 'sha1', 7: 'sha1', 8: 'sha256', 10: 'sha512', 13: 'sha256', 14: 'sha384' };

function verifySignature(alg, signedData, key, signature) {
  const publicKey = buildPublicKey(key);
  // EdDSA uses a null hash algorithm with crypto.verify.
  if (alg === 15 || alg === 16) {
    return crypto.verify(null, signedData, publicKey, signature);
  }
  const hash = HASH_ALG[alg];
  if (!hash) return false;
  // ECDSA signatures in DNSSEC are the raw r||s pair (IEEE P1363), not DER.
  const opts = (alg === 13 || alg === 14)
    ? { key: publicKey, dsaEncoding: 'ieee-p1363' }
    : publicKey;
  return crypto.verify(hash, signedData, opts, signature);
}

// Verify that `rrset` is covered by a valid RRSIG produced by one of `keys`.
// rrset = { name, type, records: [rdata-objects] }; rrsigs = decoded RRSIG data.
function verifyRRset(rrset, rrsigs, keys, atTime = Math.floor(Date.now() / 1000)) {
  for (const sig of rrsigs) {
    if (sig.typeCovered !== rrset.type) continue;
    if (atTime < sig.inception || atTime > sig.expiration) continue;
    const candidates = keys.filter((k) => k.algorithm === sig.algorithm && keyTag(k) === sig.keyTag);
    for (const key of candidates) {
      try {
        const signedData = buildSignedData(rrset, sig);
        if (verifySignature(sig.algorithm, signedData, key, sig.signature)) return true;
      } catch { /* try the next key/signature */ }
    }
  }
  return false;
}

function parentOf(zone) {
  const dot = zone.indexOf('.');
  return dot < 0 ? '' : zone.slice(dot + 1);
}

// Does `key` hash to the digest published in DS record `ds` for `zone`?
// `ds.digest` may be a Buffer (decoded DS record) or a hex string (trust anchor).
function dsMatchesKey(zone, key, ds) {
  const computed = computeDS(zone, key, ds.digestType);
  if (!computed) return false;
  const dsDigest = Buffer.isBuffer(ds.digest) ? ds.digest : Buffer.from(ds.digest, 'hex');
  return computed.keyTag === ds.keyTag
    && key.algorithm === ds.algorithm && computed.digest.equals(dsDigest);
}

// Validate the root DNSKEY set against the hardcoded trust anchor(s): a KSK
// must match an anchor DS and must sign the DNSKEY RRset. Returns the trusted
// key set on success.
function checkRootKeys(keys, dnskeyRRsigs, anchors = ROOT_ANCHORS) {
  // Every published KSK that matches an anchor may sign the DNSKEY RRset (during
  // a rollover the old key can still be published while the new one signs).
  const anchored = keys.filter((k) => anchors.some((a) => dsMatchesKey('', k, a)));
  if (anchored.length
    && verifyRRset({ name: '', type: 'DNSKEY', records: keys }, dnskeyRRsigs, anchored)) {
    return { keys, secure: true };
  }
  return { keys: [], secure: false };
}

// Validate a delegation: the DS RRset must be signed by the (already trusted)
// parent keys, and a DS-matched KSK must sign this zone's DNSKEY RRset. A zone
// with no DS is treated as insecure (unsigned delegation).
function checkDelegation(zone, dnskeys, dnskeyRRsigs, dsRecords, dsRRsigs, parentKeys) {
  if (!dsRecords.length) return { keys: [], secure: false };
  if (!verifyRRset({ name: zone, type: 'DS', records: dsRecords }, dsRRsigs, parentKeys)) {
    return { keys: [], secure: false };
  }
  for (const ds of dsRecords) {
    const ksk = dnskeys.find((k) => dsMatchesKey(zone, k, ds));
    if (ksk && verifyRRset({ name: zone, type: 'DNSKEY', records: dnskeys }, dnskeyRRsigs, [ksk])) {
      return { keys: dnskeys, secure: true };
    }
  }
  return { keys: [], secure: false };
}

module.exports = {
  TYPE_INT,
  ROOT_ANCHORS,
  keyTag,
  computeDS,
  buildSignedData,
  verifyRRset,
  verifySignature,
  encodeCanonicalName,
  parentOf,
  dsMatchesKey,
  checkRootKeys,
  checkDelegation,
};
