// Builds DNSSEC-signed records with freshly generated keys, and a fake
// root -> com -> example.com DNS tree that the recursive resolver can be
// pointed at instead of the network.

const crypto = require('crypto');
const dnssec = require('../../src/functions/dnssec');

// Generate a DNSKEY (flags 257 = KSK) and its private key for an algorithm.
function generateKey(algorithm) {
  let privateKey;
  let publicKey;
  let raw;
  if (algorithm === 13) {
    ({ privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }));
    const jwk = publicKey.export({ format: 'jwk' });
    raw = Buffer.concat([Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  } else if (algorithm === 15) {
    ({ privateKey, publicKey } = crypto.generateKeyPairSync('ed25519'));
    raw = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
  } else if (algorithm === 8) {
    ({ privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }));
    const jwk = publicKey.export({ format: 'jwk' });
    const e = Buffer.from(jwk.e, 'base64url');
    raw = Buffer.concat([Buffer.from([e.length]), e, Buffer.from(jwk.n, 'base64url')]);
  } else {
    throw new Error(`test helper: unsupported algorithm ${algorithm}`);
  }
  return { dnskey: { flags: 257, algorithm, key: raw }, privateKey };
}

function labelCount(name) {
  const n = name.replace(/\.$/, '');
  return n === '' ? 0 : n.split('.').length;
}

// Produce RRSIG data covering `rrset` ({ name, type, records }) signed by
// `signer` (from generateKey) on behalf of zone `signersName`.
function signRRset(rrset, signer, signersName, opts = {}) {
  const t = Math.floor(Date.now() / 1000);
  const sig = {
    typeCovered: rrset.type,
    algorithm: signer.dnskey.algorithm,
    labels: labelCount(rrset.name),
    originalTTL: opts.ttl ?? 3600,
    inception: opts.inception ?? t - 3600,
    expiration: opts.expiration ?? t + 86400,
    keyTag: dnssec.keyTag(signer.dnskey),
    signersName,
  };
  const data = dnssec.buildSignedData(rrset, sig);
  const alg = signer.dnskey.algorithm;
  if (alg === 15) {
    sig.signature = crypto.sign(null, data, signer.privateKey);
  } else if (alg === 13) {
    sig.signature = crypto.sign('sha256', data, { key: signer.privateKey, dsaEncoding: 'ieee-p1363' });
  } else {
    sig.signature = crypto.sign('sha256', data, signer.privateKey);
  }
  return sig;
}

// --- Fake DNS tree ---------------------------------------------------------

const COM_SERVER = '10.0.0.1';
const EXAMPLE_SERVER = '10.0.0.2';

function rr(name, type, data, ttl = 3600) {
  return { name, type, class: 'IN', ttl, data };
}

function rrsigRR(name, sig) {
  return rr(name, 'RRSIG', sig);
}

// Build a signed tree and a transport function answering queries against it.
// Returns { transport, rootAnchor, queries } where `queries` logs every query.
function buildFakeTree({ signExample = true } = {}) {
  const root = generateKey(13);
  const com = generateKey(13);
  const example = generateKey(15);

  const dnskeySet = (zone, key) => {
    const rrset = { name: zone, type: 'DNSKEY', records: [key.dnskey] };
    return [rr(zone === '' ? '.' : zone, 'DNSKEY', key.dnskey), rrsigRR(zone === '' ? '.' : zone, signRRset(rrset, key, zone))];
  };
  const dsSet = (zone, childKey, parentKey, parentZone) => {
    const ds = dnssec.computeDS(zone, childKey.dnskey, 2);
    const sig = signRRset({ name: zone, type: 'DS', records: [ds] }, parentKey, parentZone);
    return [rr(zone, 'DS', ds), rrsigRR(zone, sig)];
  };

  const exampleA = ['93.184.215.14'];
  const exampleAnswer = [
    ...exampleA.map((ip) => rr('example.com', 'A', ip, 300)),
    ...(signExample
      ? [rrsigRR('example.com', signRRset({ name: 'example.com', type: 'A', records: exampleA }, example, 'example.com'))]
      : []),
  ];

  const empty = () => ({ rcode: 'NOERROR', answers: [], authorities: [], additionals: [] });
  const queries = [];

  function answer(server, name, type) {
    const res = empty();
    const isRoot = !server.startsWith('10.');
    if (isRoot) {
      if (name === '.' && type === 'DNSKEY') res.answers = dnskeySet('', root);
      else if (name === 'com' && type === 'DS') res.answers = dsSet('com', com, root, '');
      else if (name === 'com' || name.endsWith('.com')) {
        res.authorities = [rr('com', 'NS', 'ns.com')];
        res.additionals = [rr('ns.com', 'A', COM_SERVER)];
      } else res.rcode = 'NXDOMAIN';
      return res;
    }
    if (server === COM_SERVER) {
      if (name === 'com' && type === 'DNSKEY') res.answers = dnskeySet('com', com);
      else if (name === 'com' && type === 'NS') res.answers = [rr('com', 'NS', 'ns.com')];
      else if (name === 'example.com' && type === 'DS') {
        if (signExample) res.answers = dsSet('example.com', example, com, 'com');
      } else if (name === 'example.com' || name.endsWith('.example.com')) {
        res.authorities = [rr('example.com', 'NS', 'ns.example.com')];
        res.additionals = [rr('ns.example.com', 'A', EXAMPLE_SERVER)];
      } else res.rcode = 'NXDOMAIN';
      return res;
    }
    if (server === EXAMPLE_SERVER) {
      if (name === 'example.com' && type === 'DNSKEY') res.answers = dnskeySet('example.com', example);
      else if (name === 'example.com' && type === 'A') res.answers = exampleAnswer;
      else if (name === 'example.com' && type === 'NS') res.answers = [rr('example.com', 'NS', 'ns.example.com')];
      else if (name === 'www.example.com') res.answers = [rr('www.example.com', 'CNAME', 'example.com', 300)];
      else if (name === 'example.com') res.authorities = [rr('example.com', 'SOA', {})];
      else {
        res.rcode = 'NXDOMAIN';
        res.authorities = [rr('example.com', 'SOA', {})];
      }
      return res;
    }
    throw new Error(`unknown server ${server}`);
  }

  async function transport(server, name, type) {
    queries.push({ server, name, type });
    // Yield so concurrent callers genuinely overlap.
    await new Promise((r) => setImmediate(r));
    return answer(server, name, type);
  }

  const rootAnchor = dnssec.computeDS('', root.dnskey, 2);
  return { transport, rootAnchor, queries };
}

module.exports = { generateKey, signRRset, buildFakeTree, COM_SERVER, EXAMPLE_SERVER };
