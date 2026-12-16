// Email and certificate security checks derived from DNS records: SPF, DMARC,
// MTA-STS, TLS-RPT, CAA and MX.
//
// The evaluators are pure functions over record values so they can be tested
// without the network; `runChecks` fetches the records and calls them.
//
// Every check returns { id, title, status, summary, notes: [], records: [] }
// where status is one of "pass", "warn", "fail" or "info".

const dns = require('./dnsClient');
const { RCODE, TYPE, parseCaa, joinTxt } = require('./dnsFormat');

function check(id, title, status, summary, notes = [], records = []) {
  return { id, title, status, summary, notes, records };
}

// Parse a "k=v; k=v" tag list (DMARC, MTA-STS, TLS-RPT) into a Map.
function parseTags(text) {
  const tags = new Map();
  for (const part of text.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    if (key && !tags.has(key)) tags.set(key, part.slice(eq + 1).trim());
  }
  return tags;
}

// --- MX ---------------------------------------------------------------------

// `mx` is a list of MX values ("10 mx.example.com.").
function evaluateMx(mx) {
  if (!mx.length) {
    return check('mx', 'Mail servers (MX)', 'info',
      'No MX records: mail is delivered to the domain\'s A/AAAA address, if any.',
      ['Publish a "null MX" (0 .) if this domain should never receive mail.']);
  }
  const parsed = mx.map((v) => {
    const [pref, host = ''] = v.trim().split(/\s+/);
    return { pref: Number(pref), host: host.replace(/\.$/, '') };
  });
  if (parsed.length === 1 && parsed[0].host === '') {
    return check('mx', 'Mail servers (MX)', 'info', 'Null MX: this domain does not accept email.', [], mx);
  }
  return check('mx', 'Mail servers (MX)', 'pass',
    `${parsed.length} mail server${parsed.length === 1 ? '' : 's'} published.`, [], mx);
}

function acceptsMail(mx) {
  return evaluateMx(mx).status === 'pass';
}

// --- SPF --------------------------------------------------------------------

// Terms that cost a DNS lookup under RFC 7208 §4.6.4.
const SPF_LOOKUP_TERMS = /^[+\-~?]?(include:|a\b|mx\b|ptr\b|exists:)|^redirect=/i;

// `txt` is the list of TXT values at the domain apex.
function evaluateSpf(txt, { mailDomain = true } = {}) {
  const spf = txt.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  const title = 'SPF';
  if (spf.length === 0) {
    return mailDomain
      ? check('spf', title, 'fail', 'No SPF record: anyone can send mail claiming to be from this domain.')
      : check('spf', title, 'warn', 'No SPF record.',
        ['This domain doesn\'t receive mail; publish "v=spf1 -all" to declare it sends none either.']);
  }
  if (spf.length > 1) {
    return check('spf', title, 'fail', 'Multiple SPF records: receivers treat this as a permanent error.', [], spf);
  }

  const terms = spf[0].trim().split(/\s+/).slice(1);
  const notes = [];
  const lookups = terms.filter((t) => SPF_LOOKUP_TERMS.test(t)).length;
  if (terms.some((t) => /^[+\-~?]?ptr\b/i.test(t))) notes.push('Uses the "ptr" mechanism, which RFC 7208 says not to use.');

  const all = terms.find((t) => /^[+\-~?]?all$/i.test(t));
  const redirect = terms.some((t) => /^redirect=/i.test(t));
  let status = 'pass';
  let summary;
  if (lookups > 10) {
    status = 'fail';
    summary = `${lookups} DNS-querying terms: over the limit of 10, so SPF evaluation fails.`;
  } else if (!all) {
    status = redirect ? 'pass' : 'warn';
    summary = redirect ? 'Policy is delegated with redirect=.' : 'No "all" term: mail from unlisted servers is neutral.';
  } else {
    const q = /^[+\-~?]/.test(all) ? all[0] : '+';
    if (q === '-') summary = 'Hard fail (-all) for unlisted senders.';
    else if (q === '~') summary = 'Soft fail (~all) for unlisted senders.';
    else if (q === '?') { status = 'warn'; summary = 'Neutral (?all): unlisted senders aren\'t rejected.'; }
    else { status = 'fail'; summary = '+all allows every server on the internet to send as this domain.'; }
  }
  if (lookups <= 10) notes.push(`${lookups} of 10 DNS lookups used at the top level (includes are not expanded).`);
  return check('spf', title, status, summary, notes, spf);
}

// --- DMARC ------------------------------------------------------------------

// `txt` is the list of TXT values at _dmarc.<domain>.
function evaluateDmarc(txt) {
  const title = 'DMARC';
  const dmarc = txt.filter((t) => /^v=DMARC1(\s*;|\s*$)/i.test(t.trim()));
  if (dmarc.length === 0) {
    return check('dmarc', title, 'fail', 'No DMARC record: receivers get no policy for spoofed mail.');
  }
  if (dmarc.length > 1) {
    return check('dmarc', title, 'fail', 'Multiple DMARC records: receivers ignore DMARC for this domain.', [], dmarc);
  }
  const tags = parseTags(dmarc[0]);
  const policy = (tags.get('p') || '').toLowerCase();
  const notes = [];
  let status;
  let summary;
  if (policy === 'reject') { status = 'pass'; summary = 'Policy: reject mail that fails DMARC.'; }
  else if (policy === 'quarantine') { status = 'pass'; summary = 'Policy: quarantine mail that fails DMARC.'; }
  else if (policy === 'none') { status = 'warn'; summary = 'Policy: none (monitoring only, spoofed mail is still delivered).'; }
  else { status = 'fail'; summary = 'Missing or invalid p= policy tag.'; }

  const pct = tags.has('pct') ? Number(tags.get('pct')) : 100;
  if (status === 'pass' && pct < 100) {
    status = 'warn';
    notes.push(`pct=${pct}: the policy applies to only ${pct}% of failing mail.`);
  }
  if (tags.has('sp')) notes.push(`Subdomain policy: ${tags.get('sp')}.`);
  notes.push(tags.has('rua') ? `Aggregate reports go to ${tags.get('rua')}.` : 'No rua= tag: you get no aggregate reports.');
  return check('dmarc', title, status, summary, notes, dmarc);
}

// --- MTA-STS / TLS-RPT ------------------------------------------------------

function evaluateMtaSts(txt, { mailDomain = true } = {}) {
  const title = 'MTA-STS';
  const recs = txt.filter((t) => /^v=STSv1(\s*;|\s*$)/i.test(t.trim()));
  if (!recs.length) {
    return check('mta-sts', title, 'info',
      mailDomain ? 'Not configured: senders may deliver mail over unencrypted or unverified connections.' : 'Not configured.');
  }
  if (recs.length > 1) return check('mta-sts', title, 'fail', 'Multiple MTA-STS records.', [], recs);
  const id = parseTags(recs[0]).get('id');
  if (!id) return check('mta-sts', title, 'fail', 'MTA-STS record has no id= tag.', [], recs);
  return check('mta-sts', title, 'pass', `Published (policy id ${id}).`,
    ['The policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt was not fetched.'], recs);
}

function evaluateTlsRpt(txt) {
  const title = 'TLS-RPT';
  const recs = txt.filter((t) => /^v=TLSRPTv1(\s*;|\s*$)/i.test(t.trim()));
  if (!recs.length) return check('tls-rpt', title, 'info', 'Not configured: you get no reports about TLS delivery failures.');
  const rua = parseTags(recs[0]).get('rua');
  if (!rua) return check('tls-rpt', title, 'fail', 'TLS-RPT record has no rua= tag.', [], recs);
  return check('tls-rpt', title, 'pass', `Reports go to ${rua}.`, [], recs);
}

// --- CAA --------------------------------------------------------------------

// `caa` is a list of CAA values (presentation or RFC 3597 generic form).
function evaluateCaa(caa) {
  const title = 'Certificate authorities (CAA)';
  if (!caa.length) {
    return check('caa', title, 'info', 'No CAA records: any certificate authority may issue certificates.');
  }
  const parsed = caa.map(parseCaa).filter(Boolean);
  const issuers = (tag) => parsed
    .filter((r) => r.tag === tag)
    .map((r) => r.value.split(';')[0].trim() || '(none)');
  const issue = issuers('issue');
  const wild = issuers('issuewild');
  const notes = [];
  if (wild.length) notes.push(`Wildcard certificates: ${wild.join(', ')}.`);
  const iodef = parsed.filter((r) => r.tag === 'iodef').map((r) => r.value);
  if (iodef.length) notes.push(`Violation reports: ${iodef.join(', ')}.`);
  const display = parsed.map((r) => `${r.flags} ${r.tag} "${r.value}"`);
  if (!issue.length && !wild.length) {
    return check('caa', title, 'warn', 'CAA records found, but none restrict issuance (no issue/issuewild tags).', notes, display);
  }
  const summary = issue.length
    ? (issue.every((i) => i === '(none)') ? 'No CA may issue certificates.' : `Only ${issue.filter((i) => i !== '(none)').join(', ')} may issue certificates.`)
    : 'Only wildcard issuance is restricted.';
  return check('caa', title, 'pass', summary, notes, display);
}

// --- Orchestration ----------------------------------------------------------

// Values of `type` records at `name`. NXDOMAIN/NODATA give []; a failed
// lookup throws, so an outage is never reported as "no record".
async function values(name, type, mode) {
  const result = await dns.query(name, type, mode, { validate: false });
  if (result.Status !== RCODE.NOERROR && result.Status !== RCODE.NXDOMAIN) {
    throw new Error(`${type} lookup for ${name} failed with status ${result.Status}`);
  }
  return (result.Answer || [])
    .filter((a) => a.type === TYPE[type])
    .map((a) => (type === 'TXT' ? joinTxt(a.data) : String(a.data)));
}

async function runChecks(domain, mode) {
  const [apexTxt, dmarcTxt, stsTxt, rptTxt, mx, caa] = await Promise.all([
    values(domain, 'TXT', mode),
    values(`_dmarc.${domain}`, 'TXT', mode),
    values(`_mta-sts.${domain}`, 'TXT', mode),
    values(`_smtp._tls.${domain}`, 'TXT', mode),
    values(domain, 'MX', mode),
    values(domain, 'CAA', mode),
  ]);
  const mailDomain = acceptsMail(mx);
  return [
    evaluateMx(mx),
    evaluateSpf(apexTxt, { mailDomain }),
    evaluateDmarc(dmarcTxt),
    evaluateMtaSts(stsTxt, { mailDomain }),
    evaluateTlsRpt(rptTxt),
    evaluateCaa(caa),
  ];
}

module.exports = {
  parseTags,
  evaluateMx,
  evaluateSpf,
  evaluateDmarc,
  evaluateMtaSts,
  evaluateTlsRpt,
  evaluateCaa,
  runChecks,
};
