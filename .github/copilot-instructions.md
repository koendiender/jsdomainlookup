# Domain Lookup Tool

Domain Lookup Tool is a web application that shows DNS records, email/certificate security checks, RDAP registration details and raw WHOIS for a domain or hostname. It consists of a vanilla HTML/CSS/JavaScript frontend and a Node.js 22 API running as Vercel serverless functions.

Always reference these instructions first and fallback to search or bash commands only when you encounter unexpected information that does not match the info here.

## Working Effectively

### Install Required Tools
- `npm install -g vercel@latest` -- Vercel CLI for local development (`vercel dev`) and manual deploys
- `vercel link` -- link the checkout to the Vercel project once (needs a Vercel login)

### Bootstrap and Build
- `npm install` -- Install dependencies (repo root; takes 10-20 seconds)
- No build step required: Frontend is vanilla HTML/JS, backend runs directly from source. Vercel's "build" only runs the tests.
- Application startup: `npm run dev` (= `vercel dev`) -- serves `public/` and the functions in `api/` on http://localhost:3000

### Run the Application
- **Development**: `npm run dev` from the repo root
  - Frontend available at: http://localhost:3000
  - API endpoints available under http://localhost:3000/api/
  - The SPA rewrite from `vercel.json` applies, so http://localhost:3000/example.com works

### Testing
- **Automated tests**: `npm test` runs the `node:test` suite in `test/` (offline, ~1 second). CI runs it, and it is Vercel's build command, so a failure blocks the deploy.
  - `dnssec.test.js` -- signature/DS/trust-anchor checks with freshly generated keys
  - `recursiveResolver.test.js` -- the resolver against a fake signed root -> com -> example.com tree (`test/helpers/signedZones.js`)
  - `lookup.test.js` -- the HTTP handlers in `lib/handlers.js` with a stubbed Cloudflare DoH `fetch`
  - `api.test.js` -- each file in `api/` exports its handler as `GET`
  - `mailChecks.test.js`, `rdap.test.js`, `lib.test.js` -- the other modules in `lib/`
  - Tests must not touch the network: stub `global.fetch`, or use `_internal.setQueryFn()` for the recursive resolver.
- **Manual Testing**: Also test the UI after making frontend changes
  1. Start the application: `npm run dev`
  2. Open http://localhost:3000 in browser
  3. Enter a test domain (e.g., "example.com") and click "Search"
  4. Verify the DNS, Registration, Email & Security and Raw WHOIS panels fill in
  5. Verify the URL changes to /[hostname] and that the browser back button restores the previous lookup
- **API Testing**: Use curl to test endpoints directly:
  - `curl "http://localhost:3000/api/dns?domain=example.com"` -- structured DNS JSON
  - `curl "http://localhost:3000/api/checks?domain=example.com"` -- email & security checks JSON
  - `curl "http://localhost:3000/api/rdap?domain=example.com"` -- RDAP registration summary JSON
  - `curl "http://localhost:3000/api/whois?domain=example.com"` -- raw WHOIS plain text

### Validation
- Run `npm test` after every API change
- Always test the complete user workflow for UI changes: Enter domain → Search → Verify all panels
- No linting tools are configured
- CI (`.github/workflows/ci.yml`) runs the tests on pushes and pull requests; Vercel's Git integration deploys production on push to main and a preview deployment per pull request

## Repository Structure

### Key Files and Locations
- **Frontend**: `public/index.html` -- Single HTML file containing all frontend code (HTML, CSS, JavaScript)
- **Vercel functions** (`api/`): `dns.js`, `checks.js`, `rdap.js`, `whois.js` -- each only exports `GET` from `lib/handlers.js`. Every file under `api/` becomes a function, so put shared code in `lib/`.
- **HTTP handlers**: `lib/handlers.js` -- platform-neutral `(Request) => Promise<Response>` handlers for `dns`, `checks`, `rdap` and `whois`
- **Recursive resolver**: `lib/recursiveResolver.js` (iterative resolution from the root, caching) and `lib/dnssec.js` (DNSSEC chain validation; holds the root trust anchors)
- **Libraries** (`lib/`):
  - `dnsClient.js` -- Cloudflare DoH or recursive backend, both returning DoH-shaped JSON
  - `dnsFormat.js` -- input parsing (`parseHostname`), record conversion, TXT/CAA parsing
  - `enrich.js` -- PTR and Team Cymru ASN annotations for A/AAAA records
  - `mailChecks.js` -- SPF, DMARC, MTA-STS, TLS-RPT, CAA and MX evaluators
  - `rdap.js` -- IANA bootstrap lookup and RDAP domain summary
  - `rateLimit.js`, `ttlCache.js` -- per-IP rate limiting and the bounded LRU/TTL cache
- **Configuration**:
  - `package.json` -- dependencies, npm scripts and the Node version (`engines`)
  - `vercel.json` -- build command (`npm test`), static output directory (`public`) and the SPA rewrite to index.html
  - `.vercelignore` -- dev-only folders left out of the deployment upload

### API Endpoints
All take `?domain=<domain or hostname>` and are public (no authentication).
- **`/api/dns`** (`&resolver=recursive` optional): `{ query, domain, resolver, dnssec, hosts: [{ role, name, status, records }], mx, txt, ns }`. Roles are `query` (the exact hostname, when it isn't one of the others), `domain`, `www` and `mail`. Records are `{ type, name, ttl (seconds), value, ptr?, asn? }`. Returns 404 `nxdomain` / 502 `servfail` with a `message`.
- **`/api/checks`** (`&resolver=recursive` optional): `{ domain, checks: [{ id, title, status: pass|warn|fail|info, summary, notes, records }] }` for the registrable domain. DNS only: the MTA-STS policy file is deliberately not fetched (that would be an SSRF vector).
- **`/api/rdap`**: registrar, dates, status, name servers and DNSSEC from the registry's RDAP service; 404 `unsupported_tld` / `not_found`.
- **`/api/whois`**: raw WHOIS text via the `whoiser` package.
- `/api/dns?debug=dnssec` traces recursive DNSSEC validation, only when the `ENABLE_DNSSEC_DEBUG=true` environment variable is set in the Vercel project.
- Rate limits per client IP (Vercel's `X-Real-IP`), per function instance: dns+checks share 60 units/min (recursive costs 3), rdap and whois 20/min each.

## Development Notes

### Important Constraints
- **Node.js Version**: requires Node.js 22 (`"engines": {"node": "22.x"}` in `package.json`; Vercel uses it to pick the function runtime)
- **No Build Process**: Frontend is vanilla HTML/JS - no compilation or bundling required
- **Function discovery**: every file in `api/` is a Vercel function; shared code belongs in `lib/`
- **In-memory state**: caches and rate limits live per warm function instance, so they are best effort
- **No Linting**: No ESLint, Prettier, or other code quality tools configured

### Making Changes
- **Frontend Changes**: Edit `public/index.html` directly - changes are immediately available after refresh
- **API Changes**: Edit files under `lib/` (or `api/` for a new endpoint); add or update tests in `test/`
- **Dependencies**: Add to `package.json` then run `npm install` in the repo root

### Troubleshooting
- If functions fail to start, ensure Node.js 22 is available
- If API returns errors, check that `npm install` was run in the repo root
- If `vercel dev` asks to link a project, run `vercel link` first
- A 429 response means the per-IP rate limit was hit; wait for `Retry-After` seconds
- For runtime errors, check the browser console and the `vercel dev` output (or the function logs in the Vercel dashboard)
