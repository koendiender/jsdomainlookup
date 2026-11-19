# Domain Lookup Tool

Domain Lookup Tool is a web application that shows DNS records, email/certificate security checks, RDAP registration details and raw WHOIS for a domain or hostname. It consists of a vanilla HTML/CSS/JavaScript frontend and an Azure Functions (Node.js 22) backend API, deployed as an Azure Static Web App.

Always reference these instructions first and fallback to search or bash commands only when you encounter unexpected information that does not match the info here.

## Working Effectively

### Install Required Tools
- `npm install -g @azure/static-web-apps-cli@latest` -- Install SWA CLI for local development
- `npm install -g azure-functions-core-tools@4 --unsafe-perm true` -- Install Azure Functions Core Tools

### Bootstrap and Build
- `cd api && npm install` -- Install API dependencies (takes 10-20 seconds)
- No build step required: Frontend is vanilla HTML/JS, backend runs directly from source
- Application startup: `swa start . --api-location api --port 4280` -- takes 10-15 seconds to be fully ready. NEVER CANCEL startup.

### Run the Application
- **Development**: `cd [repo-root] && swa start . --api-location api --port 4280`
  - Starts both frontend (static content) and backend (Azure Functions)
  - Frontend available at: http://localhost:4280
  - API endpoints available under http://localhost:4280/api/
  - Startup time: 10-15 seconds. NEVER CANCEL - wait for "Azure Static Web Apps emulator started" message
- **API Only**: `cd api && func start --port 7071` (if you need to debug API separately)

### Testing
- **Automated tests**: `cd api && npm test` runs the `node:test` suite in `api/test/` (offline, ~1 second). CI runs it before every deploy, and a failure blocks the deploy.
  - `dnssec.test.js` -- signature/DS/trust-anchor checks with freshly generated keys
  - `recursiveResolver.test.js` -- the resolver against a fake signed root -> com -> example.com tree (`test/helpers/signedZones.js`)
  - `lookup.test.js` -- the HTTP handlers with a stubbed Cloudflare DoH `fetch`
  - `mailChecks.test.js`, `rdap.test.js`, `lib.test.js` -- the modules in `api/src/lib/`
  - Tests must not touch the network: stub `global.fetch`, or use `_internal.setQueryFn()` for the recursive resolver.
- **Manual Testing**: Also test the UI after making frontend changes
  1. Start the application: `swa start . --api-location api --port 4280`
  2. Open http://localhost:4280 in browser
  3. Enter a test domain (e.g., "example.com") and click "Search"
  4. Verify the DNS, Registration, Email & Security and Raw WHOIS panels fill in
  5. Verify the URL changes to /[hostname] and that the browser back button restores the previous lookup
- **API Testing**: Use curl to test endpoints directly:
  - `curl "http://localhost:4280/api/dns?domain=example.com"` -- structured DNS JSON
  - `curl "http://localhost:4280/api/checks?domain=example.com"` -- email & security checks JSON
  - `curl "http://localhost:4280/api/rdap?domain=example.com"` -- RDAP registration summary JSON
  - `curl "http://localhost:4280/api/whois?domain=example.com"` -- raw WHOIS plain text

### Validation
- Run `cd api && npm test` after every API change
- Always test the complete user workflow for UI changes: Enter domain → Search → Verify all panels
- No linting tools are configured
- CI (`.github/workflows/azure-static-web-apps-wonderful-mushroom-087463503.yml`) runs the tests, then deploys on push to main and creates a staging site per pull request

## Repository Structure

### Key Files and Locations
- **Frontend**: `index.html` -- Single HTML file containing all frontend code (HTML, CSS, JavaScript)
- **HTTP endpoints**: `api/src/functions/lookup.js` -- registers `dns`, `checks`, `rdap` and `whois`
- **Recursive resolver**: `api/src/functions/recursiveResolver.js` (iterative resolution from the root, caching) and `api/src/functions/dnssec.js` (DNSSEC chain validation; holds the root trust anchors)
- **Libraries** (`api/src/lib/`):
  - `dnsClient.js` -- Cloudflare DoH or recursive backend, both returning DoH-shaped JSON
  - `dnsFormat.js` -- input parsing (`parseHostname`), record conversion, TXT/CAA parsing
  - `enrich.js` -- PTR and Team Cymru ASN annotations for A/AAAA records
  - `mailChecks.js` -- SPF, DMARC, MTA-STS, TLS-RPT, CAA and MX evaluators
  - `rdap.js` -- IANA bootstrap lookup and RDAP domain summary
  - `rateLimit.js`, `ttlCache.js` -- per-IP rate limiting and the bounded LRU/TTL cache
- **Configuration**:
  - `api/package.json` -- API dependencies and npm scripts
  - `api/host.json` -- Azure Functions host configuration
  - `staticwebapp.config.json` -- Static Web App routing configuration (SPA fallback to index.html)
  - `swa-cli.config.json` -- SWA CLI configuration (minimal)

### API Endpoints
All take `?domain=<domain or hostname>` and use anonymous authentication.
- **`/api/dns`** (`&resolver=recursive` optional): `{ query, domain, resolver, dnssec, hosts: [{ role, name, status, records }], mx, txt, ns }`. Roles are `query` (the exact hostname, when it isn't one of the others), `domain`, `www` and `mail`. Records are `{ type, name, ttl (seconds), value, ptr?, asn? }`. Returns 404 `nxdomain` / 502 `servfail` with a `message`.
- **`/api/checks`** (`&resolver=recursive` optional): `{ domain, checks: [{ id, title, status: pass|warn|fail|info, summary, notes, records }] }` for the registrable domain. DNS only: the MTA-STS policy file is deliberately not fetched (that would be an SSRF vector).
- **`/api/rdap`**: registrar, dates, status, name servers and DNSSEC from the registry's RDAP service; 404 `unsupported_tld` / `not_found`.
- **`/api/whois`**: raw WHOIS text via the `whoiser` package.
- `/api/dns?debug=dnssec` traces recursive DNSSEC validation, only when the `ENABLE_DNSSEC_DEBUG=true` app setting is set.
- Rate limits per client IP, per Functions instance: dns+checks share 60 units/min (recursive costs 3), rdap and whois 20/min each.

## Development Notes

### Important Constraints
- **Node.js Version**: API requires Node.js 22 (`"engines": {"node": "^22.0"}`, `apiRuntime: node:22`)
- **No Build Process**: Frontend is vanilla HTML/JS - no compilation or bundling required
- **Functions discovery**: `api/package.json` `main` is `src/functions/*.js`; shared code belongs in `src/lib/`
- **No Linting**: No ESLint, Prettier, or other code quality tools configured

### Making Changes
- **Frontend Changes**: Edit `index.html` directly - changes are immediately available after refresh
- **API Changes**: Edit files under `api/src/` - requires restart of `swa start`; add or update tests in `api/test/`
- **Dependencies**: Add to `api/package.json` then run `npm install` in api directory

### Troubleshooting
- If Functions fail to start, ensure Node.js 22 is available
- If API returns errors, check that `npm install` was run in api directory
- If frontend doesn't load, ensure SWA CLI is running on port 4280
- A 429 response means the per-IP rate limit was hit; wait for `Retry-After` seconds
- For runtime errors, check browser console and Functions host output
