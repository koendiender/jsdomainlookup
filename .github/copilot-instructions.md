# Domain Lookup Tool

Domain Lookup Tool is a web application that provides DNS and WHOIS lookup functionality for domain names. It consists of a vanilla HTML/CSS/JavaScript frontend and an Azure Functions backend API.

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
  - API endpoints available at: http://localhost:4280/api/dns and http://localhost:4280/api/whois
  - Startup time: 10-15 seconds. NEVER CANCEL - wait for "Azure Static Web Apps emulator started" message
- **API Only**: `cd api && func start --port 7071` (if you need to debug API separately)

### Testing
- **Automated tests**: `cd api && npm test` runs the `node:test` suite in `api/test/` (offline, ~1 second). CI runs it before every deploy.
  - `dnssec.test.js` -- signature/DS/trust-anchor checks with freshly generated keys
  - `recursiveResolver.test.js` -- the resolver against a fake signed root -> com -> example.com tree (`test/helpers/signedZones.js`)
  - `lookup.test.js` -- the HTTP handlers with a stubbed Cloudflare DoH `fetch`
  - `lib.test.js` -- caching, rate limiting and formatting helpers in `api/src/lib/`
- **Manual Testing**: Also test domain lookup functionality after making UI changes
  1. Start the application: `swa start . --api-location api --port 4280`
  2. Open http://localhost:4280 in browser
  3. Enter a test domain (e.g., "example.com") in the input field
  4. Click "Zoek op" button
  5. Verify DNS records appear in left table and WHOIS data appears in right section
  6. Verify URL changes to /[domain-name] format
- **API Testing**: Use curl to test endpoints directly:
  - `curl "http://localhost:4280/api/dns?domain=example.com"` -- returns JSON (takes ~1 second)
  - `curl "http://localhost:4280/api/whois?domain=example.com"` -- returns plain text (takes ~0.5 seconds)
  - `curl "http://localhost:4280/api/dns?domain=example.com&debug=dnssec"` -- DNSSEC chain trace; only served when the `ENABLE_DNSSEC_DEBUG=true` app setting is set
  - Requests are rate limited per client IP (per Functions instance): 30 DNS units/min (recursive lookups cost 3) and 20 WHOIS lookups/min

### Validation
- **Always validate changes manually** using the testing steps above
- **Always test complete user workflow**: Enter domain → Click search → Verify results display
- No linting tools are configured
- CI validation happens automatically via Azure Static Web Apps deployment on push to main

## Repository Structure

### Key Files and Locations
- **Frontend**: `index.html` -- Single HTML file containing all frontend code (HTML, CSS, JavaScript)
- **Backend API**: `api/src/functions/lookup.js` -- Contains both DNS and WHOIS API endpoints
- **Configuration**: 
  - `api/package.json` -- API dependencies and npm scripts
  - `api/host.json` -- Azure Functions host configuration
  - `staticwebapp.config.json` -- Static Web App routing configuration
  - `swa-cli.config.json` -- SWA CLI configuration (minimal)
- **CI/CD**: `.github/workflows/azure-static-web-apps-agreeable-plant-0882dd503.yml` -- Azure deployment workflow

### API Functions
Located in `api/src/functions/lookup.js`:
- **DNS Function**: Performs multiple DNS queries (A, AAAA, MX, TXT, NS records) for domain and subdomains (www, mail)
- **WHOIS Function**: Retrieves WHOIS information using the 'whoiser' npm package
- Both functions use anonymous authentication and accept domain parameter via query string

## Common Tasks

### Repository Root
```
ls -a [repo-root]
.devcontainer/
.git/
.github/
.gitignore
.vscode/
api/
index.html
staticwebapp.config.json
swa-cli.config.json
```

### API Structure
```
ls -a api/
.
..
host.json
node_modules/
package.json
package-lock.json
src/
local.settings.json (created after first run)
```

### Package.json Scripts (API)
```
npm run (in api directory)
Lifecycle scripts included in api@1.0.0:
  start
    func start
  test
    echo "No tests yet..."
```

## Development Notes

### Important Constraints
- **Node.js Version**: API requires Node.js 18+ (package.json specifies "engines": {"node": "^18.0"})
- **No Build Process**: Frontend is vanilla HTML/JS - no compilation or bundling required
- **No Linting**: No ESLint, Prettier, or other code quality tools configured

### Making Changes
- **Frontend Changes**: Edit `index.html` directly - changes are immediately available after refresh
- **API Changes**: Edit `api/src/functions/lookup.js` - requires restart of `swa start` command
- **Dependencies**: Add to `api/package.json` then run `npm install` in api directory

### Timing Expectations
- **Application Startup**: 10-15 seconds (NEVER CANCEL)
- **DNS API Response**: ~1 second
- **WHOIS API Response**: ~0.5 seconds
- **Dependency Installation**: 10-20 seconds

### Troubleshooting
- If Functions fail to start, ensure Node.js 18+ is available
- If API returns errors, check that `npm install` was run in api directory
- If frontend doesn't load, ensure SWA CLI is running on port 4280
- For runtime errors, check browser console and Functions host output