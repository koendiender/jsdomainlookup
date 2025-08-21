# JS Domain Lookup Tool

JS Domain Lookup Tool is an Azure Static Web Apps project consisting of an HTML/CSS/JavaScript frontend and Azure Functions API backend for performing DNS and WHOIS domain lookups.

Always reference these instructions first and fallback to search or bash commands only when you encounter unexpected information that does not match the info here.

## Working Effectively

- Install dependencies and start the application:
  - `cd api && npm install` -- takes less than 1 second. Set timeout to 30+ seconds.
  - `npm install -g @azure/static-web-apps-cli` -- takes 50+ seconds. NEVER CANCEL. Set timeout to 90+ seconds.
  - `swa start` -- starts immediately. Set timeout to 30+ seconds.
- The application runs at `http://localhost:4280` when started with SWA CLI.
- API Functions require Azure Functions Core Tools which may fail to install due to network restrictions:
  - `npm install -g azure-functions-core-tools@4 --unsafe-perm true` -- FAILS due to network restrictions. Do not attempt.
  - Use `swa start` without explicit API location to serve static content only.

## Build and Development

- No traditional build process required - the application uses static HTML/CSS/JavaScript files.
- The main application file is `index.html` in the repository root.
- API functions are located in `api/src/functions/lookup.js`.
- Use Node.js 18+ (Node.js 20+ also works despite package.json engine requirement).

## Testing and Validation

- No automated test suite exists - all testing must be manual.
- ALWAYS manually validate any changes by running the application and testing domain lookups.
- Test the application by:
  1. Start the application: `swa start`
  2. Navigate to `http://localhost:4280`
  3. Enter a domain name (e.g., "google.com") in the input field
  4. Click "Zoek op" (Dutch for "Look up")
  5. Verify DNS and WHOIS information appears (if API is working)
  6. Test with different domains to ensure functionality

## Known Limitations

- Azure Functions Core Tools cannot be installed due to network restrictions in some environments.
- When Azure Functions Core Tools are unavailable:
  - Static content serves correctly at `http://localhost:4280`
  - API endpoints (`/api/dns` and `/api/whois`) will return 502 Bad Gateway errors
  - Frontend will display "Error loading DNS data" in the table
- This is expected behavior in restricted environments - document this when encountered.

## Repository Structure

```
/home/runner/work/jsdomainlookup/jsdomainlookup/
├── index.html                      # Main application file
├── api/                           # Azure Functions API
│   ├── package.json              # API dependencies
│   ├── host.json                 # Azure Functions configuration
│   └── src/functions/lookup.js   # DNS and WHOIS API endpoints
├── staticwebapp.config.json      # Azure Static Web Apps configuration
├── swa-cli.config.json           # SWA CLI configuration
└── .github/workflows/            # Azure deployment workflow
```

## Common Commands

### Start Development Server
```bash
cd /home/runner/work/jsdomainlookup/jsdomainlookup
swa start
```
Expected output: "Azure Static Web Apps emulator started at http://localhost:4280"

### Install API Dependencies
```bash
cd /home/runner/work/jsdomainlookup/jsdomainlookup/api
npm install
```
Takes: ~0.5 seconds. Ignore engine version warnings about Node.js 20 vs 18.

### Install SWA CLI (if not already installed)
```bash
npm install -g @azure/static-web-apps-cli
```
Takes: 50+ seconds. NEVER CANCEL. Set timeout to 90+ seconds.

## Key Files and Their Purpose

- `index.html`: Complete frontend application with domain lookup functionality
- `api/src/functions/lookup.js`: Azure Functions for DNS and WHOIS lookups
- `staticwebapp.config.json`: Routes `/api/*` to Azure Functions, all other routes to `index.html`
- `.github/workflows/azure-static-web-apps-*.yml`: Azure deployment pipeline

## Manual Validation Scenarios

After making any changes, ALWAYS test these scenarios:

1. **Basic UI Load**: Navigate to `http://localhost:4280` and verify the page loads with domain input field and "Zoek op" button.

2. **Domain Input**: Enter a test domain name and verify it accepts input correctly.

3. **Lookup Attempt**: Click the lookup button and verify:
   - URL changes to include the domain (e.g., `/google.com`)
   - Loading text appears briefly
   - Either DNS/WHOIS data loads (if API works) OR "Error loading DNS data" appears (if API unavailable)

4. **Multiple Lookups**: Test with different domains to ensure the application handles various inputs.

## Troubleshooting

- If `swa start` fails with Azure Functions Core Tools errors, this is expected in restricted environments.
- If static content doesn't load, verify you're in the correct directory and port 4280 is available.
- API endpoints returning 502 errors is normal when Azure Functions Core Tools cannot be installed.
- Engine version warnings about Node.js versions can be safely ignored.

## Development Notes

- The application is written in Dutch ("Domeinnaam" = Domain name, "Zoek op" = Look up)
- Uses Cloudflare DNS API for DNS lookups and whoiser library for WHOIS data
- Frontend JavaScript handles domain sanitization (removes http/https/www prefixes)
- Results are displayed in a table format with TTL conversion to human-readable format