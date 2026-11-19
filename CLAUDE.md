# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Domain Lookup Tool: a web app showing DNS records, email/certificate security checks, RDAP registration data and raw WHOIS for a domain or hostname. Vanilla HTML/CSS/JS frontend (`index.html`, single file, no build) plus an Azure Functions v4 (Node.js 22) API in `api/`, deployed as an Azure Static Web App. `.github/copilot-instructions.md` holds the fuller reference (endpoint response shapes, manual test checklist); keep it in sync when endpoints or structure change.

## Commands

All API commands run from `api/`:

- `npm install` — install dependencies
- `npm test` — full `node:test` suite (offline, ~1s); CI runs it and a failure blocks deploy
- `node --test test/rdap.test.js` — run one test file
- `node --test --test-name-pattern="<regex>" test/lookup.test.js` — run matching tests
- `func start --port 7071` — API only (needs Azure Functions Core Tools v4)

Full app from the repo root (needs `@azure/static-web-apps-cli`): `swa start . --api-location api --port 4280`, then http://localhost:4280. API changes need a restart; frontend changes only a refresh.

No linter or formatter is configured.

## Architecture

**Request flow.** `api/src/functions/lookup.js` registers the four HTTP functions (`dns`, `checks`, `rdap`, `whois`), all taking `?domain=`. It does input validation (`parseHostname` in `lib/dnsFormat.js`), per-IP rate limiting (`lib/rateLimit.js`; dns+checks share one budget, a recursive lookup costs 3 units), and sets `Cache-Control` (60s on success, `no-store` on errors). Functions are discovered via `"main": "src/functions/*.js"` in `api/package.json`, so every file in `src/functions/` is loaded by the host — shared, non-endpoint code belongs in `src/lib/` (the resolver and DNSSEC modules are the historical exception).

**Two DNS backends behind one shape.** `lib/dnsClient.js` `query(name, type, mode)` picks Cloudflare DoH (default) or the in-process recursive resolver (`&resolver=recursive`). Both return Cloudflare DoH JSON (`{ Status, AD, Question, Answer: [{ name, type, TTL, data }] }`), so everything downstream (`dnsFormat.recordsOf`, `enrich.js`, `mailChecks.js`) is backend-agnostic. When adding a feature that queries DNS, go through `dnsClient` rather than calling either backend directly.

**Recursive resolver.** `functions/recursiveResolver.js` walks from the root servers over UDP/TCP (`dgram`/`net` + `dns-packet`), with module-level `TtlCache`s for delegations, NS addresses and DNSKEYs (these persist across requests within a Functions instance). `functions/dnssec.js` validates the chain of trust and holds the root trust anchors. `?debug=dnssec` traces validation only when `ENABLE_DNSSEC_DEBUG=true`.

**Other modules.** `lib/enrich.js` adds PTR and Team Cymru ASN annotations to A/AAAA records; `lib/mailChecks.js` evaluates SPF/DMARC/MTA-STS/TLS-RPT/CAA/MX from DNS only — it deliberately never fetches the MTA-STS policy file over HTTPS (SSRF risk); `lib/rdap.js` does IANA bootstrap and summarizes the registry's RDAP response; WHOIS uses the `whoiser` package.

**Frontend.** `index.html` fetches the endpoints in parallel and fills the DNS, Registration, Email & Security and Raw WHOIS panels. It uses `history.pushState` so the URL becomes `/<hostname>`, and a `popstate` listener restores previous lookups; `staticwebapp.config.json` rewrites non-`/api` paths to `index.html` to make those URLs work.

## Testing conventions

- Tests must never touch the network. Stub `global.fetch` for Cloudflare DoH/RDAP paths; for the recursive resolver use `_internal.setQueryFn()` exported from `recursiveResolver.js`.
- `test/helpers/signedZones.js` builds a fake DNSSEC-signed root → com → example.com tree with freshly generated keys, used by the resolver and DNSSEC tests.
- `lookup.test.js` exercises the HTTP handlers end to end with a stubbed `fetch`.

## Deployment

`.github/workflows/azure-static-web-apps-*.yml`: tests run first, then deploy to production on push to `main`; each PR to `main` gets a staging site (torn down when the PR closes). Node 22 is required (`engines` in `api/package.json`, `apiRuntime: node:22` in `staticwebapp.config.json`).
