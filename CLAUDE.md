# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Domain Lookup Tool: a web app showing DNS records, email/certificate security checks, RDAP registration data and raw WHOIS for a domain or hostname. Vanilla HTML/CSS/JS frontend (`public/index.html`, single file, no build) plus a Node.js 22 API running as Vercel serverless functions (`api/`). `.github/copilot-instructions.md` holds the fuller reference (endpoint response shapes, manual test checklist); keep it in sync when endpoints or structure change.

## Commands

All commands run from the repo root:

- `npm install` — install dependencies
- `npm test` — full `node:test` suite (offline, ~1s); CI runs it, and it is also Vercel's build command, so a failure blocks deploy
- `node --test test/rdap.test.js` — run one test file
- `node --test --test-name-pattern="<regex>" test/lookup.test.js` — run matching tests
- `npm run dev` (= `vercel dev`, needs the Vercel CLI and a linked project) — full app on http://localhost:3000; serves `public/` and the functions in `api/`

No linter or formatter is configured.

## Architecture

**Request flow.** Each file in `api/` (`dns.js`, `checks.js`, `rdap.js`, `whois.js`) is a Vercel function that only exports `GET` from `lib/handlers.js`. The handlers are platform-neutral web handlers, `(Request) => Promise<Response>`, all taking `?domain=`. They do input validation (`parseHostname` in `lib/dnsFormat.js`), per-IP rate limiting (`lib/rateLimit.js`; dns+checks share one budget, a recursive lookup costs 3 units; the client IP comes from Vercel's `X-Real-IP`), and set `Cache-Control` (60s on success, `no-store` on errors). Vercel turns every file under `api/` into a function, so shared code belongs in `lib/`, never in `api/`.

**Two DNS backends behind one shape.** `lib/dnsClient.js` `query(name, type, mode)` picks Cloudflare DoH (default) or the in-process recursive resolver (`&resolver=recursive`). Both return Cloudflare DoH JSON (`{ Status, AD, Question, Answer: [{ name, type, TTL, data }] }`), so everything downstream (`dnsFormat.recordsOf`, `enrich.js`, `mailChecks.js`) is backend-agnostic. When adding a feature that queries DNS, go through `dnsClient` rather than calling either backend directly.

**Recursive resolver.** `lib/recursiveResolver.js` walks from the root servers over UDP/TCP (`dgram`/`net` + `dns-packet`), with module-level `TtlCache`s for delegations, NS addresses and DNSKEYs (these persist across requests within a warm function instance). `lib/dnssec.js` validates the chain of trust and holds the root trust anchors. `?debug=dnssec` traces validation only when the `ENABLE_DNSSEC_DEBUG=true` environment variable is set.

**Other modules.** `lib/enrich.js` adds PTR and Team Cymru ASN annotations to A/AAAA records; `lib/mailChecks.js` evaluates SPF/DMARC/MTA-STS/TLS-RPT/CAA/MX from DNS only — it deliberately never fetches the MTA-STS policy file over HTTPS (SSRF risk); `lib/rdap.js` does IANA bootstrap and summarizes the registry's RDAP response; WHOIS uses the `whoiser` package.

**Frontend.** `public/index.html` fetches the endpoints in parallel and fills the DNS, Registration, Email & Security and Raw WHOIS panels. It uses `history.pushState` so the URL becomes `/<hostname>`, and a `popstate` listener restores previous lookups; the rewrite in `vercel.json` sends every non-`/api` path that isn't a file to `index.html` to make those URLs work.

## Testing conventions

- Tests must never touch the network. Stub `global.fetch` for Cloudflare DoH/RDAP paths; for the recursive resolver use `_internal.setQueryFn()` exported from `lib/recursiveResolver.js`.
- `test/helpers/signedZones.js` builds a fake DNSSEC-signed root → com → example.com tree with freshly generated keys, used by the resolver and DNSSEC tests.
- `lookup.test.js` exercises the HTTP handlers end to end with a stubbed `fetch`; `api.test.js` checks each `api/` file exports its handler as `GET`.

## Deployment

Vercel's Git integration deploys: production on push to `main`, a preview deployment for each pull request. `vercel.json` sets the build command to `npm test` (so failing tests fail the deployment), `public/` as the static output and the SPA rewrite. `.github/workflows/ci.yml` also runs the tests on pushes and PRs. Node 22 is required (`engines` in `package.json`, which Vercel uses to pick the function runtime). `.vercelignore` keeps dev-only folders out of the upload.
